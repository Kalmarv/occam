//! How many register arguments a function reads (`rcx`, `rdx`, `r8`, `r9`, Win64): the ones
//! live on entry, by a backward liveness pass over its blocks. A call reads as many as its
//! callee does (counted the same way), a call to something unknown (an import, a register, a
//! cycle) may read all four, and switch cases are successors of their jump. The count is only
//! given when it is sure: no `xmm0`-`xmm3` argument is live, and fewer than four registers are
//! (with four, arguments may also be on the stack).
//!
//! Also: which functions are stack probes (`__chkstk`), which keep every argument register.

use std::collections::{HashMap, HashSet};

use iced_x86::{FlowControl, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register};

use crate::cfg::Cfg;
use crate::db::BinDb;

/// `rcx`, `rdx`, `r8`, `r9` as general register numbers.
const ARG_REGS: [usize; 4] = [1, 2, 8, 9];
const ARGS: u32 = (1 << 1) | (1 << 2) | (1 << 8) | (1 << 9);
/// `xmm0`-`xmm3` in bits 16-19 of a liveness mask.
const XMM_ARGS: u32 = 0xf << 16;
/// What a call may overwrite: `rax`, `rcx`, `rdx`, `r8`-`r11`, `xmm0`-`xmm3`.
const VOLATILE: u32 = 1 | ARGS | (1 << 10) | (1 << 11) | XMM_ARGS;
/// How deep counting follows callees before calling one unknown.
const MAX_DEPTH: u32 = 6;

fn first(n: u8) -> u32 {
    ARG_REGS[..n as usize].iter().fold(0, |m, &r| m | (1 << r))
}

/// Counts register arguments, remembering each function's count.
pub struct ArgCounter<'a> {
    db: &'a BinDb,
    memo: HashMap<u32, Option<u8>>,
    busy: HashSet<u32>,
    probes: HashMap<u32, bool>,
    info: InstructionInfoFactory,
}

impl<'a> ArgCounter<'a> {
    pub fn new(db: &'a BinDb) -> Self {
        Self {
            db,
            memo: HashMap::new(),
            busy: HashSet::new(),
            probes: HashMap::new(),
            info: InstructionInfoFactory::new(),
        }
    }

    /// The register arguments `f` reads (0 to 3), or `None` when unsure.
    pub fn count(&mut self, f: u32) -> Option<u8> {
        self.count_at(self.db.thunk_final(f), 0)
    }

    /// `f` probes the stack for a large frame (`__chkstk`): it reads `rax` and keeps every
    /// other register a call would overwrite but `r10`/`r11`.
    pub fn is_stack_probe(&mut self, f: u32) -> bool {
        let f = self.db.thunk_final(f);
        if let Some(&p) = self.probes.get(&f) {
            return p;
        }
        let name = self.db.func_label(f);
        let name = name.rsplit("::").next().unwrap_or(&name);
        let p = matches!(
            name.trim_start_matches('_'),
            "chkstk" | "chkstk_ms" | "alloca_probe" | "chkstk2" | "alloca_probe2"
        ) || self.db.function_at(f).is_some_and(|row| {
            row.end_rva.saturating_sub(row.rva) <= 0x100 && {
                let body = self.db.body(f);
                // Reads the thread's stack limit (`gs:[0x10]`), calls nothing.
                body.insns.iter().any(|i| {
                    i.segment_prefix() == Register::GS
                        && i.memory_base() == Register::None
                        && i.memory_displacement64() == 0x10
                }) && !body.insns.iter().any(|i| {
                    matches!(
                        i.flow_control(),
                        FlowControl::Call | FlowControl::IndirectCall
                    )
                })
            }
        });
        self.probes.insert(f, p);
        p
    }

    fn count_at(&mut self, f: u32, depth: u32) -> Option<u8> {
        if let Some(&n) = self.memo.get(&f) {
            return n;
        }
        if depth > MAX_DEPTH
            || self.db.pe.iat_by_rva.contains_key(&f)
            || self.db.function_at(f).is_none()
            || !self.busy.insert(f)
        {
            return None;
        }
        let n = self.live_in(f, depth).and_then(|live| {
            if live & XMM_ARGS != 0 {
                return None;
            }
            let n = ARG_REGS
                .iter()
                .rposition(|&r| live & (1 << r) != 0)
                .map_or(0, |i| i as u8 + 1);
            (n < 4).then_some(n)
        });
        self.busy.remove(&f);
        self.memo.insert(f, n);
        n
    }

    /// What a call or tail jump to `target` reads: its arguments, or all four when unknown.
    fn call_uses(&mut self, target: Option<u32>, depth: u32) -> u32 {
        match target.map(|t| self.db.thunk_final(t)) {
            Some(t) if self.is_stack_probe(t) => 0,
            Some(t) => self.count_at(t, depth + 1).map_or(ARGS, first),
            None => ARGS,
        }
    }

    fn live_in(&mut self, f: u32, depth: u32) -> Option<u32> {
        let body = self.db.body(f);
        let insns = &body.insns;
        if insns.is_empty() {
            return None;
        }
        let cfg = Cfg::build(insns, self.db.va(f), &mut self.info);
        let pe = &self.db.pe;
        let index = |ip: u64| {
            let i = insns.partition_point(|x| x.ip() < ip);
            (i < insns.len() && insns[i].ip() == ip).then_some(i)
        };
        let block_of = |i: usize| cfg.blocks.partition_point(|&(lo, _)| lo <= i) - 1;
        // Switch cases follow their jump.
        let tables: HashMap<u32, Vec<u32>> = self.db.jump_tables_in(f).into_iter().collect();
        let mut succ = cfg.succ.clone();
        for (b, &(_, hi)) in cfg.blocks.iter().enumerate() {
            let last = &insns[hi - 1];
            if last.flow_control() == FlowControl::IndirectBranch
                && let Some(t) = pe.ptr_to_rva(last.ip()).and_then(|r| tables.get(&r))
            {
                for &c in t {
                    if let Some(i) = index(self.db.va(c)) {
                        succ[b].push(block_of(i));
                    }
                }
            }
        }
        // Each instruction's (uses, defs), xmm argument registers in bits 16-19.
        let mut effects = Vec::with_capacity(insns.len());
        for (i, ins) in insns.iter().enumerate() {
            let (mut rd, mut wr) = (cfg.regs[i].0 as u32, cfg.regs[i].1 as u32);
            for u in self.info.info(ins).used_registers() {
                let r = u.register();
                if (r.is_xmm() || r.is_ymm() || r.is_zmm()) && r.number() < 4 {
                    let bit = 1 << (16 + r.number());
                    match u.access() {
                        OpAccess::Read | OpAccess::CondRead => rd |= bit,
                        OpAccess::Write | OpAccess::CondWrite => wr |= bit,
                        OpAccess::ReadWrite | OpAccess::ReadCondWrite => {
                            rd |= bit;
                            wr |= bit;
                        }
                        _ => {}
                    }
                }
            }
            // `xor ecx, ecx` and friends only write.
            if matches!(
                ins.mnemonic(),
                Mnemonic::Xor
                    | Mnemonic::Sub
                    | Mnemonic::Pxor
                    | Mnemonic::Xorps
                    | Mnemonic::Xorpd
                    | Mnemonic::Vxorps
                    | Mnemonic::Vxorpd
                    | Mnemonic::Vpxor
            ) && ins.op_count() >= 2
                && ins.op0_kind() == OpKind::Register
                && (1..ins.op_count()).all(|k| {
                    ins.op_kind(k) == OpKind::Register && ins.op_register(k) == ins.op0_register()
                })
            {
                rd = 0;
            }
            let direct = || {
                matches!(ins.op0_kind(), OpKind::NearBranch64 | OpKind::NearBranch32)
                    .then(|| pe.ptr_to_rva(ins.near_branch_target()))
                    .flatten()
            };
            let e = match ins.flow_control() {
                FlowControl::Call => {
                    let t = direct();
                    if t.is_some_and(|t| self.is_stack_probe(t)) {
                        (rd, 0)
                    } else {
                        (rd | self.call_uses(t, depth), wr | VOLATILE)
                    }
                }
                FlowControl::IndirectCall => (rd | ARGS, wr | VOLATILE),
                FlowControl::UnconditionalBranch if cfg.tail[i] => {
                    (rd | self.call_uses(direct(), depth), wr)
                }
                FlowControl::IndirectBranch
                    if !pe
                        .ptr_to_rva(ins.ip())
                        .is_some_and(|r| tables.contains_key(&r)) =>
                {
                    (rd | ARGS, wr)
                }
                _ => (rd, wr),
            };
            effects.push(e);
        }
        // Backward to a fixed point.
        let n = cfg.blocks.len();
        let mut live_in = vec![0u32; n];
        loop {
            let mut changed = false;
            for b in (0..n).rev() {
                let mut live = succ[b].iter().fold(0, |m, &s| m | live_in[s]);
                let (lo, hi) = cfg.blocks[b];
                for &(uses, defs) in effects[lo..hi].iter().rev() {
                    live = (live & !defs) | uses;
                }
                if live != live_in[b] {
                    live_in[b] = live;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        Some(live_in[cfg.entry] & (ARGS | XMM_ARGS))
    }
}
