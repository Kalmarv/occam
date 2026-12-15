//! How many register arguments a function reads (`rcx`, `rdx`, `r8`, `r9`, Win64): the ones
//! live on entry, by a backward liveness pass over its blocks. A later call may forward
//! unused registers. Keep possible forwarding separate from observed argument reads. Switch cases are successors of their jump. Skip mixed SIMD signatures.
//!
//! Also: which functions are stack probes (`__chkstk`), which keep every argument register.

use std::collections::HashMap;

use iced_x86::{FlowControl, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register};

use crate::cfg::Cfg;
use crate::db::BinDb;

/// `rcx`, `rdx`, `r8`, `r9` as general register numbers.
const ARG_REGS: [usize; 4] = [1, 2, 8, 9];
// One bit per byte of each argument GPR. The upper half holds possible
// forwarding through unknown calls. Partial writes kill only the bytes written.
const UNKNOWN: u128 = (u32::MAX as u128) << 64;
const XMM_ARGS: u128 = 0xf << 32;
const VOLATILE: u128 = u32::MAX as u128 | XMM_ARGS;

fn bytes(index: usize, width: usize) -> u128 {
    ((1 << width) - 1) << (index * 8)
}

fn reg_mask(r: Register) -> u128 {
    if (r.is_xmm() || r.is_ymm() || r.is_zmm()) && r.number() < 4 {
        return 1 << (32 + r.number());
    }
    if !r.full_register().is_gpr64() {
        return 0;
    }
    let Some(i) = ARG_REGS
        .iter()
        .position(|&n| n == r.full_register().number())
    else {
        return 0;
    };
    bytes(i, r.size()) << usize::from(matches!(r, Register::CH | Register::DH))
}

/// Register arguments observed on entry. An open prefix can have more arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArgCount {
    pub count: u8,
    pub widths: [u8; 4],
    pub open: bool,
}

impl ArgCount {
    fn from_live(live: u128) -> Option<Self> {
        if live & XMM_ARGS != 0 {
            return None;
        }
        let count = (0..4)
            .rfind(|&i| live & bytes(i, 8) != 0)
            .map_or(0, |i| i + 1);
        let open = count == 4 || (live >> (64 + count * 8)) != 0;
        if count == 0 && open {
            return None;
        }
        let widths = std::array::from_fn(|i| {
            let used = live & bytes(i, 8);
            if used == 0 {
                return 8;
            }
            [1, 2, 4, 8]
                .into_iter()
                .find(|&w| used & !bytes(i, w) == 0)
                .unwrap() as u8
        });
        Some(Self {
            count: count as u8,
            widths,
            open,
        })
    }
}

impl BinDb {
    /// Only unconditional jumps to a different function entry. A conditional branch
    /// or a jump within a multi-range function must retain its original control flow.
    pub fn tail_calls(&self, f: u32) -> Vec<u32> {
        self.body(f)
            .insns
            .iter()
            .filter_map(|ins| {
                if ins.flow_control() != FlowControl::UnconditionalBranch
                    || ins.op0_kind() != OpKind::NearBranch64
                {
                    return None;
                }
                let dest = self.pe.ptr_to_rva(ins.near_branch_target())?;
                (dest != f && self.function_at(dest).is_some() && !self.pe.is_dispatch(ins))
                    .then(|| self.pe.ptr_to_rva(ins.ip()))
                    .flatten()
            })
            .collect()
    }
}

/// Counts register arguments, remembering each function's count.
pub struct ArgCounter<'a> {
    db: &'a BinDb,
    memo: HashMap<u32, Option<ArgCount>>,
    probes: HashMap<u32, bool>,
    info: InstructionInfoFactory,
}

impl<'a> ArgCounter<'a> {
    pub fn new(db: &'a BinDb) -> Self {
        Self {
            db,
            memo: HashMap::new(),
            probes: HashMap::new(),
            info: InstructionInfoFactory::new(),
        }
    }

    /// The register arguments `f` reads or `None` without usable evidence.
    pub fn count(&mut self, f: u32) -> Option<ArgCount> {
        let f = self.db.thunk_final(f);
        if let Some(&n) = self.memo.get(&f) {
            return n;
        }
        if self.db.pe.iat_by_rva.contains_key(&f) || self.db.function_at(f).is_none() {
            return None;
        }
        let n = self.live_in(f).and_then(ArgCount::from_live);
        self.memo.insert(f, n);
        n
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
                body.insns
                    .iter()
                    .any(|i| i.mnemonic() == Mnemonic::Sub && i.op1_register() == Register::RAX)
                    && body.insns.iter().any(|i| {
                        i.segment_prefix() == Register::GS
                            && i.memory_base() == Register::None
                            && i.memory_displacement64() == 0x10
                    })
                    && !body.insns.iter().any(|i| {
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

    fn live_in(&mut self, f: u32) -> Option<u128> {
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
        // iced-x86 reports zero idioms as writes and 32-bit GPR writes as
        // full-register definitions. A conditional write cannot kill a live input.
        let mut effects = Vec::with_capacity(insns.len());
        for (i, ins) in insns.iter().enumerate() {
            let (mut rd, mut wr) = (0, 0);
            for u in self.info.info(ins).used_registers() {
                let mask = reg_mask(u.register());
                match u.access() {
                    OpAccess::Read | OpAccess::CondRead | OpAccess::ReadCondWrite => rd |= mask,
                    OpAccess::Write => wr |= mask,
                    OpAccess::ReadWrite => {
                        rd |= mask;
                        wr |= mask;
                    }
                    _ => {}
                }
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
                        (rd | UNKNOWN, wr | VOLATILE)
                    }
                }
                FlowControl::IndirectCall => (rd | UNKNOWN, wr | VOLATILE),
                FlowControl::UnconditionalBranch if cfg.tail[i] => (rd | UNKNOWN, wr),
                FlowControl::IndirectBranch
                    if !pe
                        .ptr_to_rva(ins.ip())
                        .is_some_and(|r| tables.contains_key(&r)) =>
                {
                    (rd | UNKNOWN, wr)
                }
                _ => (rd, wr),
            };
            effects.push((e.0, e.1 | ((e.1 & VOLATILE) << 64)));
        }
        // Backward to a fixed point.
        let n = cfg.blocks.len();
        let mut live_in = vec![0u128; n];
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
        Some(live_in[cfg.entry])
    }
}
