//! Virtual calls on objects from given sources (`occam bin vcall-sources`): calls through a
//! vtable slot (`call [[obj+vptr]+slot]`, or the slot loaded and called) where `obj` came from
//! a function's return value, a global (the object in it, or the global itself), or the TLS
//! block (`gs:[0x58]` then `[array + index*8]`), possibly through field loads (`[[g]+0x40]`).
//!
//! Values are followed per function over its blocks (`Cfg`) through registers, copies, added
//! constants and field loads; into callees through register arguments and back through their
//! returns, by summaries a few calls deep. Not followed: stack slots, values stored to memory
//! and loaded elsewhere, and stack-passed arguments.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use anyhow::Result;
use iced_x86::{
    FlowControl, Formatter, Instruction, InstructionInfoFactory, Mnemonic, OpKind, Register,
};
use serde::{Deserialize, Serialize};

use crate::cfg::{Cfg, gpr};
use crate::db::BinDb;

/// Field loads followed from a root.
const MAX_LOADS: usize = 6;
const ARGS: [Register; 4] = [Register::RCX, Register::RDX, Register::R8, Register::R9];
const VOLATILE: [usize; 7] = [0, 1, 2, 8, 9, 10, 11];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Root {
    /// What this function returns.
    Ret(u32),
    /// The address of this global.
    Global(u32),
    /// The thread's TLS block.
    Tls,
    /// A register argument (in a callee summary).
    Arg(u8),
}

/// `root`, loaded through each of `loads` in turn (`[[root+a]+b]`), plus `off`.
#[derive(Clone, Debug, PartialEq)]
enum V {
    Val {
        root: Root,
        loads: Vec<i64>,
        off: i64,
    },
    /// The TLS array (`gs:[0x58]`).
    TlsArray,
}

type State = Vec<Option<V>>;

#[derive(Clone, Debug)]
struct Hit {
    func: u32,
    site: u32,
    root: Root,
    /// The loads to the called pointer: the object's path, then the vtable pointer's offset,
    /// then the slot.
    loads: Vec<i64>,
}

#[derive(Debug, Default)]
struct Summary {
    hits: Vec<Hit>,
    returns: Option<V>,
    /// Some value from a root is returned (its callers are worth following).
    returns_source: bool,
}

#[derive(Clone, Debug, Default)]
pub struct SourceOptions {
    /// Objects returned by these functions.
    pub returns: Vec<u32>,
    /// Objects in (or at) these globals.
    pub globals: Vec<u32>,
    /// Objects in the TLS block, at these offsets (`[tls+off]`); `None`: not asked.
    pub tls: Option<Vec<i64>>,
    /// Only calls through this vtable offset (bytes).
    pub slot: Option<i64>,
    /// How many calls deep to follow arguments.
    pub depth: u32,
    pub limit: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SourceCall {
    pub rva: u32,
    pub va: u64,
    pub func_rva: u32,
    pub at: String,
    pub insn: String,
    /// The object, as its path from the source (`[DAT_14..+0x40]`, `FUN_14..()`, `[tls+0x10]`).
    pub object: String,
    /// Offset of the vtable pointer in the object.
    pub vptr: i64,
    /// Offset of the slot in the vtable.
    pub slot: i64,
    /// The function the source was followed from, when the call is in a callee.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SourceReport {
    pub functions_followed: usize,
    pub total: usize,
    /// `--limit` cut `calls` short of `total`.
    pub truncated: bool,
    pub calls: Vec<SourceCall>,
}

struct Ctx<'a> {
    db: &'a BinDb,
    returns: HashSet<u32>,
    globals: HashSet<u32>,
    memo: HashMap<(u32, u8), Rc<Summary>>,
    busy: HashSet<(u32, u8)>,
    info: InstructionInfoFactory,
    max_depth: u32,
}

impl BinDb {
    pub fn vcall_sources(&self, opts: &SourceOptions) -> Result<SourceReport> {
        let _snapshot = self.read_snapshot()?;
        let returns: HashSet<u32> = opts.returns.iter().map(|&r| self.thunk_final(r)).collect();
        // Where the sources appear: callers of the functions (and of thunks to them), code
        // touching the globals, code reading the TLS array.
        let mut seeds: BTreeSet<u32> = BTreeSet::new();
        {
            let mut callers = self.conn.prepare_cached(
                "SELECT DISTINCT from_func FROM xrefs WHERE to_rva=?1 AND kind IN ('call','jmp') AND from_func IS NOT NULL",
            )?;
            let mut thunks = self
                .conn
                .prepare_cached("SELECT rva FROM functions WHERE thunk_target=?1")?;
            for &f in &returns {
                let mut targets = vec![f];
                targets.extend(
                    thunks
                        .query_map([f], |r| r.get::<_, u32>(0))?
                        .collect::<rusqlite::Result<Vec<_>>>()?,
                );
                for t in targets {
                    seeds.extend(
                        callers
                            .query_map([t], |r| r.get::<_, u32>(0))?
                            .collect::<rusqlite::Result<Vec<_>>>()?,
                    );
                }
            }
            let mut users = self.conn.prepare_cached(
                "SELECT DISTINCT from_func FROM xrefs WHERE to_rva=?1 AND kind IN ('read','lea','imm') AND from_func IS NOT NULL",
            )?;
            for &g in &opts.globals {
                seeds.extend(
                    users
                        .query_map([g], |r| r.get::<_, u32>(0))?
                        .collect::<rusqlite::Result<Vec<_>>>()?,
                );
            }
        }
        if opts.tls.is_some() {
            seeds.extend(self.tls_users()?);
        }
        let mut cx = Ctx {
            db: self,
            returns: returns.clone(),
            globals: opts.globals.iter().copied().collect(),
            memo: HashMap::new(),
            busy: HashSet::new(),
            info: InstructionInfoFactory::new(),
            max_depth: opts.depth,
        };
        let mut callers = self.conn.prepare_cached(
            "SELECT DISTINCT from_func FROM xrefs WHERE to_rva=?1 AND kind IN ('call','jmp') AND from_func IS NOT NULL",
        )?;
        let mut queue: Vec<u32> = seeds.iter().copied().collect();
        let mut seen: HashSet<u32> = seeds.into_iter().collect();
        let mut hits: Vec<(u32, Hit)> = Vec::new();
        let mut i = 0;
        while i < queue.len() {
            let f = queue[i];
            i += 1;
            let s = cx.analyze(f, 0, 0);
            // A function handing a source's value back: its callers use it.
            if s.returns_source {
                for c in callers
                    .query_map([f], |r| r.get::<_, u32>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?
                {
                    if seen.insert(c) {
                        queue.push(c);
                    }
                }
            }
            hits.extend(s.hits.iter().cloned().map(|h| (f, h)));
        }
        let wanted = |h: &Hit| -> bool {
            let n = h.loads.len();
            if n < 2 || opts.slot.is_some_and(|s| h.loads[n - 1] != s) {
                return false;
            }
            match h.root {
                Root::Ret(f) => returns.contains(&f),
                Root::Global(g) => opts.globals.contains(&g),
                Root::Tls => opts
                    .tls
                    .as_ref()
                    .is_some_and(|o| o.is_empty() || o.contains(&h.loads[0])),
                Root::Arg(_) => false,
            }
        };
        let mut seen_site = HashSet::new();
        hits.retain(|(_, h)| wanted(h) && seen_site.insert((h.site, h.root, h.loads.clone())));
        hits.sort_by_key(|(_, h)| (h.func, h.site));
        let total = hits.len();
        let mut fmt = crate::disasm::formatter();
        let calls = hits
            .into_iter()
            .take(opts.limit)
            .map(|(seed, h)| {
                let mut insn = String::new();
                if let Some(b) = self.pe.slice_at_rva(h.site, 15) {
                    let ins = iced_x86::Decoder::with_ip(
                        64,
                        b,
                        self.va(h.site),
                        iced_x86::DecoderOptions::NONE,
                    )
                    .decode();
                    fmt.format(&ins, &mut insn);
                }
                let n = h.loads.len();
                SourceCall {
                    rva: h.site,
                    va: self.va(h.site),
                    func_rva: h.func,
                    at: self.site_label(h.func, h.site),
                    insn,
                    object: self.render(h.root, &h.loads[..n - 2]),
                    vptr: h.loads[n - 2],
                    slot: h.loads[n - 1],
                    from: (seed != h.func).then(|| self.func_label(seed)),
                }
            })
            .collect();
        Ok(SourceReport {
            functions_followed: seen.len(),
            truncated: total > opts.limit,
            total,
            calls,
        })
    }

    /// `root` loaded through `loads`, as text: `[[DAT_x]+0x40]`.
    fn render(&self, root: Root, loads: &[i64]) -> String {
        let plus = |d: i64| match d {
            0 => String::new(),
            d if d < 0 => format!("-0x{:x}", -d),
            d => format!("+0x{d:x}"),
        };
        let (mut s, mut rest) = match root {
            // The global's address loaded is its value.
            Root::Global(g) => match loads.split_first() {
                Some((&d, rest)) => (format!("[{}{}]", self.data_label(g), plus(d)), rest),
                None => (format!("&{}", self.data_label(g)), loads),
            },
            Root::Ret(f) => (format!("{}()", self.func_label(f)), loads),
            Root::Tls => ("tls".to_string(), loads),
            Root::Arg(i) => (format!("arg{i}"), loads),
        };
        if root == Root::Tls
            && let Some((&d, r)) = rest.split_first()
        {
            s = format!("[tls{}]", plus(d));
            rest = r;
        }
        for &d in rest {
            s = format!("[{s}{}]", plus(d));
        }
        s
    }

    /// Functions reading the TLS array (`gs:[0x58]`).
    fn tls_users(&self) -> Result<Vec<u32>> {
        let mut st = self
            .conn
            .prepare("SELECT rva, end_rva, func_rva FROM ranges")?;
        let rows: Vec<(u32, u32, u32)> = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let mut out = BTreeSet::new();
        for (b, e, f) in rows {
            let Some(bytes) = self.pe.slice_at_rva(b, (e - b) as usize) else {
                continue;
            };
            // `gs` prefix, then a SIB-absolute disp32 of 0x58.
            let hit = bytes.windows(5).enumerate().any(|(i, w)| {
                w == [0x25, 0x58, 0, 0, 0] && bytes[i.saturating_sub(5)..i].contains(&0x65)
            });
            if hit {
                out.insert(f);
            }
        }
        Ok(out.into_iter().collect())
    }
}

/// `x`, a callee's value from its argument, in the caller's terms where the argument was `arg`.
fn rebase(arg: &V, x: &V) -> Option<V> {
    let (
        V::Val {
            root,
            loads: l,
            off: o,
        },
        V::Val {
            loads: xl, off: p, ..
        },
    ) = (arg, x)
    else {
        return None;
    };
    let v = match xl.split_first() {
        None => V::Val {
            root: *root,
            loads: l.clone(),
            off: o + p,
        },
        Some((&first, rest)) => {
            let mut loads = l.clone();
            loads.push(o + first);
            loads.extend_from_slice(rest);
            if loads.len() > MAX_LOADS {
                return None;
            }
            V::Val {
                root: *root,
                loads,
                off: *p,
            }
        }
    };
    Some(v)
}

/// The value loaded from `addr`.
fn load(addr: &V) -> Option<V> {
    match addr {
        V::Val { root, loads, off } if loads.len() < MAX_LOADS => {
            let mut l = loads.clone();
            l.push(*off);
            Some(V::Val {
                root: *root,
                loads: l,
                off: 0,
            })
        }
        _ => None,
    }
}

#[derive(Clone, PartialEq)]
enum Ret {
    Unset,
    One(V),
    Mixed,
}

impl Ctx<'_> {
    fn analyze(&mut self, f: u32, depth: u32, args: u8) -> Rc<Summary> {
        if let Some(s) = self.memo.get(&(f, args)) {
            return s.clone();
        }
        if depth > self.max_depth || !self.busy.insert((f, args)) {
            return Rc::new(Summary::default());
        }
        let s = Rc::new(self.run(f, depth, args));
        self.busy.remove(&(f, args));
        self.memo.insert((f, args), s.clone());
        s
    }

    fn run(&mut self, f: u32, depth: u32, args: u8) -> Summary {
        let body = self.db.body(f);
        let insns = &body.insns;
        let mut out = Summary::default();
        if insns.is_empty() {
            return out;
        }
        let cfg = Cfg::build(insns, self.db.va(f), &mut self.info);
        let mut start: State = vec![None; 16];
        for (i, r) in ARGS.iter().enumerate() {
            if args & (1 << i) != 0 {
                start[gpr(*r).unwrap()] = Some(V::Val {
                    root: Root::Arg(i as u8),
                    loads: Vec::new(),
                    off: 0,
                });
            }
        }
        let mut ret = Ret::Unset;
        let states = cfg.solve(
            start,
            vec![None; 16],
            |old, new| {
                old.iter()
                    .zip(new)
                    .map(|(a, b)| if a == b { a.clone() } else { None })
                    .collect()
            },
            |b, st| {
                let (lo, hi) = cfg.blocks[b];
                for (k, ins) in insns.iter().enumerate().take(hi).skip(lo) {
                    self.step(
                        f,
                        ins,
                        cfg.regs[k].1,
                        cfg.tail[k],
                        st,
                        None,
                        &mut ret,
                        depth,
                    );
                }
            },
        );
        ret = Ret::Unset;
        for (b, mut st) in states.into_iter().enumerate() {
            let (lo, hi) = cfg.blocks[b];
            for (k, ins) in insns.iter().enumerate().take(hi).skip(lo) {
                self.step(
                    f,
                    ins,
                    cfg.regs[k].1,
                    cfg.tail[k],
                    &mut st,
                    Some(&mut out),
                    &mut ret,
                    depth,
                );
            }
        }
        if let Ret::One(v) = ret {
            out.returns_source = matches!(&v, V::Val { root, .. } if !matches!(root, Root::Arg(_)));
            out.returns = Some(v);
        }
        out
    }

    /// The address `ins`'s memory operand points at, as a value.
    fn address(&self, ins: &Instruction, st: &State) -> Option<V> {
        if ins.is_ip_rel_memory_operand() {
            let g = self.db.pe.ptr_to_rva(ins.ip_rel_memory_address())?;
            return self.globals.contains(&g).then_some(V::Val {
                root: Root::Global(g),
                loads: Vec::new(),
                off: 0,
            });
        }
        let base = gpr(ins.memory_base()).and_then(|b| st[b].clone());
        let index = gpr(ins.memory_index()).and_then(|x| st[x].clone());
        match (base, ins.memory_index()) {
            (Some(V::Val { root, loads, off }), Register::None) => Some(V::Val {
                root,
                loads,
                off: off + ins.memory_displacement64() as i64,
            }),
            // `[tls_array + index*8]` (or `[tls_array]`, index 0) holds the TLS block's address.
            (Some(V::TlsArray), x)
                if ins.memory_displacement64() == 0
                    && (x == Register::None
                        || ins.memory_index_scale() == 8 && index.is_none()) =>
            {
                Some(V::TlsArray)
            }
            _ => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn step(
        &mut self,
        f: u32,
        ins: &Instruction,
        writes: u16,
        tail: bool,
        st: &mut State,
        mut rec: Option<&mut Summary>,
        ret: &mut Ret,
        depth: u32,
    ) {
        let db = self.db;
        let Some(site) = db.pe.ptr_to_rva(ins.ip()) else {
            return;
        };
        let flow = ins.flow_control();
        let mem = (0..ins.op_count()).any(|n| ins.op_kind(n) == OpKind::Memory);
        if matches!(
            flow,
            FlowControl::IndirectCall | FlowControl::IndirectBranch
        ) {
            let target = if mem {
                self.address(ins, st).as_ref().and_then(load)
            } else if ins.op0_kind() == OpKind::Register {
                gpr(ins.op0_register()).and_then(|r| st[r].clone())
            } else {
                None
            };
            if let (
                Some(V::Val {
                    root,
                    loads,
                    off: 0,
                }),
                Some(s),
            ) = (target, rec.as_deref_mut())
                && loads.len() >= 2
            {
                s.hits.push(Hit {
                    func: f,
                    site,
                    root,
                    loads,
                });
            }
        }
        if matches!(flow, FlowControl::Call | FlowControl::IndirectCall)
            || tail
            || flow == FlowControl::IndirectBranch && mem
        {
            self.call(ins, st, &mut rec, depth);
            return;
        }
        if flow == FlowControl::Return {
            *ret = match (std::mem::replace(ret, Ret::Mixed), &st[0]) {
                (Ret::Unset, Some(v)) => Ret::One(v.clone()),
                (Ret::One(old), Some(v)) if old == *v => Ret::One(old),
                _ => Ret::Mixed,
            };
            return;
        }
        let dest = (ins.op_count() > 0 && ins.op0_kind() == OpKind::Register)
            .then(|| ins.op0_register())
            .filter(|r| r.is_gpr64())
            .and_then(gpr);
        let mut defined: Option<Option<V>> = None;
        match ins.mnemonic() {
            Mnemonic::Lea if mem => {
                defined = Some(self.address(ins, st));
            }
            Mnemonic::Mov if mem && ins.op1_kind() == OpKind::Memory => {
                defined = Some(
                    if ins.segment_prefix() == Register::GS
                        && ins.memory_base() == Register::None
                        && ins.memory_displacement64() == 0x58
                    {
                        Some(V::TlsArray)
                    } else {
                        match self.address(ins, st) {
                            // The TLS array's entry is the TLS block.
                            Some(V::TlsArray) => Some(V::Val {
                                root: Root::Tls,
                                loads: Vec::new(),
                                off: 0,
                            }),
                            Some(a) => load(&a),
                            None => None,
                        }
                    },
                );
            }
            Mnemonic::Mov
                if ins.op1_kind() == OpKind::Register && ins.op1_register().is_gpr64() =>
            {
                defined = Some(gpr(ins.op1_register()).and_then(|s| st[s].clone()));
            }
            Mnemonic::Add | Mnemonic::Sub
                if matches!(
                    ins.op1_kind(),
                    OpKind::Immediate8to64 | OpKind::Immediate32to64
                ) =>
            {
                let k = ins.immediate(1) as i64;
                let k = if ins.mnemonic() == Mnemonic::Add {
                    k
                } else {
                    -k
                };
                defined = Some(dest.and_then(|d| match st[d].clone() {
                    Some(V::Val { root, loads, off }) => Some(V::Val {
                        root,
                        loads,
                        off: off + k,
                    }),
                    _ => None,
                }));
            }
            _ => {}
        }
        for (r, v) in st.iter_mut().enumerate() {
            if writes & (1 << r) != 0 {
                *v = None;
            }
        }
        if let (Some(d), Some(v)) = (dest, defined) {
            st[d] = v;
        }
    }

    fn call(
        &mut self,
        ins: &Instruction,
        st: &mut State,
        rec: &mut Option<&mut Summary>,
        depth: u32,
    ) {
        let db = self.db;
        let callee = matches!(ins.op0_kind(), OpKind::NearBranch64 | OpKind::NearBranch32)
            .then(|| db.pe.ptr_to_rva(ins.near_branch_target()))
            .flatten()
            .map(|t| db.thunk_final(t));
        let args: Vec<Option<V>> = ARGS.iter().map(|r| st[gpr(*r).unwrap()].clone()).collect();
        let mut result = None;
        match callee {
            Some(c) if self.returns.contains(&c) => {
                result = Some(V::Val {
                    root: Root::Ret(c),
                    loads: Vec::new(),
                    off: 0,
                });
            }
            Some(c) if db.function_at(c).is_some() && !db.pe.iat_by_rva.contains_key(&c) => {
                let mask = args
                    .iter()
                    .enumerate()
                    .filter(|(_, v)| matches!(v, Some(V::Val { .. })))
                    .fold(0u8, |m, (i, _)| m | 1 << i);
                let s = self.analyze(c, depth + 1, mask);
                if let Some(out) = rec.as_deref_mut() {
                    for h in &s.hits {
                        let hv = V::Val {
                            root: h.root,
                            loads: h.loads.clone(),
                            off: 0,
                        };
                        let translated = match h.root {
                            Root::Arg(i) => args[i as usize].as_ref().and_then(|a| rebase(a, &hv)),
                            _ => Some(hv),
                        };
                        if let Some(V::Val { root, loads, .. }) = translated {
                            out.hits.push(Hit {
                                func: h.func,
                                site: h.site,
                                root,
                                loads,
                            });
                        }
                    }
                }
                result = match &s.returns {
                    Some(
                        v @ V::Val {
                            root: Root::Arg(i), ..
                        },
                    ) => args[*i as usize].as_ref().and_then(|a| rebase(a, v)),
                    other => other.clone(),
                };
            }
            _ => {}
        }
        for r in VOLATILE {
            st[r] = None;
        }
        st[0] = result;
    }
}
