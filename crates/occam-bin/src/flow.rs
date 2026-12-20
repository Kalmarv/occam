//! Where a global's value goes (`occam bin flow`), a few hops out: the functions that load it
//! (directly, through an indexed element, or through a pointer to it), the getters returning
//! it or a value reached from it, the globals those values are stored into, and the job or
//! callback objects they land in, then the readers of each of those in turn.
//!
//! Each reader is swept once in address order (not a dataflow over its blocks): registers,
//! copies, stack spills and reloads carry the value; registers are forgotten after a call
//! (except a getter's result), a `ret` or a jump out. A store of the value into a global makes
//! that global the next hop. When the same function also stores a function's address at most
//! 0x100 bytes below that global (a job: `{fn, ..., value}` handed to a queue), the next hop
//! after it is that function reading the field through its first argument.

use std::collections::{HashMap, VecDeque};

use anyhow::Result;
use iced_x86::{
    FlowControl, Formatter, Instruction, InstructionInfoFactory, InstructionInfoOptions, Mnemonic,
    OpAccess, OpKind, Register,
};
use serde::{Deserialize, Serialize};

use crate::cfg::gpr;
use crate::db::BinDb;
use crate::deps::writable;
use crate::getters::{ARG_NAMES, ARRAY_REACH, GETTER_REACH, Ret};

/// A function address stored this far below a global the value goes into makes it a callback
/// reading the value from the object.
const CALLBACK_REACH: u32 = 0x100;

#[derive(Clone, Debug)]
pub struct FlowOptions {
    /// Hops from the global: a getter, a store into another global, a callback's field.
    pub hops: u32,
    /// Bytes of the global (8: a pointer).
    pub size: u32,
    /// Stop adding nodes past this many (0: unlimited).
    pub max_nodes: usize,
    /// Sites listed per node.
    pub sites: usize,
}

impl Default for FlowOptions {
    fn default() -> Self {
        Self {
            hops: 4,
            size: 8,
            max_nodes: 64,
            sites: 12,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FlowSite {
    pub rva: u32,
    pub va: u64,
    pub func_rva: u32,
    pub at: String,
    pub insn: String,
    /// `load`, `deref +0x1d50`, `call through +0x18`, `store DAT_x`, `store [rbx+0x28]`,
    /// `arg rdx to FUN_x`, `returned`, `getter call`, ...
    pub what: String,
    /// The node this site leads to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<usize>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FlowNode {
    pub id: usize,
    pub hop: u32,
    /// `global` (its value is stored there), `returns` (a function returns it: a getter or a
    /// wrapper) or `field` (a callback reads it from the object it is given).
    pub kind: String,
    pub label: String,
    /// The global, or the returning or callback function.
    pub rva: u32,
    pub va: u64,
    pub width: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<usize>,
    /// How the value got here from the parent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub how: Option<String>,
    /// Functions doing something with the value: readers, callers or the callback.
    pub functions: usize,
    /// What they do with the value, those leading to other nodes first, cut at the limit.
    pub sites: Vec<FlowSite>,
    pub total_sites: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FlowReport {
    pub rva: u32,
    pub va: u64,
    pub name: String,
    pub size: u32,
    pub hops: u32,
    pub nodes: Vec<FlowNode>,
    /// `max_nodes` stopped it.
    pub nodes_truncated: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Seed {
    Global {
        addr: u32,
        width: u32,
    },
    Returns {
        func: u32,
        how: Ret,
    },
    Field {
        func: u32,
        arg: u8,
        off: i64,
        width: u32,
    },
}

/// What a register or stack slot holds.
#[derive(Clone, Copy, Debug, PartialEq)]
enum V {
    /// The value, `delta` bytes into the register (a 16-byte copy of the field before it).
    Val(i64),
    /// A pointer `p` with the value at `[p + k]`.
    Ptr(i64),
    /// The address of a global.
    GAddr(u32),
    /// The address of a function.
    Fn(u32),
    /// `rsp + d` at the point of the sweep.
    Stack(i64),
}

#[derive(Clone, Copy)]
enum Loc {
    Global(u32),
    GlobalIndexed(u32),
    Stack(i64),
    /// Through a pointer with the value `rel` bytes from the access.
    Ptr {
        rel: i64,
        indexed: bool,
    },
    /// Through the value itself, at this displacement.
    Value(i64),
    Other(Register, i64),
}

struct Event {
    site: u32,
    insn: String,
    what: String,
    child: Option<(Seed, String)>,
    /// For a callback: the global the value was stored into, whose node it hangs off.
    beside: Option<u32>,
}

struct Sweep {
    events: Vec<Event>,
    /// Function addresses stored at globals: `(global, function, site)`.
    fn_stores: Vec<(u32, u32, u32)>,
}

fn reg_slot(r: Register) -> Option<usize> {
    if let Some(i) = gpr(r) {
        return Some(i);
    }
    r.is_vector_register().then(|| 16 + (r.number() & 31))
}

const ARGS: [Register; 4] = [Register::RCX, Register::RDX, Register::R8, Register::R9];
const VOLATILE: [Register; 7] = [
    Register::RAX,
    Register::RCX,
    Register::RDX,
    Register::R8,
    Register::R9,
    Register::R10,
    Register::R11,
];

fn hex(v: i64) -> String {
    if v < 0 {
        format!("-0x{:x}", v.unsigned_abs())
    } else {
        format!("+0x{v:x}")
    }
}

fn is_move(m: Mnemonic) -> bool {
    matches!(
        m,
        Mnemonic::Mov
            | Mnemonic::Movaps
            | Mnemonic::Movups
            | Mnemonic::Movapd
            | Mnemonic::Movupd
            | Mnemonic::Movq
            | Mnemonic::Movdqa
            | Mnemonic::Movdqu
            | Mnemonic::Vmovaps
            | Mnemonic::Vmovups
            | Mnemonic::Vmovapd
            | Mnemonic::Vmovupd
            | Mnemonic::Vmovq
            | Mnemonic::Vmovdqa
            | Mnemonic::Vmovdqu
            | Mnemonic::Vmovdqa64
            | Mnemonic::Vmovdqu64
    )
}

impl BinDb {
    /// Follow the value of the `opts.size` bytes at `rva` out to `opts.hops` hops.
    pub fn flow(&self, rva: u32, opts: &FlowOptions) -> Result<FlowReport> {
        let _snapshot = self.read_snapshot()?;
        let size = opts.size.max(1);
        let mut rep = FlowReport {
            rva,
            va: self.va(rva),
            name: self.data_label(rva),
            size,
            hops: opts.hops,
            nodes: Vec::new(),
            nodes_truncated: false,
        };
        let mut ids: HashMap<Seed, usize> = HashMap::new();
        let mut seeds: Vec<Seed> = Vec::new();
        let mut queue = VecDeque::new();
        let root = Seed::Global {
            addr: rva,
            width: size,
        };
        self.flow_node(
            &mut rep,
            &mut ids,
            &mut seeds,
            usize::MAX,
            root,
            0,
            None,
            None,
        );
        queue.push_back(0usize);
        let mut fmt = crate::disasm::formatter();
        let mut info = InstructionInfoFactory::new();
        let mut callers = self.conn.prepare_cached(
            "SELECT from_rva, from_func, kind FROM xrefs WHERE to_rva=?1 AND kind IN ('call','jmp') \
             AND from_func IS NOT NULL AND from_func != ?1 ORDER BY from_rva",
        )?;
        let mut readers = self.conn.prepare_cached(
            "SELECT DISTINCT from_func FROM xrefs WHERE to_rva BETWEEN ?1 AND ?2 \
             AND kind IN ('read','lea') AND from_func IS NOT NULL ORDER BY from_func",
        )?;
        while let Some(id) = queue.pop_front() {
            let seed = seeds[id];
            let hop = rep.nodes[id].hop;
            let grow = hop < opts.hops;
            let mut events: Vec<(u32, Event)> = Vec::new();
            let mut swept = 0usize;
            match seed {
                Seed::Global { addr, width } => {
                    let getters: Vec<(u32, crate::getters::GetterShape)> = self
                        .getters(addr, width)?
                        .into_iter()
                        .filter_map(|g| self.getter_shape(g.rva).map(|s| (g.rva, s)))
                        .collect();
                    let funcs: Vec<u32> = readers
                        .query_map(
                            [
                                addr.saturating_sub(GETTER_REACH),
                                addr.saturating_add(width - 1),
                            ],
                            |r| r.get(0),
                        )?
                        .collect::<rusqlite::Result<_>>()?;
                    for (g, shape) in &getters {
                        let label = format!(
                            "getter {}() = {}",
                            self.func_label(*g),
                            shape.path.render(self)
                        );
                        events.push((
                            *g,
                            Event {
                                site: *g,
                                insn: String::new(),
                                what: label,
                                child: Some((
                                    Seed::Returns {
                                        func: *g,
                                        how: shape.how,
                                    },
                                    format!("getter, returns it in {}", shape.how.text()),
                                )),
                                beside: None,
                            },
                        ));
                    }
                    for f in funcs {
                        if getters.iter().any(|(g, _)| *g == f) {
                            continue;
                        }
                        let s = self.flow_sweep(f, seed, width, &mut fmt, &mut info);
                        swept += usize::from(!s.events.is_empty());
                        let mut cbs = Vec::new();
                        self.callbacks(&s, f, width, &mut cbs);
                        events.extend(s.events.into_iter().map(|e| (f, e)));
                        events.extend(cbs);
                    }
                    swept += getters.len();
                }
                Seed::Returns { func, how } => {
                    let width = rep.nodes[id].width;
                    let cs: Vec<(u32, u32, String)> = callers
                        .query_map([func], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                        .collect::<rusqlite::Result<_>>()?;
                    let mut done: Vec<u32> = Vec::new();
                    for (site, f, kind) in cs {
                        if kind == "jmp" {
                            // A tail call: the caller returns the value in turn.
                            events.push((
                                f,
                                Event {
                                    site,
                                    insn: String::new(),
                                    what: "tail call, returns it".into(),
                                    child: Some((
                                        Seed::Returns { func: f, how },
                                        format!("returns {}() in turn", self.func_label(func)),
                                    )),
                                    beside: None,
                                },
                            ));
                            continue;
                        }
                        if done.contains(&f) {
                            continue;
                        }
                        done.push(f);
                        let s = self.flow_sweep(f, seed, width, &mut fmt, &mut info);
                        swept += usize::from(!s.events.is_empty());
                        let mut cbs = Vec::new();
                        self.callbacks(&s, f, width, &mut cbs);
                        events.extend(s.events.into_iter().map(|e| (f, e)));
                        events.extend(cbs);
                    }
                }
                Seed::Field { func, width, .. } => {
                    swept = 1;
                    let s = self.flow_sweep(func, seed, width, &mut fmt, &mut info);
                    let mut cbs = Vec::new();
                    self.callbacks(&s, func, width, &mut cbs);
                    events.extend(s.events.into_iter().map(|e| (func, e)));
                    events.extend(cbs);
                }
            }
            // Children: a store's global first, then a callback hanging off it.
            let mut sites = Vec::new();
            for (f, e) in events {
                let mut node = None;
                if let Some((child, how)) = e.child
                    && grow
                {
                    // A callback found next to a store hangs off the store's global.
                    let beside = e.beside.and_then(|addr| {
                        let Seed::Field { width, .. } = child else {
                            return None;
                        };
                        ids.get(&Seed::Global { addr, width }).copied()
                    });
                    let (child_hop, parent) = match beside {
                        Some(g) => (rep.nodes[g].hop + 1, g),
                        None => (hop + 1, id),
                    };
                    if child_hop <= opts.hops {
                        node = self.flow_node(
                            &mut rep,
                            &mut ids,
                            &mut seeds,
                            crate::walk_cap(opts.max_nodes),
                            child,
                            child_hop,
                            Some(parent),
                            Some(format!("{how} at {}", self.site_label(f, e.site))),
                        );
                        if let Some(n) = node
                            && rep.nodes[n].functions == usize::MAX
                        {
                            rep.nodes[n].functions = 0;
                            queue.push_back(n);
                        }
                    }
                }
                sites.push(FlowSite {
                    rva: e.site,
                    va: self.va(e.site),
                    func_rva: f,
                    at: self.site_label(f, e.site),
                    insn: e.insn,
                    what: e.what,
                    node,
                });
            }
            sites.sort_by_key(|s| (s.node.is_none(), s.rva));
            let n = &mut rep.nodes[id];
            n.functions = swept;
            n.total_sites = sites.len();
            sites.truncate(opts.sites);
            n.sites = sites;
        }
        // Nodes never swept (past the queue when truncated) keep no functions.
        for n in &mut rep.nodes {
            if n.functions == usize::MAX {
                n.functions = 0;
            }
        }
        Ok(rep)
    }

    /// Add a node for `seed` unless known; `None` past `max_nodes`. A new node's `functions`
    /// is `usize::MAX` until it is swept.
    #[allow(clippy::too_many_arguments)]
    fn flow_node(
        &self,
        rep: &mut FlowReport,
        ids: &mut HashMap<Seed, usize>,
        seeds: &mut Vec<Seed>,
        max_nodes: usize,
        seed: Seed,
        hop: u32,
        parent: Option<usize>,
        how: Option<String>,
    ) -> Option<usize> {
        if let Some(&id) = ids.get(&seed) {
            return Some(id);
        }
        if rep.nodes.len() >= max_nodes {
            rep.nodes_truncated = true;
            return None;
        }
        let (kind, label, rva, width) = match seed {
            Seed::Global { addr, width } => (
                "global",
                format!("[{}]", self.data_label(addr)),
                addr,
                width,
            ),
            Seed::Returns { func, .. } => {
                let label = match self.getter_shape(func) {
                    Some(s) => format!("{}() = {}", self.func_label(func), s.path.render(self)),
                    None => format!("{}() returns it", self.func_label(func)),
                };
                let width = parent.map(|p| rep.nodes[p].width).unwrap_or(8);
                ("returns", label, func, width)
            }
            Seed::Field {
                func,
                arg,
                off,
                width,
            } => (
                "field",
                format!(
                    "{} [{}{}]",
                    self.func_label(func),
                    ARG_NAMES[arg as usize],
                    hex(off)
                ),
                func,
                width,
            ),
        };
        let id = rep.nodes.len();
        ids.insert(seed, id);
        seeds.push(seed);
        rep.nodes.push(FlowNode {
            id,
            hop,
            kind: kind.into(),
            label,
            rva,
            va: self.va(rva),
            width,
            parent,
            how,
            functions: usize::MAX,
            sites: Vec::new(),
            total_sites: 0,
        });
        Some(id)
    }

    /// Callbacks stored next to the globals a sweep stored the value into.
    fn callbacks(&self, s: &Sweep, f: u32, width: u32, events: &mut Vec<(u32, Event)>) {
        for e in &s.events {
            let Some((Seed::Global { addr, .. }, _)) = e.child else {
                continue;
            };
            for &(b, cb, site) in &s.fn_stores {
                if b > addr || addr - b >= CALLBACK_REACH || cb == f {
                    continue;
                }
                let off = (addr - b) as i64;
                events.push((
                    f,
                    Event {
                        site,
                        insn: String::new(),
                        what: format!(
                            "callback {} stored at {} ({})",
                            self.func_label(cb),
                            self.data_label(b),
                            self.site_label(f, site)
                        ),
                        child: Some((
                            Seed::Field {
                                func: cb,
                                arg: 0,
                                off,
                                width,
                            },
                            format!(
                                "callback stored at {} gets the object, field {}",
                                self.data_label(b),
                                hex(off)
                            ),
                        )),
                        beside: Some(addr),
                    },
                ));
            }
        }
    }

    fn flow_sweep(
        &self,
        f: u32,
        seed: Seed,
        width: u32,
        fmt: &mut iced_x86::IntelFormatter,
        info: &mut InstructionInfoFactory,
    ) -> Sweep {
        let pe = &self.pe;
        let body = self.body(f);
        let mut st: [Option<V>; 48] = [None; 48];
        let mut stack: HashMap<i64, V> = HashMap::new();
        let mut out = Sweep {
            events: Vec::new(),
            fn_stores: Vec::new(),
        };
        if let Seed::Field { arg, off, .. } = seed {
            st[gpr(ARGS[arg as usize]).unwrap()] = Some(V::Ptr(off));
        }
        let text = |ins: &Instruction, fmt: &mut iced_x86::IntelFormatter| {
            let mut s = String::new();
            fmt.format(ins, &mut s);
            s
        };
        let rva_of = |ins: &Instruction| (ins.ip() - pe.image_base) as u32;
        let get = |st: &[Option<V>; 48], r: Register| reg_slot(r).and_then(|i| st[i]);
        let loc = |ins: &Instruction, st: &[Option<V>; 48]| -> Option<Loc> {
            if ins.is_ip_rel_memory_operand() {
                return pe.ptr_to_rva(ins.ip_rel_memory_address()).map(Loc::Global);
            }
            let base = ins.memory_base();
            let d = ins.memory_displacement64() as i64;
            let indexed = ins.memory_index() != Register::None;
            if base == Register::RSP && !indexed {
                return Some(Loc::Stack(d));
            }
            if base == Register::None {
                return None;
            }
            Some(match get(st, base) {
                Some(V::Stack(s)) if !indexed => Loc::Stack(s + d),
                Some(V::GAddr(g)) => {
                    let a = (g as i64 + d) as u32;
                    if indexed {
                        Loc::GlobalIndexed(a)
                    } else {
                        Loc::Global(a)
                    }
                }
                Some(V::Ptr(k)) => Loc::Ptr {
                    rel: k - d,
                    indexed,
                },
                Some(V::Val(_)) => Loc::Value(d),
                _ => Loc::Other(base, d),
            })
        };
        // What a load of `w` bytes from `l` gives, for a global seed or a pointer.
        let load = |l: &Loc, w: i64, stack: &HashMap<i64, V>| -> Option<V> {
            match (*l, seed) {
                (Loc::Stack(s), _) => stack.get(&s).copied(),
                (Loc::Global(a), Seed::Global { addr, .. }) => {
                    let delta = addr as i64 - a as i64;
                    (0..w).contains(&delta).then_some(V::Val(delta))
                }
                (Loc::GlobalIndexed(a), Seed::Global { addr, .. }) => {
                    let delta = addr as i64 - a as i64;
                    (delta >= 0 && delta < ARRAY_REACH as i64 && delta % w.max(1) == 0)
                        .then_some(V::Val(0))
                }
                (Loc::Ptr { rel, indexed }, _) => {
                    if indexed {
                        (rel >= 0 && rel < ARRAY_REACH as i64 && rel % w.max(1) == 0)
                            .then_some(V::Val(0))
                    } else {
                        (0..w).contains(&rel).then_some(V::Val(rel))
                    }
                }
                _ => None,
            }
        };
        let width = width as i64;
        for ins in &body.insns {
            let site = rva_of(ins);
            let fc = ins.flow_control();
            let mem = (0..ins.op_count()).find(|&i| ins.op_kind(i) == OpKind::Memory);
            let l = mem.and_then(|_| loc(ins, &st));
            let mut event = |what: String, child: Option<(Seed, String)>, fmt: &mut _| {
                out.events.push(Event {
                    site,
                    insn: text(ins, fmt),
                    what,
                    child,
                    beside: None,
                });
            };
            match fc {
                FlowControl::Call | FlowControl::IndirectCall => {
                    let target =
                        matches!(ins.op0_kind(), OpKind::NearBranch64 | OpKind::NearBranch32)
                            .then(|| pe.ptr_to_rva(ins.near_branch_target()))
                            .flatten()
                            .map(|t| self.thunk_final(t));
                    let tname = match target {
                        Some(t) => match pe.iat_by_rva.get(&t) {
                            Some(imp) => imp.to_string(),
                            None => self.func_label(t),
                        },
                        None => "an indirect call".into(),
                    };
                    for (i, r) in ARGS.iter().enumerate() {
                        match get(&st, *r) {
                            Some(V::Val(_)) => {
                                event(format!("arg {} to {tname}", ARG_NAMES[i]), None, fmt)
                            }
                            Some(V::Ptr(_)) => event(
                                format!("its address as arg {} to {tname}", ARG_NAMES[i]),
                                None,
                                fmt,
                            ),
                            _ => {}
                        }
                    }
                    match (&l, ins.op0_kind()) {
                        (Some(Loc::Value(d)), _) => {
                            event(format!("call through {}", hex(*d)), None, fmt)
                        }
                        (_, OpKind::Register)
                            if matches!(get(&st, ins.op0_register()), Some(V::Val(_))) =>
                        {
                            event("call through it".into(), None, fmt)
                        }
                        _ => {}
                    }
                    let out_slot = match seed {
                        Seed::Returns {
                            func,
                            how: Ret::Out { arg, disp },
                        } if target == Some(func) => match get(&st, ARGS[arg as usize]) {
                            Some(V::Stack(s)) => Some(s + disp),
                            _ => None,
                        },
                        _ => None,
                    };
                    for r in VOLATILE {
                        st[gpr(r).unwrap()] = None;
                    }
                    for x in &mut st[16..22] {
                        *x = None;
                    }
                    if let Seed::Returns { func, how } = seed
                        && target == Some(func)
                    {
                        match how {
                            Ret::Rax => st[0] = Some(V::Val(0)),
                            Ret::Xmm0 => st[16] = Some(V::Val(0)),
                            Ret::Out { .. } => {
                                if let Some(s) = out_slot {
                                    stack.insert(s, V::Val(0));
                                }
                            }
                        }
                        event("getter call".into(), None, fmt);
                    }
                    continue;
                }
                FlowControl::Return => {
                    if matches!(st[0], Some(V::Val(0))) {
                        event(
                            "returned".into(),
                            Some((
                                Seed::Returns {
                                    func: f,
                                    how: Ret::Rax,
                                },
                                "returned".into(),
                            )),
                            fmt,
                        );
                    }
                    st = [None; 48];
                    continue;
                }
                FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => {
                    let target =
                        matches!(ins.op0_kind(), OpKind::NearBranch64 | OpKind::NearBranch32)
                            .then(|| pe.ptr_to_rva(ins.near_branch_target()))
                            .flatten();
                    let leaves = match target {
                        Some(t) => self.function_containing(t).map(|x| x.rva) != Some(f),
                        None => true,
                    };
                    if leaves {
                        let tname = target
                            .map(|t| self.func_label(self.thunk_final(t)))
                            .unwrap_or_else(|| "an indirect jump".into());
                        for (i, r) in ARGS.iter().enumerate() {
                            match get(&st, *r) {
                                Some(V::Val(_)) => event(
                                    format!("arg {} to {tname} (tail jump)", ARG_NAMES[i]),
                                    None,
                                    fmt,
                                ),
                                Some(V::Ptr(_)) => event(
                                    format!(
                                        "its address as arg {} to {tname} (tail jump)",
                                        ARG_NAMES[i]
                                    ),
                                    None,
                                    fmt,
                                ),
                                _ => {}
                            }
                        }
                        st = [None; 48];
                    }
                    continue;
                }
                _ => {}
            }
            // Stores.
            if ins.op0_kind() == OpKind::Memory {
                let src = (ins.op_count() > 1 && ins.op1_kind() == OpKind::Register)
                    .then(|| get(&st, ins.op1_register()))
                    .flatten();
                let plain_store = is_move(ins.mnemonic());
                match l {
                    Some(Loc::Stack(s)) => match src.filter(|_| plain_store) {
                        Some(v) => {
                            stack.insert(s, v);
                        }
                        None => {
                            stack.remove(&s);
                        }
                    },
                    Some(Loc::Global(a)) if plain_store => match src {
                        Some(V::Val(delta)) if writable(pe, a) => {
                            let at = (a as i64 + delta) as u32;
                            event(
                                format!("store {}", self.data_label(at)),
                                Some((
                                    Seed::Global {
                                        addr: at,
                                        width: width as u32,
                                    },
                                    "stored".into(),
                                )),
                                fmt,
                            );
                        }
                        Some(V::Fn(cb)) => out.fn_stores.push((a, cb, site)),
                        Some(V::Ptr(_)) => event(
                            format!("its address stored at {}", self.data_label(a)),
                            None,
                            fmt,
                        ),
                        _ => {}
                    },
                    Some(Loc::Value(d)) => {
                        event(format!("write through it at {}", hex(d)), None, fmt)
                    }
                    Some(Loc::Other(b, d)) if matches!(src, Some(V::Val(_))) && plain_store => {
                        event(
                            format!(
                                "store [{}{}]",
                                format!("{b:?}").to_ascii_lowercase(),
                                hex(d)
                            ),
                            None,
                            fmt,
                        )
                    }
                    _ => {}
                }
                continue;
            }
            // Register writes.
            let new: Option<V> = match ins.mnemonic() {
                Mnemonic::Lea => match l {
                    _ if ins.is_ip_rel_memory_operand() => {
                        let t = pe.ptr_to_rva(ins.ip_rel_memory_address());
                        match t {
                            Some(t) if self.function_at(t).is_some() => Some(V::Fn(t)),
                            Some(t) => match seed {
                                Seed::Global { addr, .. }
                                    if t <= addr && addr - t < GETTER_REACH =>
                                {
                                    Some(V::Ptr((addr - t) as i64))
                                }
                                _ => writable(pe, t).then_some(V::GAddr(t)),
                            },
                            None => None,
                        }
                    }
                    Some(Loc::Stack(s)) => Some(V::Stack(s)),
                    Some(Loc::Global(a)) => Some(V::GAddr(a)),
                    Some(Loc::Ptr {
                        rel,
                        indexed: false,
                    }) => Some(V::Ptr(rel)),
                    Some(Loc::Value(d)) => {
                        event(format!("address of {}", hex(d)), None, fmt);
                        None
                    }
                    _ => None,
                },
                m if mem.is_some() => {
                    let w = ins.memory_size().size() as i64;
                    match &l {
                        Some(Loc::Value(d)) => {
                            event(format!("deref {}", hex(*d)), None, fmt);
                            None
                        }
                        Some(lc) if is_move(m) || matches!(m, Mnemonic::Movsxd) => {
                            let v = load(lc, w, &stack);
                            if matches!(v, Some(V::Val(_))) && !matches!(lc, Loc::Stack(_)) {
                                if w < width.min(8) {
                                    None
                                } else {
                                    event("load".into(), None, fmt);
                                    v
                                }
                            } else {
                                v
                            }
                        }
                        _ => None,
                    }
                }
                m if is_move(m) && ins.op1_kind() == OpKind::Register => {
                    let v = get(&st, ins.op1_register());
                    let wide =
                        ins.op0_register().is_vector_register() || ins.op0_register().size() == 8;
                    v.filter(|_| wide)
                }
                Mnemonic::Add | Mnemonic::Sub
                    if matches!(
                        ins.op1_kind(),
                        OpKind::Immediate8to64 | OpKind::Immediate32to64
                    ) =>
                {
                    let imm = ins.immediate(1) as i64;
                    let imm = if ins.mnemonic() == Mnemonic::Sub {
                        -imm
                    } else {
                        imm
                    };
                    match get(&st, ins.op0_register()) {
                        Some(V::Ptr(k)) => Some(V::Ptr(k - imm)),
                        Some(V::GAddr(g)) => Some(V::GAddr((g as i64 + imm) as u32)),
                        Some(V::Stack(s)) => Some(V::Stack(s + imm)),
                        _ => None,
                    }
                }
                _ => {
                    if let Some(Loc::Value(d)) = l {
                        event(format!("deref {}", hex(d)), None, fmt);
                    }
                    None
                }
            };
            // Everything the instruction writes is forgotten, then its result recorded.
            let opts = InstructionInfoOptions::NO_MEMORY_USAGE;
            for u in info.info_options(ins, opts).used_registers() {
                if matches!(
                    u.access(),
                    OpAccess::Write
                        | OpAccess::CondWrite
                        | OpAccess::ReadWrite
                        | OpAccess::ReadCondWrite
                ) && let Some(i) = reg_slot(u.register())
                {
                    st[i] = None;
                }
            }
            if ins.op0_kind() == OpKind::Register
                && let Some(i) = reg_slot(ins.op0_register())
            {
                st[i] = new;
            }
        }
        // A function that only passes on an address near the global, without touching the
        // value, most likely means a neighbouring object.
        if out.events.iter().all(|e| e.what.starts_with("its address")) {
            out.events.clear();
        }
        out
    }
}
