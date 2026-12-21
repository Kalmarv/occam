//! Where a function's pointers to globals go: the memory it reads and writes at a global's
//! address plus an offset, either directly (`[rip+g]`) or through a register holding `&g + n`.
//! The register gets that address from a `lea`, a `mov` of the address, a copy or an added
//! constant. It may also be an argument the function passes to a callee, or a callee's return
//! value. An unknown index added to such a register (`[rcx+rax*8+0x10]`, `[rdx+rcx+0xc]`
//! with either register holding the address, `add rcx, rax`) makes it an element of an array
//! of records at `&g + n`: its stride is the index's scale times what the index is known to be
//! a multiple of (`imul rax, rax, 0x58`, `shl rax, 4`), 1 when nothing is known. Also tracked:
//! the addresses it lets go where they can't be followed (stored, pushed, passed to an import
//! or an indirect call).
//!
//! A forward dataflow over the function's blocks; at a join a register keeps its value only if
//! every path agrees. Callees are summarised the same way, with their arguments as symbolic
//! bases, to a fixed depth.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory,
    InstructionInfoOptions, Mnemonic, OpAccess, OpKind, Register,
};

use anyhow::Result;

use crate::cfg::{Cfg, gpr};
use crate::db::BinDb;
use crate::deps::writable;
use crate::pe::PeBinary;
use crate::query::XrefHit;

/// How deep callee summaries go; past it, a pointer passed to a call escapes.
const MAX_DEPTH: u32 = 4;
/// Callees this small are summarised for what they return even when passed no pointer.
const GETTER_BYTES: u32 = 128;

/// A function's decoded instructions and its loops (`(head, back-edge)` spans).
pub(crate) struct Body {
    pub insns: Vec<Instruction>,
    pub loops: Vec<(u64, u64)>,
}

/// What a pointer is relative to: a global, or one of the function's register arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Base {
    Global(u32),
    Arg(u8),
}

/// Where a pointer was computed: `(function, site)`.
pub(crate) type Origin = Option<(u32, u32)>;

#[derive(Clone, Copy, Debug)]
enum Val {
    /// `base + off`, plus any multiple of `stride` when it is not 0 (an element of an array).
    Ptr {
        base: Base,
        off: i64,
        stride: u32,
        via: Origin,
    },
    // The contents of a global, distinct from a pointer to its storage.
    Loaded(u32),
    Const(u64),
    /// An unknown multiple of this (an index scaled to a record size).
    Multiple(u64),
}

/// The stride of `a` elements of `b` elements: their greatest common divisor, 0 being "exact".
fn gcd(a: u64, b: u64) -> u64 {
    if b == 0 { a } else { gcd(b, a % b) }
}

/// A register's value where paths join (`old` is what it held so far): kept if every path
/// agrees. Numbers keep what they are all multiples of (an index that is 0 on entry to a loop
/// and scaled inside it); pointers into one object become its elements from the lowest offset,
/// as far apart as their offsets and strides allow (a pointer stepped by a record size in a
/// loop). An offset may drop only once, so that a loop stepping down stops.
fn meet(old: Option<Val>, new: Option<Val>) -> Option<Val> {
    if old == new {
        return old;
    }
    match (old?, new?) {
        (Val::Const(a) | Val::Multiple(a), Val::Const(b) | Val::Multiple(b)) => {
            let k = gcd(a, b);
            (k > 1).then_some(Val::Multiple(k))
        }
        (
            Val::Ptr {
                base,
                off,
                stride,
                via,
            },
            Val::Ptr {
                base: b2,
                off: o2,
                stride: s2,
                ..
            },
        ) if base == b2 && (o2 >= off || stride == 0) => {
            let k = gcd(gcd(stride as u64, s2 as u64), off.abs_diff(o2));
            Some(Val::Ptr {
                base,
                off: off.min(o2),
                stride: u32::try_from(k).ok()?.max(1),
                via,
            })
        }
        _ => None,
    }
}

/// What an index register adds, times `scale`: a constant, or a multiple of a stride (1 when
/// unknown). `None` when it holds a pointer.
fn index_term(v: Option<Val>, scale: u64) -> Option<Result<i64, u64>> {
    match v {
        Some(Val::Ptr { .. }) => None,
        Some(Val::Const(c)) => Some(Ok((c as i64).wrapping_mul(scale as i64))),
        Some(Val::Multiple(k)) => Some(Err(k.saturating_mul(scale))),
        _ => Some(Err(scale)),
    }
}

/// `p` plus an index term: an exact offset, or an array element.
fn add_index(p: (Base, i64, u32, Origin), term: Result<i64, u64>) -> (Base, i64, u32, Origin) {
    let (base, off, stride, via) = p;
    match term {
        Ok(c) => (base, off.wrapping_add(c), stride, via),
        Err(k) => {
            let s = gcd(stride as u64, k);
            (base, off, u32::try_from(s).unwrap_or(1).max(1), via)
        }
    }
}

/// Whether an access of `width` bytes at `start`, plus any non-negative multiple of `stride`
/// when it is not 0, can overlap `[rva, rva + size)`.
pub(crate) fn covers(start: i64, stride: u32, width: u32, rva: u32, size: u32) -> bool {
    let (lo, hi) = (rva as i64, rva as i64 + size.max(1) as i64);
    if start >= hi {
        return false;
    }
    let last = if stride == 0 {
        start
    } else {
        start + (hi - 1 - start) / stride as i64 * stride as i64
    };
    last + width.max(1) as i64 > lo
}

/// [`BinDb::table_may_reach`], remembered by table start for one target.
#[derive(Default)]
pub(crate) struct TableReach(HashMap<u32, bool>);

impl TableReach {
    /// Whether the elements of a table starting at `start` may reach `rva`.
    pub(crate) fn ok(&mut self, db: &BinDb, start: u32, rva: u32) -> Result<bool> {
        if let Some(&ok) = self.0.get(&start) {
            return Ok(ok);
        }
        let ok = db.table_may_reach(start, rva)?;
        self.0.insert(start, ok);
        Ok(ok)
    }
}

/// The first element of a `width`-byte access at `start` plus multiples of `stride` (not 0)
/// that reaches past `rva`: its index, and where it starts from `rva` (0 when it starts
/// below). For an access that covers `rva`'s bytes ([`covers`]), that element covers some.
pub(crate) fn element(start: i64, stride: u32, width: u32, rva: u32) -> Option<(u64, u32)> {
    if stride == 0 {
        return None;
    }
    // Element k reaches past `rva` when start + k*stride + width > rva.
    let below = rva as i64 - start - width.max(1) as i64;
    let k = if below < 0 {
        0
    } else {
        below / stride as i64 + 1
    };
    let at = start + k * stride as i64;
    Some((k as u64, u32::try_from(at - rva as i64).unwrap_or(0)))
}

impl PartialEq for Val {
    fn eq(&self, o: &Self) -> bool {
        match (self, o) {
            (
                Val::Ptr {
                    base, off, stride, ..
                },
                Val::Ptr {
                    base: b2,
                    off: o2,
                    stride: s2,
                    ..
                },
            ) => base == b2 && off == o2 && stride == s2,
            (Val::Loaded(a), Val::Loaded(b)) => a == b,
            (Val::Const(a), Val::Const(b)) | (Val::Multiple(a), Val::Multiple(b)) => a == b,
            _ => false,
        }
    }
}

type State = [Option<Val>; 16];

/// A read or write of `width` bytes at `base + off`.
#[derive(Clone, Debug)]
pub(crate) struct MemUse {
    /// The function the instruction is in (a callee's, for a pointer passed to it).
    pub func: u32,
    pub site: u32,
    pub base: Base,
    pub off: i64,
    /// Not 0: at `base + off` plus an unknown multiple of this (an element of an array of
    /// records, `[rcx+rax*8+0x10]`).
    pub stride: u32,
    pub width: u32,
    pub read: bool,
    pub write: bool,
    /// The constant a write stores.
    pub value: Option<u64>,
    /// Where the pointer was computed; `None` for a direct `[rip+g]` access.
    pub via: Origin,
}

/// `base + off` let go at `site` where it can't be followed.
#[derive(Clone, Debug)]
pub(crate) struct Escape {
    pub func: u32,
    pub site: u32,
    pub base: Base,
    pub off: i64,
}

#[derive(Debug, Default)]
pub(crate) struct Analysis {
    pub uses: Vec<MemUse>,
    pub escapes: Vec<Escape>,
    /// What every `ret` returns in `rax`, when they agree.
    returns: Option<Val>,
    /// Not analysed (a cycle, or past `MAX_DEPTH`): pointers passed in escape.
    opaque: bool,
}

impl Analysis {
    pub fn returns_loaded(&self) -> Option<u32> {
        if let Some(Val::Loaded(addr)) = self.returns {
            Some(addr)
        } else {
            None
        }
    }

    /// The global address the function returns, if it always returns the same one.
    pub fn returns_global(&self) -> Option<u32> {
        match self.returns {
            Some(Val::Ptr {
                base: Base::Global(g),
                off,
                stride: 0,
                ..
            }) => u32::try_from(g as i64 + off).ok(),
            _ => None,
        }
    }
}

/// Analyses and decoded bodies, cached per function.
pub(crate) struct Pointers<'a> {
    db: &'a BinDb,
    /// By function and the arguments followed (bit `i`: the `i`th register argument).
    memo: HashMap<(u32, u8), Rc<Analysis>>,
    busy: HashSet<(u32, u8)>,
    bodies: HashMap<u32, Rc<Body>>,
    /// A call target's function (through thunks), and whether it is small enough to be a
    /// getter.
    callees: HashMap<u32, (Option<u32>, bool)>,
    info: InstructionInfoFactory,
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

fn mask(v: u64, bytes: u32) -> u64 {
    if bytes >= 8 {
        v
    } else {
        v & ((1u64 << (bytes * 8)) - 1)
    }
}

/// The low `bytes` of `v`, sign-extended to 64 bits.
fn sign_extend(v: u64, bytes: u32) -> u64 {
    if bytes >= 8 {
        return v;
    }
    let shift = 64 - bytes * 8;
    (((v << shift) as i64) >> shift) as u64
}

/// `returns` across `ret`s: unset, one value, or disagreement.
#[derive(Clone, Copy, PartialEq)]
enum Ret {
    Unset,
    One(Val),
    Mixed,
}

impl<'a> Pointers<'a> {
    pub fn new(db: &'a BinDb) -> Self {
        Self {
            db,
            memo: HashMap::new(),
            busy: HashSet::new(),
            bodies: HashMap::new(),
            callees: HashMap::new(),
            info: InstructionInfoFactory::new(),
        }
    }

    pub fn body(&mut self, f: u32) -> Rc<Body> {
        if let Some(b) = self.bodies.get(&f) {
            return b.clone();
        }
        let b = Rc::new(self.db.body(f));
        self.bodies.insert(f, b.clone());
        b
    }

    /// What `f` does with pointers to globals.
    pub fn analyze(&mut self, f: u32) -> Rc<Analysis> {
        self.analyze_at(f, 0, 0)
    }

    /// `args`: also follow the pointers passed in these of `rcx`, `rdx`, `r8`, `r9` (a callee
    /// summary).
    fn analyze_at(&mut self, f: u32, depth: u32, args: u8) -> Rc<Analysis> {
        if let Some(a) = self.memo.get(&(f, args)) {
            return a.clone();
        }
        if depth > MAX_DEPTH || !self.busy.insert((f, args)) {
            return Rc::new(Analysis {
                opaque: true,
                ..Default::default()
            });
        }
        let a = Rc::new(self.run(f, depth, args));
        self.busy.remove(&(f, args));
        self.memo.insert((f, args), a.clone());
        a
    }

    fn run(&mut self, f: u32, depth: u32, args: u8) -> Analysis {
        let body = self.body(f);
        let insns = &body.insns;
        let mut a = Analysis::default();
        if insns.is_empty() {
            return a;
        }
        let cfg = Cfg::build(insns, self.db.va(f), &mut self.info);
        let mut start: State = [None; 16];
        for (i, r) in ARGS
            .iter()
            .enumerate()
            .filter(|(i, _)| args & (1 << i) != 0)
        {
            start[gpr(*r).unwrap()] = Some(Val::Ptr {
                base: Base::Arg(i as u8),
                off: 0,
                stride: 0,
                via: None,
            });
        }
        let mut ret = Ret::Unset;
        let states = cfg.solve(
            start,
            [None; 16],
            |old, new| {
                let mut m = *old;
                for (r, v) in m.iter_mut().enumerate() {
                    *v = meet(*v, new[r]);
                }
                m
            },
            |b, st| {
                let (lo, hi) = cfg.blocks[b];
                for (k, ins) in insns.iter().enumerate().take(hi).skip(lo) {
                    self.step(f, ins, cfg.regs[k], cfg.tail[k], st, None, &mut ret, depth);
                }
            },
        );
        ret = Ret::Unset;
        for (b, st) in states.into_iter().enumerate() {
            let mut st = st;
            let (lo, hi) = cfg.blocks[b];
            // Vector registers zeroed in this block (bit `n`: `xmmn`).
            let mut zeroed = 0u32;
            for (k, ins) in insns.iter().enumerate().take(hi).skip(lo) {
                let known = a.uses.len();
                self.step(
                    f,
                    ins,
                    cfg.regs[k],
                    cfg.tail[k],
                    &mut st,
                    Some(&mut a),
                    &mut ret,
                    depth,
                );
                if zeroed != 0
                    && stored_vector(ins).is_some_and(|r| zeroed & (1 << r.number()) != 0)
                {
                    for u in a.uses[known..].iter_mut().filter(|u| u.write) {
                        u.value = Some(0);
                    }
                }
                self.zeroed_vectors(ins, &mut zeroed);
            }
        }
        a.returns = match ret {
            Ret::One(v) => Some(v),
            _ => None,
        };
        let mut seen = HashSet::new();
        a.uses
            .retain(|u| seen.insert((u.func, u.site, u.base, u.off, u.stride, u.read, u.write)));
        let mut seen = HashSet::new();
        a.escapes
            .retain(|e| seen.insert((e.func, e.site, e.base, e.off)));
        a
    }

    /// One instruction's effect on the vector registers known to hold zero.
    fn zeroed_vectors(&mut self, ins: &Instruction, zeroed: &mut u32) {
        if let Some(r) = vector_zeroing(ins) {
            *zeroed |= 1 << r.number();
        } else if matches!(
            ins.flow_control(),
            FlowControl::Call | FlowControl::IndirectCall
        ) {
            *zeroed = 0;
        } else if *zeroed != 0 {
            for u in self.info.info(ins).used_registers() {
                if u.register().is_vector_register()
                    && !matches!(u.access(), OpAccess::Read | OpAccess::CondRead)
                {
                    *zeroed &= !(1 << u.register().number());
                }
            }
        }
    }

    /// One instruction's effect on `st`, recording uses and escapes into `rec`.
    #[allow(clippy::too_many_arguments)]
    fn step(
        &mut self,
        f: u32,
        ins: &Instruction,
        regs: (u16, u16),
        tail: bool,
        st: &mut State,
        mut rec: Option<&mut Analysis>,
        ret: &mut Ret,
        depth: u32,
    ) {
        let db = self.db;
        let pe = &db.pe;
        let Some(site) = pe.ptr_to_rva(ins.ip()) else {
            return;
        };
        let escape = |rec: &mut Option<&mut Analysis>, v: Val| {
            if let (Some(a), Val::Ptr { base, off, .. }) = (rec.as_deref_mut(), v) {
                a.escapes.push(Escape {
                    func: f,
                    site,
                    base,
                    off,
                });
            }
        };
        let global = |va: u64| pe.ptr_to_rva(va).filter(|&g| writable(pe, g));
        let mnem = ins.mnemonic();
        let mut allowed = [false; 16];
        // The register this instruction sets to a tracked value, if any.
        let mut defined: Option<(usize, Option<Val>)> = None;
        let dest = (ins.op_count() > 0 && ins.op0_kind() == OpKind::Register)
            .then(|| ins.op0_register())
            .filter(|r| r.full_register().is_gpr64());
        let dest64 = dest.filter(|r| r.is_gpr64()).and_then(gpr);

        if let Some(n) = (0..ins.op_count()).find(|&n| ins.op_kind(n) == OpKind::Memory) {
            let target = if ins.is_ip_rel_memory_operand() {
                global(ins.ip_rel_memory_address()).map(|g| (Base::Global(g), 0i64, 0u32, None))
            } else {
                // Either register may hold the pointer (the index only unscaled); the other
                // adds a constant or an array index.
                let term = |r: Register, scale: u64| match r {
                    Register::None => Some(Ok(0)),
                    r => match gpr(r) {
                        Some(i) => index_term(st[i], scale),
                        None => Some(Err(scale)),
                    },
                };
                let ptr = |r: Register| match gpr(r).and_then(|i| st[i].map(|v| (i, v))) {
                    Some((
                        i,
                        Val::Ptr {
                            base,
                            off,
                            stride,
                            via,
                        },
                    )) => Some((i, (base, off, stride, via))),
                    _ => None,
                };
                let scale = ins.memory_index_scale() as u64;
                let found = match (ptr(ins.memory_base()), ptr(ins.memory_index())) {
                    (Some((i, p)), None) => term(ins.memory_index(), scale).map(|t| (i, p, t)),
                    (None, Some((i, p))) if scale == 1 => {
                        term(ins.memory_base(), 1).map(|t| (i, p, t))
                    }
                    _ => None,
                };
                found.map(|(i, p, t)| {
                    allowed[i] = true;
                    let (base, off, stride, via) = add_index(p, t);
                    (base, off + ins.memory_displacement64() as i64, stride, via)
                })
            };
            if mnem == Mnemonic::Mov
                && n == 1
                && let Some(d) = dest64
                && let Some((Base::Global(g), off, 0, _)) = target
            {
                defined = Some((d, u32::try_from(g as i64 + off).ok().map(Val::Loaded)));
            }
            if mnem == Mnemonic::Lea {
                if let Some(d) = dest.filter(|r| r.size() >= 4).and_then(gpr) {
                    let v = match target {
                        Some((base, off, stride, via)) if dest64.is_some() => Some(Val::Ptr {
                            base,
                            off,
                            stride,
                            via: via.or(Some((f, site))),
                        }),
                        Some(_) => None,
                        None => lea_multiple(ins, st),
                    };
                    defined = Some((d, v));
                }
            } else if let Some((base, off, stride, via)) = target
                && rec.is_some()
            {
                let opts = InstructionInfoOptions::NO_REGISTER_USAGE
                    | InstructionInfoOptions::NO_MEMORY_USAGE;
                let access = self.info.info_options(ins, opts).op_access(n);
                let read = matches!(
                    access,
                    OpAccess::Read
                        | OpAccess::CondRead
                        | OpAccess::ReadWrite
                        | OpAccess::ReadCondWrite
                );
                let write = matches!(
                    access,
                    OpAccess::Write
                        | OpAccess::CondWrite
                        | OpAccess::ReadWrite
                        | OpAccess::ReadCondWrite
                );
                let width = ins.memory_size().size() as u32;
                let value = (write
                    && n == 0
                    && (matches!(mnem, Mnemonic::Mov | Mnemonic::Xchg) || and_zero(ins)))
                .then(|| match ins.op1_kind() {
                    _ if and_zero(ins) => Some(0),
                    OpKind::Register => match gpr(ins.op1_register()).and_then(|r| st[r]) {
                        Some(Val::Const(c)) => Some(c),
                        _ => None,
                    },
                    OpKind::Immediate8
                    | OpKind::Immediate16
                    | OpKind::Immediate32
                    | OpKind::Immediate8to32
                    | OpKind::Immediate32to64 => Some(ins.immediate(1)),
                    _ => None,
                })
                .flatten()
                .map(|v| mask(v, width));
                if let Some(a) = rec.as_deref_mut()
                    && (read || write)
                {
                    a.uses.push(MemUse {
                        func: f,
                        site,
                        base,
                        off,
                        stride,
                        width: width.max(1),
                        read,
                        write,
                        value,
                        via,
                    });
                }
            }
        }

        let flow = ins.flow_control();
        if matches!(flow, FlowControl::Call | FlowControl::IndirectCall)
            || tail
            || (flow == FlowControl::IndirectBranch && ins.is_ip_rel_memory_operand())
        {
            self.call(f, site, ins, st, &mut rec, depth);
            return;
        }
        if flow == FlowControl::Return {
            let r = st[0];
            *ret = match (*ret, r) {
                (Ret::Unset, Some(v)) => Ret::One(v),
                (Ret::One(old), Some(v)) if old == v => Ret::One(old),
                _ => Ret::Mixed,
            };
            return;
        }

        // An immediate holding a global's address.
        for n in 0..ins.op_count() {
            if !matches!(
                ins.op_kind(n),
                OpKind::Immediate64 | OpKind::Immediate32to64
            ) {
                continue;
            }
            if let Some(g) = global(ins.immediate(n)) {
                let v = Val::Ptr {
                    base: Base::Global(g),
                    off: 0,
                    stride: 0,
                    via: Some((f, site)),
                };
                match dest64 {
                    Some(d) if mnem == Mnemonic::Mov => defined = Some((d, Some(v))),
                    _ => escape(&mut rec, v),
                }
            }
        }

        match mnem {
            Mnemonic::Mov if defined.is_none() => {
                if let Some(d) = dest.and_then(gpr) {
                    let size = dest.unwrap().size() as u32;
                    let v = match ins.op1_kind() {
                        OpKind::Register => {
                            let s = gpr(ins.op1_register());
                            if let Some(s) = s {
                                allowed[s] = true;
                            }
                            match (s.and_then(|s| st[s]), size) {
                                (Some(v @ (Val::Ptr { .. } | Val::Loaded(_))), 8)
                                    if ins.op1_register().is_gpr64() =>
                                {
                                    Some(v)
                                }
                                (Some(Val::Const(c)), 4 | 8) => Some(Val::Const(mask(c, size))),
                                (Some(v @ Val::Multiple(_)), 4 | 8) => Some(v),
                                _ => None,
                            }
                        }
                        OpKind::Immediate8
                        | OpKind::Immediate16
                        | OpKind::Immediate32
                        | OpKind::Immediate8to32
                        | OpKind::Immediate32to64
                        | OpKind::Immediate64
                            if size >= 4 =>
                        {
                            Some(Val::Const(mask(ins.immediate(1), size)))
                        }
                        _ => None,
                    };
                    defined = Some((d, v));
                }
            }
            Mnemonic::Xor
                if ins.op_count() == 2
                    && ins.op1_kind() == OpKind::Register
                    && dest.is_some_and(|d| d == ins.op1_register() && d.size() >= 4) =>
            {
                let d = gpr(dest.unwrap()).unwrap();
                allowed[d] = true;
                defined = Some((d, Some(Val::Const(0))));
            }
            Mnemonic::Add | Mnemonic::Sub
                if dest64.is_some()
                    && matches!(
                        ins.op1_kind(),
                        OpKind::Immediate8to64 | OpKind::Immediate32to64
                    ) =>
            {
                let d = dest64.unwrap();
                allowed[d] = true;
                let k = ins.immediate(1) as i64;
                defined = Some((
                    d,
                    match st[d] {
                        Some(Val::Ptr {
                            base,
                            off,
                            stride,
                            via,
                        }) => Some(Val::Ptr {
                            base,
                            off: if mnem == Mnemonic::Add {
                                off + k
                            } else {
                                off - k
                            },
                            stride,
                            via,
                        }),
                        _ => None,
                    },
                ));
            }
            // A pointer plus an index register: an array element.
            Mnemonic::Add
                if dest64.is_some()
                    && ins.op1_kind() == OpKind::Register
                    && ins.op1_register().is_gpr64() =>
            {
                let (d, s) = (dest64.unwrap(), gpr(ins.op1_register()).unwrap());
                let as_ptr = |v: Option<Val>| match v {
                    Some(Val::Ptr {
                        base,
                        off,
                        stride,
                        via,
                    }) => Some((base, off, stride, via)),
                    _ => None,
                };
                let sum = match (as_ptr(st[d]), as_ptr(st[s])) {
                    (Some(p), None) => Some((d, p, st[s])),
                    (None, Some(p)) => Some((s, p, st[d])),
                    _ => None,
                };
                if let Some((r, p, other)) = sum
                    && let Some(t) = index_term(other, 1)
                {
                    allowed[r] = true;
                    let (base, off, stride, via) = add_index(p, t);
                    defined = Some((
                        d,
                        Some(Val::Ptr {
                            base,
                            off,
                            stride,
                            via,
                        }),
                    ));
                }
            }
            // An index scaled to a record size.
            Mnemonic::Imul | Mnemonic::Shl
                if dest.is_some_and(|r| r.size() >= 4) && ins.op_count() >= 2 =>
            {
                let d = gpr(dest.unwrap()).unwrap();
                let factor = |v: Option<Val>| match v {
                    Some(Val::Const(c)) => c,
                    Some(Val::Multiple(k)) => k,
                    _ => 1,
                };
                let imm = |n: u32| {
                    matches!(
                        ins.op_kind(n),
                        OpKind::Immediate8
                            | OpKind::Immediate8to32
                            | OpKind::Immediate8to64
                            | OpKind::Immediate32
                            | OpKind::Immediate32to64
                    )
                    .then(|| ins.immediate(n))
                };
                let src = |n: u32| match ins.op_kind(n) {
                    OpKind::Register => factor(gpr(ins.op_register(n)).and_then(|r| st[r])),
                    _ => 1,
                };
                let k = match (mnem, ins.op_count()) {
                    (Mnemonic::Shl, 2) => imm(1)
                        .filter(|&n| n < 32)
                        .map(|n| factor(st[d]).saturating_mul(1 << n)),
                    (Mnemonic::Imul, 3) => {
                        imm(2).map(|c| src(1).saturating_mul((c as i64).unsigned_abs()))
                    }
                    (Mnemonic::Imul, 2) => Some(factor(st[d]).saturating_mul(src(1))),
                    _ => None,
                };
                match k {
                    Some(0) => defined = Some((d, Some(Val::Const(0)))),
                    Some(k) if k > 1 => defined = Some((d, Some(Val::Multiple(k)))),
                    _ => {}
                }
            }
            // A number widened (`movsxd rcx, ecx` after `imul ecx, ecx, 0x58`): a constant is
            // extended, a multiple of a 32-bit index stays one.
            Mnemonic::Movsxd | Mnemonic::Movsx | Mnemonic::Movzx
                if ins.op1_kind() == OpKind::Register && dest.is_some_and(|d| d.size() >= 4) =>
            {
                let d = dest.unwrap();
                let src = ins.op1_register();
                let bytes = src.size() as u32;
                let v = match gpr(src).and_then(|s| st[s]) {
                    Some(Val::Const(c)) => Some(Val::Const(mask(
                        if mnem == Mnemonic::Movzx {
                            mask(c, bytes)
                        } else {
                            sign_extend(c, bytes)
                        },
                        d.size() as u32,
                    ))),
                    Some(v @ Val::Multiple(_)) if bytes >= 4 => Some(v),
                    _ => None,
                };
                defined = Some((gpr(d).unwrap(), v));
            }
            Mnemonic::Cdqe => {
                let v = match st[0] {
                    Some(Val::Const(c)) => Some(Val::Const(sign_extend(c, 4))),
                    Some(v @ Val::Multiple(_)) => Some(v),
                    _ => None,
                };
                defined = Some((0, v));
            }
            // Comparing a pointer doesn't let it go.
            Mnemonic::Cmp | Mnemonic::Test => allowed = [true; 16],
            _ => {}
        }

        // Any other read of a tracked pointer lets it go; any write forgets the register.
        let (reads, writes) = regs;
        for r in 0..16 {
            if reads & (1 << r) != 0
                && !allowed[r]
                && let Some(v) = st[r]
            {
                escape(&mut rec, v);
            }
            if writes & (1 << r) != 0 {
                st[r] = None;
            }
        }
        if let Some((d, v)) = defined {
            st[d] = v;
        }
    }

    /// A call (or tail jump): what the callee does with pointers passed in `rcx`, `rdx`, `r8`,
    /// `r9`, and what it returns.
    fn call(
        &mut self,
        f: u32,
        site: u32,
        ins: &Instruction,
        st: &mut State,
        rec: &mut Option<&mut Analysis>,
        depth: u32,
    ) {
        let db = self.db;
        let target = matches!(ins.op0_kind(), OpKind::NearBranch64 | OpKind::NearBranch32)
            .then(|| db.pe.ptr_to_rva(ins.near_branch_target()))
            .flatten();
        let (callee, small) = match target {
            None => (None, false),
            Some(t) => *self.callees.entry(t).or_insert_with(|| {
                let t = db.thunk_final(t);
                let c = (!db.pe.iat_by_rva.contains_key(&t))
                    .then(|| db.function_at(t))
                    .flatten();
                (
                    c.as_ref().map(|r| r.rva),
                    c.is_some_and(|r| r.end_rva.saturating_sub(r.rva) <= GETTER_BYTES),
                )
            }),
        };
        let args: Vec<Option<Val>> = ARGS.iter().map(|r| st[gpr(*r).unwrap()]).collect();
        // Summarise the callee when it gets a pointer, or is small enough to be a getter.
        let passes = args
            .iter()
            .enumerate()
            .filter(|(_, v)| matches!(v, Some(Val::Ptr { .. })))
            .fold(0u8, |m, (i, _)| m | 1 << i);
        let summary = callee
            .filter(|&c| passes != 0 || small || self.memo.contains_key(&(c, 0)))
            .map(|c| self.analyze_at(c, depth + 1, passes));
        if let Some(a) = rec.as_deref_mut() {
            for (i, v) in args.iter().enumerate() {
                let Some(Val::Ptr {
                    base,
                    off,
                    stride,
                    via,
                }) = *v
                else {
                    continue;
                };
                match &summary {
                    Some(s) if !s.opaque => {
                        for u in s.uses.iter().filter(|u| u.base == Base::Arg(i as u8)) {
                            a.uses.push(MemUse {
                                base,
                                off: off + u.off,
                                stride: gcd(stride as u64, u.stride as u64) as u32,
                                via: u.via.or(via),
                                ..u.clone()
                            });
                        }
                        for e in s.escapes.iter().filter(|e| e.base == Base::Arg(i as u8)) {
                            a.escapes.push(Escape {
                                base,
                                off: off + e.off,
                                ..e.clone()
                            });
                        }
                    }
                    _ => a.escapes.push(Escape {
                        func: f,
                        site,
                        base,
                        off,
                    }),
                }
            }
        }
        for r in VOLATILE {
            st[gpr(r).unwrap()] = None;
        }
        st[0] = match summary.as_deref().and_then(|s| s.returns) {
            Some(Val::Ptr {
                base: Base::Arg(i),
                off,
                stride,
                ..
            }) => match args.get(i as usize).copied().flatten() {
                Some(Val::Ptr {
                    base,
                    off: o,
                    stride: s2,
                    via,
                }) => Some(Val::Ptr {
                    base,
                    off: o + off,
                    stride: gcd(stride as u64, s2 as u64) as u32,
                    via,
                }),
                _ => None,
            },
            Some(Val::Ptr {
                base,
                off,
                stride,
                via,
            }) => Some(Val::Ptr {
                base,
                off,
                stride,
                via: via.or(Some((f, site))),
            }),
            other => other,
        };
    }
}

/// `and [mem], 0`, how compilers clear memory when optimising for size.
fn and_zero(ins: &Instruction) -> bool {
    ins.mnemonic() == Mnemonic::And
        && ins.op0_kind() == OpKind::Memory
        && ins.op1_kind() != OpKind::Register
        && ins.immediate(1) == 0
}

/// The vector register an `xorps x, x` or the like sets to zero.
fn vector_zeroing(ins: &Instruction) -> Option<Register> {
    let n = ins.op_count();
    (matches!(
        ins.mnemonic(),
        Mnemonic::Xorps
            | Mnemonic::Xorpd
            | Mnemonic::Pxor
            | Mnemonic::Vxorps
            | Mnemonic::Vxorpd
            | Mnemonic::Vpxor
    ) && (0..n).all(|i| ins.op_kind(i) == OpKind::Register)
        && ins.op_register(n - 1) == ins.op_register(n - 2)
        && ins.op0_register().is_vector_register())
    .then(|| ins.op0_register())
}

/// The vector register a plain store (`movups [mem], x`) writes to memory.
fn stored_vector(ins: &Instruction) -> Option<Register> {
    (matches!(
        ins.mnemonic(),
        Mnemonic::Movups
            | Mnemonic::Movaps
            | Mnemonic::Movupd
            | Mnemonic::Movapd
            | Mnemonic::Movdqu
            | Mnemonic::Movdqa
            | Mnemonic::Movq
            | Mnemonic::Movd
            | Mnemonic::Movss
            | Mnemonic::Movsd
            | Mnemonic::Movlps
            | Mnemonic::Movlpd
            | Mnemonic::Vmovups
            | Mnemonic::Vmovaps
            | Mnemonic::Vmovupd
            | Mnemonic::Vmovapd
            | Mnemonic::Vmovdqu
            | Mnemonic::Vmovdqa
            | Mnemonic::Vmovq
            | Mnemonic::Vmovd
            | Mnemonic::Vmovss
            | Mnemonic::Vmovsd
    ) && ins.op_count() == 2
        && ins.op0_kind() == OpKind::Memory
        && ins.op1_kind() == OpKind::Register)
        .then(|| ins.op1_register())
        .filter(|r| r.is_vector_register())
}

/// What `lea d, [b + x*s + disp]` without a pointer leaves when it is a known multiple of
/// more than 1: the common divisor of its terms (`lea rax, [rcx+rcx*2]` triples an index).
fn lea_multiple(ins: &Instruction, st: &State) -> Option<Val> {
    let factor = |r: Register| match gpr(r).and_then(|i| st[i]) {
        Some(Val::Const(c)) => c,
        Some(Val::Multiple(k)) => k,
        _ => 1,
    };
    let (b, x) = (ins.memory_base(), ins.memory_index());
    let ptr = |r: Register| matches!(gpr(r).and_then(|i| st[i]), Some(Val::Ptr { .. }));
    if b == Register::RIP || x != Register::None && gpr(x).is_none() || ptr(b) || ptr(x) {
        return None;
    }
    let s = ins.memory_index_scale() as u64;
    let terms = if b == x {
        factor(x).saturating_mul(s + 1)
    } else {
        let tb = if b == Register::None { 0 } else { factor(b) };
        let tx = if x == Register::None {
            0
        } else {
            factor(x).saturating_mul(s)
        };
        gcd(tb, tx)
    };
    let k = gcd(terms, (ins.memory_displacement64() as i64).unsigned_abs());
    (k > 1).then_some(Val::Multiple(k))
}

impl BinDb {
    pub(crate) fn body(&self, f: u32) -> Body {
        let mut ranges = self.function_ranges(f);
        if ranges.is_empty()
            && let Some(row) = self.function_at(f)
        {
            ranges.push((row.rva, row.end_rva));
        }
        decode_body(&self.pe, &ranges)
    }
}

/// A function's instructions over its code ranges `[begin, end)`, in address order, and its
/// loops (backward jumps inside them).
pub(crate) fn decode_body(pe: &PeBinary, ranges: &[(u32, u32)]) -> Body {
    let va = |rva: u32| pe.image_base + rva as u64;
    let mut insns = Vec::new();
    for &(b, e) in ranges {
        let Some(bytes) = pe.slice_at_rva(b, (e - b) as usize) else {
            continue;
        };
        let mut dec = Decoder::with_ip(64, bytes, va(b), DecoderOptions::NONE);
        while dec.can_decode() {
            let ins = dec.decode();
            if !ins.is_invalid() {
                insns.push(ins);
            }
        }
    }
    insns.sort_by_key(|i| i.ip());
    let inside = |v: u64| ranges.iter().any(|&(b, e)| v >= va(b) && v < va(e));
    let loops = insns
        .iter()
        .filter(|i| {
            matches!(
                i.flow_control(),
                FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
            ) && matches!(i.op0_kind(), OpKind::NearBranch64 | OpKind::NearBranch32)
                && i.near_branch_target() <= i.ip()
                && inside(i.near_branch_target())
        })
        .map(|i| (i.near_branch_target(), i.ip()))
        .collect();
    Body { insns, loops }
}

impl BinDb {
    /// Reads and writes of `rva` the index has no reference for: through a register holding the
    /// address of a global at most `reach` bytes below it, or of `base` however far below
    /// (`lea rcx, [g]` then `mov [rcx+8], eax`), in the function that takes the address or in a
    /// callee it passes it to; elements of an array of records starting there that cover it
    /// for some index (`[rcx+rax*8+0x10]`, `[rdx+rcx+0xc]` with either register holding the
    /// address); and direct accesses that start below `rva` and cover it. Without `base`, also
    /// elements of a table at the nearest global below `rva` whose address code takes, however
    /// far, when their stride is known (`[rcx+rax+0x40]` after `imul rax, rax, 0x11e50`), not
    /// just a byte index, and no other address between them is taken (which would start
    /// another object). In address order.
    pub fn xrefs_via_base(&self, rva: u32, reach: u32, base: Option<u32>) -> Result<Vec<XrefHit>> {
        let near = rva.saturating_sub(reach);
        let nearest = match base {
            None => match self.nearest_base(rva, near)? {
                Some(n) if self.table_may_reach(n.rva, rva)? => Some(n.rva),
                _ => None,
            },
            Some(_) => None,
        };
        let funcs: Vec<u32> = self
            .conn
            .prepare_cached(
                "SELECT DISTINCT from_func FROM xrefs WHERE (to_rva BETWEEN ?1 AND ?2 OR to_rva=?3 \
                 OR to_rva=?4) AND from_func IS NOT NULL ORDER BY from_func",
            )?
            .query_map(
                [near, rva, base.unwrap_or(near), nearest.unwrap_or(near)],
                |r| r.get(0),
            )?
            .collect::<rusqlite::Result<_>>()?;
        let known: HashSet<u32> = self
            .conn
            .prepare_cached("SELECT from_rva FROM xrefs WHERE to_rva=?1")?
            .query_map([rva], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let mut pointers = Pointers::new(self);
        let mut seen = HashSet::new();
        let mut reach_ok = TableReach::default();
        let mut out = Vec::new();
        for f in funcs {
            let a = pointers.analyze(f);
            for u in &a.uses {
                let Base::Global(g) = u.base else { continue };
                let Ok(at) = u32::try_from(g as i64 + u.off) else {
                    continue;
                };
                let indexed = u.stride != 0;
                let far_ok = Some(g) == base || Some(g) == nearest && u.stride > 1;
                // A table below the target reaches it only when no address between them is
                // taken, which would start another object (`base` is taken at its word).
                if !covers(at as i64, u.stride, u.width, rva, 1)
                    || (at == rva && u.via.is_none() && !indexed)
                    || (indexed && at < near && !far_ok)
                    || (indexed && at < rva && Some(g) != base && !reach_ok.ok(self, at, rva)?)
                    || known.contains(&u.site)
                    || !seen.insert(u.site)
                {
                    continue;
                }
                let kind = match (u.read, u.write) {
                    (true, true) => "read_write",
                    (false, true) => "write",
                    _ => "read",
                };
                let mut h = self.xref_hit(u.site, rva, kind.into(), Some(u.func));
                let label = self.data_label(g);
                h.base = Some(match (u.via.is_some(), u.off) {
                    (true, 0) => format!("&{label}"),
                    (true, off) if off > 0 => format!("&{label}+0x{off:x}"),
                    (true, off) => format!("&{label}-0x{:x}", off.unsigned_abs()),
                    (false, _) => format!("[{}]", self.data_label(at)),
                });
                h.access = Some(if indexed { "indexed" } else { "field" }.into());
                h.stride = indexed.then_some(u.stride);
                h.element = element(at as i64, u.stride, u.width, rva).map(|e| e.0);
                out.push(h);
            }
        }
        out.sort_by_key(|h| h.from_rva);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::{covers, element, sign_extend};

    #[test]
    fn elements_covering_a_target() {
        // ring[2].f40 of 0x11e50-byte records from 0x1000.
        let (s, start) = (0x11e50u32, 0x1040i64);
        let t = 0x1040 + 2 * 0x11e50;
        assert!(covers(start, s, 4, t, 4));
        assert_eq!(element(start, s, 4, t), Some((2, 0)));
        // The upper half of 8-byte slot 150.
        assert_eq!(element(0x1a0, 8, 8, 0x1a0 + 150 * 8 + 4), Some((150, 0)));
        // A byte index: the first byte access reaching the target starts at it.
        assert_eq!(element(0x100, 1, 1, 0x189), Some((0x89, 0)));
        // A 4-byte access every 2 bytes: the first one overlapping starts 3 bytes below.
        assert_eq!(element(0x100, 2, 4, 0x105), Some((1, 0)));
        // A start above the target: element 0, this far in.
        assert_eq!(element(0x108, 8, 4, 0x100), Some((0, 8)));
        assert_eq!(element(0x100, 0, 4, 0x100), None);
    }

    #[test]
    fn widening_keeps_the_sign() {
        assert_eq!(sign_extend(0xffff_fff0, 4), 0xffff_ffff_ffff_fff0);
        assert_eq!(sign_extend(0x7fff_fff0, 4), 0x7fff_fff0);
        assert_eq!(sign_extend(0x80, 1), 0xffff_ffff_ffff_ff80);
    }
}
