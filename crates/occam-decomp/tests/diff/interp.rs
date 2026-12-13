//! An interpreter and a type checker for `occam.bin.ir`, written from `docs/json-schemas.md`.
//!
//! Integer ops are computed on [`Bv`]. Float ops use the host's IEEE-754 arithmetic (round to
//! nearest even, which is what `semantics.float` states); binary16 conversions and the AES
//! rounds are computed in software. A float op that yields a NaN yields one of two fixed quiet
//! NaNs, chosen per run: the IR leaves a NaN's sign and payload unspecified, so the bits that
//! differ between the two runs are the bits the IR does not define.

use std::collections::BTreeMap;
use std::rc::Rc;

use occam_decomp::ir::{IrFunction, Term, Ty};

use super::{Bv, FLAGS, GPR, MEM_LEN, Machine};

pub fn bits(t: Ty) -> u32 {
    match t {
        Ty::Bv(w) => w,
        Ty::F16 => 16,
        Ty::F32 => 32,
        Ty::F64 => 64,
        Ty::Mem | Ty::None => 0,
    }
}

fn is_float(t: Ty) -> bool {
    matches!(t, Ty::F16 | Ty::F32 | Ty::F64)
}

fn is_bv(t: Ty) -> bool {
    matches!(t, Ty::Bv(_))
}

// ---------------------------------------------------------------------------------------------
// Type checking

/// Check every op against the op table of `docs/json-schemas.md` (argument and result types,
/// `extract`/`insert` ranges, `load`/`store` widths, phi and exit-state types).
pub fn typecheck(f: &IrFunction) -> Vec<String> {
    let mut ty: BTreeMap<u32, Ty> = BTreeMap::new();
    for i in &f.inputs {
        ty.insert(i.id, i.ty);
    }
    for c in &f.consts {
        ty.insert(c.id, c.ty);
    }
    for b in &f.blocks {
        for p in &b.phis {
            ty.insert(p.id, p.ty);
        }
        for o in &b.ops {
            ty.insert(o.id, o.ty);
        }
    }
    let mut errs = Vec::new();
    for b in &f.blocks {
        for p in &b.phis {
            for inc in &p.incoming {
                if ty[&inc.value] != p.ty {
                    errs.push(format!(
                        "phi {}: incoming {:?} for {:?}",
                        p.loc, ty[&inc.value], p.ty
                    ));
                }
            }
        }
        for o in &b.ops {
            let a: Vec<Ty> = o.args.iter().map(|x| ty[x]).collect();
            let t = o.ty;
            let lo = o.lo.unwrap_or(0);
            let ok = match o.op {
                "add" | "sub" | "mul" | "udiv" | "sdiv" | "urem" | "srem" | "and" | "or"
                | "xor" => is_bv(t) && a == [t, t],
                "shl" | "lshr" | "ashr" => is_bv(t) && a.len() == 2 && a[0] == t && is_bv(a[1]),
                "neg" | "not" => is_bv(t) && a == [t],
                "eq" | "ne" | "ult" | "ule" | "slt" | "sle" | "carry" | "scarry" | "sborrow" => {
                    t == Ty::Bv(8) && a.len() == 2 && is_bv(a[0]) && a[0] == a[1]
                }
                "bool_and" | "bool_or" | "bool_xor" => {
                    t == Ty::Bv(8) && a == [Ty::Bv(8), Ty::Bv(8)]
                }
                "bool_not" => t == Ty::Bv(8) && a == [Ty::Bv(8)],
                "zext" | "sext" => is_bv(t) && a.len() == 1 && is_bv(a[0]) && bits(a[0]) <= bits(t),
                "extract" => is_bv(t) && a.len() == 1 && is_bv(a[0]) && lo + bits(t) <= bits(a[0]),
                "insert" => {
                    is_bv(t)
                        && a.len() == 2
                        && a[0] == t
                        && is_bv(a[1])
                        && lo + bits(a[1]) <= bits(t)
                }
                "concat" => {
                    is_bv(t)
                        && a.len() == 2
                        && is_bv(a[0])
                        && is_bv(a[1])
                        && bits(a[0]) + bits(a[1]) == bits(t)
                }
                "popcount" | "lzcount" => is_bv(t) && a.len() == 1 && is_bv(a[0]),
                "select" => a.len() == 3 && is_bv(a[0]) && a[1] == t && a[2] == t,
                "load" => {
                    a == [Ty::Mem, Ty::Bv(64)] && is_bv(t) && bits(t) == 8 * o.bytes.unwrap_or(0)
                }
                "store" => {
                    t == Ty::Mem
                        && a.len() == 3
                        && a[0] == Ty::Mem
                        && a[1] == Ty::Bv(64)
                        && is_bv(a[2])
                        && bits(a[2]) == 8 * o.bytes.unwrap_or(0)
                }
                "bitcast" => a.len() == 1 && bits(t) == bits(a[0]) && is_float(t) != is_float(a[0]),
                "fadd" | "fsub" | "fmul" | "fdiv" => is_float(t) && a == [t, t],
                "fsqrt" | "fneg" | "fabs" | "fceil" | "ffloor" | "ftrunc" | "froundeven"
                | "fround" | "frsqrte" | "frcpe" => is_float(t) && a == [t],
                "fma" => is_float(t) && a == [t, t, t],
                "fcmp" => t == Ty::Bv(8) && a.len() == 2 && is_float(a[0]) && a[0] == a[1],
                "sitofp" => is_float(t) && a.len() == 1 && is_bv(a[0]),
                "fptosi" => is_bv(t) && a.len() == 1 && is_float(a[0]),
                "fpext" => is_float(t) && a.len() == 1 && is_float(a[0]) && bits(a[0]) < bits(t),
                "fptrunc" => is_float(t) && a.len() == 1 && is_float(a[0]) && bits(a[0]) > bits(t),
                "aesenc" | "aesenclast" | "aesdec" | "aesdeclast" => {
                    t == Ty::Bv(128) && a == [t, t]
                }
                "aesimc" => t == Ty::Bv(128) && a == [t],
                "aeskeygenassist" => t == Ty::Bv(128) && a == [t, Ty::Bv(8)],
                _ => true,
            };
            if !ok {
                errs.push(format!(
                    "{} at +0x{:x}: {:?}{}{} -> {:?}",
                    o.op,
                    o.va - f.function.entry_va,
                    a,
                    o.lo.map_or(String::new(), |l| format!(" lo={l}")),
                    o.bytes.map_or(String::new(), |b| format!(" bytes={b}")),
                    t
                ));
            }
        }
        let state = match &b.term {
            Term::Branch { cond, .. } => {
                if ty[cond] != Ty::Bv(8) {
                    errs.push(format!("branch condition is {:?}", ty[cond]));
                }
                None
            }
            Term::Return { state, .. }
            | Term::TailCall { state, .. }
            | Term::Indirect { state, .. } => Some(state),
            _ => None,
        };
        // A register location holds a value of the register's width.
        for (loc, v) in state.into_iter().flatten() {
            let want = if loc == "mem" {
                Some(Ty::Mem)
            } else if GPR.contains(&loc.as_str()) {
                Some(Ty::Bv(64))
            } else if loc.starts_with("ZMM") {
                Some(Ty::Bv(512))
            } else {
                None
            };
            if want.is_some_and(|w| w != ty[v]) {
                errs.push(format!("exit state {loc} holds a {:?}", ty[v]));
            }
        }
    }
    errs
}

// ---------------------------------------------------------------------------------------------
// Memory

/// One memory value: the runner's buffer and stack windows as flat bytes, anything else in a
/// map. Cloned only when an older value is still needed.
#[derive(Clone)]
pub struct Mem {
    pub buf_base: u64,
    pub buf: Vec<u8>,
    pub stk_base: u64,
    pub stk: Vec<u8>,
    pub other: BTreeMap<u64, u8>,
}

/// Bytes of the buffer window: the compared bytes, then the observation area.
pub const BUF_WINDOW: usize = 0x400;
pub const STK_WINDOW: usize = 0x400;

impl Mem {
    pub fn new(buf_base: u64, stk_base: u64) -> Mem {
        Mem {
            buf_base,
            buf: vec![0; BUF_WINDOW],
            stk_base,
            stk: vec![0; STK_WINDOW],
            other: BTreeMap::new(),
        }
    }

    fn slot(&mut self, a: u64) -> Option<&mut u8> {
        let (b, s) = (a.wrapping_sub(self.buf_base), a.wrapping_sub(self.stk_base));
        if b < BUF_WINDOW as u64 {
            Some(&mut self.buf[b as usize])
        } else if s < STK_WINDOW as u64 {
            Some(&mut self.stk[s as usize])
        } else {
            None
        }
    }

    /// The byte at `a`, or `None` for an address nothing was stored to.
    pub fn get(&self, a: u64) -> Option<u8> {
        let (b, s) = (a.wrapping_sub(self.buf_base), a.wrapping_sub(self.stk_base));
        if b < BUF_WINDOW as u64 {
            Some(self.buf[b as usize])
        } else if s < STK_WINDOW as u64 {
            Some(self.stk[s as usize])
        } else {
            self.other.get(&a).copied()
        }
    }

    pub fn set(&mut self, a: u64, x: u8) {
        match self.slot(a) {
            Some(p) => *p = x,
            None => {
                self.other.insert(a, x);
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Compiled functions

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Rne,
    Rtn,
    Rtp,
    Rtz,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum K {
    Add,
    Sub,
    Mul,
    Udiv,
    Sdiv,
    Urem,
    Srem,
    And,
    Or,
    Xor,
    Shl,
    Lshr,
    Ashr,
    Neg,
    Not,
    Eq,
    Ne,
    Ult,
    Ule,
    Slt,
    Sle,
    Carry,
    Scarry,
    Sborrow,
    BoolNot,
    BoolAnd,
    BoolOr,
    BoolXor,
    Zext,
    Sext,
    Extract,
    Insert,
    Concat,
    Popcount,
    Lzcount,
    Select,
    Load,
    Store,
    Bitcast,
    Fadd,
    Fsub,
    Fmul,
    Fdiv,
    Fsqrt,
    Fneg,
    Fabs,
    Fma,
    Fcmp(&'static str),
    Sitofp,
    Fptosi,
    Fpext,
    Fptrunc(Mode),
    Fint(Mode),
    Aes(&'static str),
    Marker,
}

struct COp {
    k: K,
    id: u32,
    a: [u32; 3],
    /// Result width and argument widths in bits.
    w: u32,
    aw: [u32; 3],
    lo: u32,
    bytes: u32,
    /// The memory argument is not used again: update it in place.
    take: bool,
    /// A `select` between two memories (a conditional store).
    mem_select: bool,
}

enum CTerm {
    Jump(usize),
    Branch { cond: u32, then: usize, els: usize },
    Exit(Vec<(String, u32)>),
    Other(String),
}

struct CBlock {
    preds: Vec<usize>,
    /// (id, is memory, incoming value per predecessor).
    phis: Vec<(u32, bool, Vec<u32>)>,
    ops: Vec<COp>,
    term: CTerm,
}

enum Src {
    Gpr(usize),
    Flag(usize),
    Zmm(usize),
    Mem,
    Fixed(u64),
}

/// A function ready to run.
pub struct Prog {
    nvals: usize,
    consts: Vec<(u32, Bv)>,
    inputs: Vec<(u32, Src, u32)>,
    blocks: Vec<CBlock>,
}

/// The values an exit's `state` holds.
pub struct Exit {
    pub regs: BTreeMap<String, Bv>,
    pub mem: Rc<Mem>,
    /// Addresses loaded that nothing provided.
    pub unmapped: Vec<u64>,
    /// A float op produced a NaN (whose sign and payload the IR does not define).
    pub made_nan: bool,
}

fn parse_hex(s: &str, w: u32) -> Bv {
    let hex = s.trim_start_matches("0x");
    let mut b = Bv::zero(w.max(1));
    for (i, chunk) in hex.as_bytes().rchunks(16).enumerate() {
        if i < super::LIMBS {
            b.v[i] = u64::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap();
        }
    }
    b.trim()
}

impl Prog {
    /// `Err` names the first thing this interpreter does not run (calls, opaque ops, ...).
    pub fn compile(f: &IrFunction) -> Result<Prog, String> {
        let mut ty: BTreeMap<u32, Ty> = BTreeMap::new();
        let mut uses: BTreeMap<u32, u32> = BTreeMap::new();
        let mut def_block: BTreeMap<u32, usize> = BTreeMap::new();
        let mut max_id = 0;
        let mut inputs = Vec::new();
        for i in &f.inputs {
            ty.insert(i.id, i.ty);
            max_id = max_id.max(i.id);
            let src = if i.ty == Ty::Mem {
                Src::Mem
            } else if let Some(k) = GPR.iter().position(|g| *g == i.loc) {
                Src::Gpr(k)
            } else if let Some(k) = FLAGS.iter().position(|g| *g == i.loc) {
                Src::Flag(k)
            } else if let Some(n) = i.loc.strip_prefix("ZMM").and_then(|n| n.parse().ok()) {
                Src::Zmm(n)
            } else {
                match i.loc.as_str() {
                    // The trampoline runs with the direction flag clear and the default MXCSR.
                    "DF" => Src::Fixed(0),
                    "MXCSR" => Src::Fixed(0x1f80),
                    // Read only by the exit state.
                    "CS" | "DS" | "ES" | "FS" | "GS" | "SS" | "FS_OFFSET" | "GS_OFFSET" => {
                        Src::Fixed(0)
                    }
                    other => return Err(format!("input location {other}")),
                }
            };
            inputs.push((i.id, src, bits(i.ty)));
        }
        let mut consts = Vec::new();
        for c in &f.consts {
            ty.insert(c.id, c.ty);
            max_id = max_id.max(c.id);
            if bits(c.ty) > 512 {
                return Err(format!("{}-bit constant", bits(c.ty)));
            }
            consts.push((c.id, parse_hex(&c.value, bits(c.ty))));
        }
        for (bi, b) in f.blocks.iter().enumerate() {
            if b.id as usize != bi {
                return Err("blocks out of order".into());
            }
            for p in &b.phis {
                ty.insert(p.id, p.ty);
                max_id = max_id.max(p.id);
                for inc in &p.incoming {
                    *uses.entry(inc.value).or_default() += 1;
                }
            }
            for o in &b.ops {
                ty.insert(o.id, o.ty);
                def_block.insert(o.id, bi);
                max_id = max_id.max(o.id);
                for a in &o.args {
                    *uses.entry(*a).or_default() += 1;
                }
            }
            match &b.term {
                Term::Return { state, .. }
                | Term::TailCall { state, .. }
                | Term::Indirect { state, .. } => {
                    for v in state.values() {
                        *uses.entry(*v).or_default() += 1;
                    }
                }
                _ => {}
            }
        }
        if ty.values().any(|t| bits(*t) > 512) {
            return Err("value wider than 512 bits".into());
        }
        let mut blocks = Vec::new();
        for (bi, b) in f.blocks.iter().enumerate() {
            let preds: Vec<usize> = b.preds.iter().map(|p| *p as usize).collect();
            let mut phis = Vec::new();
            for p in &b.phis {
                let mut inc = Vec::new();
                for pred in &b.preds {
                    let v = p
                        .incoming
                        .iter()
                        .find(|i| i.block == *pred)
                        .ok_or("phi without an incoming value for a predecessor")?;
                    inc.push(v.value);
                }
                phis.push((p.id, p.ty == Ty::Mem, inc));
            }
            let mut ops = Vec::new();
            for o in &b.ops {
                let mode = |s: &str| match s {
                    "rne" => Ok(Mode::Rne),
                    "rtn" => Ok(Mode::Rtn),
                    "rtp" => Ok(Mode::Rtp),
                    "rtz" => Ok(Mode::Rtz),
                    other => Err(format!("rounding mode {other}")),
                };
                let k = match o.op {
                    "add" => K::Add,
                    "sub" => K::Sub,
                    "mul" => K::Mul,
                    "udiv" => K::Udiv,
                    "sdiv" => K::Sdiv,
                    "urem" => K::Urem,
                    "srem" => K::Srem,
                    "and" => K::And,
                    "or" => K::Or,
                    "xor" => K::Xor,
                    "shl" => K::Shl,
                    "lshr" => K::Lshr,
                    "ashr" => K::Ashr,
                    "neg" => K::Neg,
                    "not" => K::Not,
                    "eq" => K::Eq,
                    "ne" => K::Ne,
                    "ult" => K::Ult,
                    "ule" => K::Ule,
                    "slt" => K::Slt,
                    "sle" => K::Sle,
                    "carry" => K::Carry,
                    "scarry" => K::Scarry,
                    "sborrow" => K::Sborrow,
                    "bool_not" => K::BoolNot,
                    "bool_and" => K::BoolAnd,
                    "bool_or" => K::BoolOr,
                    "bool_xor" => K::BoolXor,
                    "zext" => K::Zext,
                    "sext" => K::Sext,
                    "extract" => K::Extract,
                    "insert" => K::Insert,
                    "concat" => K::Concat,
                    "popcount" => K::Popcount,
                    "lzcount" => K::Lzcount,
                    "select" => K::Select,
                    "load" => K::Load,
                    "store" => K::Store,
                    "bitcast" => K::Bitcast,
                    "fadd" => K::Fadd,
                    "fsub" => K::Fsub,
                    "fmul" => K::Fmul,
                    "fdiv" => K::Fdiv,
                    "fsqrt" => K::Fsqrt,
                    "fneg" => K::Fneg,
                    "fabs" => K::Fabs,
                    "fma" => K::Fma,
                    "fcmp" => K::Fcmp(o.pred.ok_or("fcmp without pred")?),
                    "sitofp" => K::Sitofp,
                    "fptosi" => K::Fptosi,
                    "fpext" => K::Fpext,
                    "fptrunc" => K::Fptrunc(mode(o.pred.unwrap_or("rne"))?),
                    "fceil" => K::Fint(Mode::Rtp),
                    "ffloor" => K::Fint(Mode::Rtn),
                    "ftrunc" => K::Fint(Mode::Rtz),
                    "froundeven" => K::Fint(Mode::Rne),
                    "aesenc" | "aesenclast" | "aesdec" | "aesdeclast" | "aesimc"
                    | "aeskeygenassist" => K::Aes(o.op),
                    "marker" => K::Marker,
                    other => return Err(format!("op `{other}`")),
                };
                if o.args.len() > 3 {
                    return Err(format!("{} with {} arguments", o.op, o.args.len()));
                }
                let mut a = [0u32; 3];
                let mut aw = [0u32; 3];
                for (i, x) in o.args.iter().enumerate() {
                    a[i] = *x;
                    aw[i] = bits(ty[x]);
                }
                let take = k == K::Store
                    && uses.get(&a[0]) == Some(&1)
                    && def_block.get(&a[0]) == Some(&bi);
                ops.push(COp {
                    k,
                    id: o.id,
                    a,
                    w: bits(o.ty),
                    aw,
                    lo: o.lo.unwrap_or(0),
                    bytes: o.bytes.unwrap_or(0),
                    take,
                    mem_select: k == K::Select && o.ty == Ty::Mem,
                });
            }
            let term = match &b.term {
                Term::Jump { target } => CTerm::Jump(*target as usize),
                Term::Branch {
                    cond, then, els, ..
                } => CTerm::Branch {
                    cond: *cond,
                    then: *then as usize,
                    els: *els as usize,
                },
                Term::Return { state, .. } => {
                    CTerm::Exit(state.iter().map(|(k, v)| (k.clone(), *v)).collect())
                }
                other => CTerm::Other(format!("{other:?}").chars().take(60).collect()),
            };
            blocks.push(CBlock {
                preds,
                phis,
                ops,
                term,
            });
        }
        Ok(Prog {
            nvals: max_id as usize + 1,
            consts,
            inputs,
            blocks,
        })
    }

    /// Run from the entry to a `return`. `alt_nan` picks the second quiet NaN.
    pub fn run(&self, m: &Machine, mem: Mem, alt_nan: bool) -> Result<Exit, String> {
        let mut val = vec![Bv::zero(1); self.nvals];
        let mut mems: Vec<Option<Rc<Mem>>> = vec![None; self.nvals];
        for (id, b) in &self.consts {
            val[*id as usize] = *b;
        }
        let mem = Rc::new(mem);
        for (id, src, w) in &self.inputs {
            let id = *id as usize;
            match src {
                Src::Gpr(k) => val[id] = Bv::new(*w, m.gpr[*k]),
                Src::Flag(k) => val[id] = Bv::new(*w, m.flags[*k] as u64),
                Src::Zmm(k) => val[id] = Bv::from_le_bytes(&m.zmm[*k]).resize(*w),
                Src::Fixed(x) => val[id] = Bv::new(*w, *x),
                Src::Mem => mems[id] = Some(mem.clone()),
            }
        }
        drop(mem);
        let mut fx = Fx {
            alt: alt_nan,
            made_nan: false,
        };
        let mut unmapped = Vec::new();
        let (mut block, mut prev) = (0usize, usize::MAX);
        for _ in 0..20_000 {
            let b = &self.blocks[block];
            if !b.phis.is_empty() {
                let idx =
                    b.preds.iter().position(|p| *p == prev).ok_or(
                        "entered a block with phis from a block that is not a predecessor",
                    )?;
                let new: Vec<(u32, Bv, Option<Rc<Mem>>)> = b
                    .phis
                    .iter()
                    .map(|(id, is_mem, inc)| {
                        let v = inc[idx] as usize;
                        (*id, val[v], if *is_mem { mems[v].clone() } else { None })
                    })
                    .collect();
                for (id, v, mm) in new {
                    val[id as usize] = v;
                    mems[id as usize] = mm;
                }
            }
            for o in &b.ops {
                let a = |i: usize| val[o.a[i] as usize];
                let r = match o.k {
                    K::Load => {
                        let mm = mems[o.a[0] as usize].as_ref().ok_or("load of no memory")?;
                        let at = a(1).lo64();
                        let mut bytes = [0u8; 64];
                        for i in 0..o.bytes as usize {
                            let addr = at.wrapping_add(i as u64);
                            bytes[i] = mm.get(addr).unwrap_or_else(|| {
                                unmapped.push(addr);
                                0
                            });
                        }
                        Bv::from_le_bytes(&bytes[..o.bytes as usize])
                    }
                    K::Store => {
                        let src = o.a[0] as usize;
                        let mut mm = if o.take {
                            mems[src].take()
                        } else {
                            mems[src].clone()
                        }
                        .ok_or("store to no memory")?;
                        let (at, v) = (a(1).lo64(), a(2));
                        let inner = Rc::make_mut(&mut mm);
                        for i in 0..o.bytes as usize {
                            inner.set(at.wrapping_add(i as u64), v.byte(i));
                        }
                        mems[o.id as usize] = Some(mm);
                        continue;
                    }
                    K::Select if o.mem_select => {
                        let pick = if a(0).is_zero() { o.a[2] } else { o.a[1] };
                        mems[o.id as usize] = mems[pick as usize].clone();
                        continue;
                    }
                    _ => eval(o, a(0), a(1), a(2), &mut fx)?,
                };
                val[o.id as usize] = r;
            }
            match &b.term {
                CTerm::Jump(t) => {
                    prev = block;
                    block = *t;
                }
                CTerm::Branch { cond, then, els } => {
                    prev = block;
                    block = if val[*cond as usize].is_zero() {
                        *els
                    } else {
                        *then
                    };
                }
                CTerm::Exit(state) => {
                    let mut regs = BTreeMap::new();
                    let mut mem = None;
                    for (loc, v) in state {
                        if loc == "mem" {
                            mem = mems[*v as usize].clone();
                        } else {
                            regs.insert(loc.clone(), val[*v as usize]);
                        }
                    }
                    return Ok(Exit {
                        regs,
                        mem: mem.ok_or("exit state without memory")?,
                        unmapped,
                        made_nan: fx.made_nan,
                    });
                }
                CTerm::Other(t) => return Err(format!("terminator {t}")),
            }
        }
        Err("no return after 20000 blocks (the IR loops forever)".into())
    }
}

struct Fx {
    alt: bool,
    made_nan: bool,
}

impl Fx {
    fn nan(&mut self, w: u32) -> Bv {
        self.made_nan = true;
        if self.alt {
            return Bv::ones(w);
        }
        Bv::new(
            w,
            match w {
                16 => 0x7e00,
                32 => 0x7fc0_0000,
                _ => 0x7ff8_0000_0000_0000,
            },
        )
    }

    fn f32(&mut self, x: f32) -> Bv {
        if x.is_nan() {
            self.nan(32)
        } else {
            Bv::new(32, x.to_bits() as u64)
        }
    }

    fn f64(&mut self, x: f64) -> Bv {
        if x.is_nan() {
            self.nan(64)
        } else {
            Bv::new(64, x.to_bits())
        }
    }
}

fn as_f32(b: Bv) -> f32 {
    f32::from_bits(b.lo64() as u32)
}

fn as_f64(b: Bv) -> f64 {
    f64::from_bits(b.lo64())
}

fn eval(o: &COp, a: Bv, b: Bv, c: Bv, fx: &mut Fx) -> Result<Bv, String> {
    use std::cmp::Ordering::*;
    let w = o.w;
    let bool8 = |x: bool| Bv::new(8, x as u64);
    let narrow = |what: &str| -> Result<(), String> {
        if o.aw[0] > 128 {
            Err(format!("{what} on {} bits", o.aw[0]))
        } else {
            Ok(())
        }
    };
    let signed = |x: Bv| -> i128 {
        let sh = 128 - x.w;
        ((x.u128() << sh) as i128) >> sh
    };
    let float = |what: &str| -> Result<(), String> {
        if matches!(o.aw[0], 32 | 64) {
            Ok(())
        } else {
            Err(format!("{what} on f{}", o.aw[0]))
        }
    };
    Ok(match o.k {
        K::Add => a.add(&b),
        K::Sub => a.sub(&b),
        K::Mul => a.mul(&b),
        K::Udiv | K::Urem | K::Sdiv | K::Srem => {
            narrow("division")?;
            if b.is_zero() {
                // Division by zero is undefined in the IR (and traps on the CPU).
                return Err("division by zero".into());
            }
            match o.k {
                K::Udiv => Bv::from_u128(w, a.u128() / b.u128()),
                K::Urem => Bv::from_u128(w, a.u128() % b.u128()),
                K::Sdiv => Bv::from_u128(w, signed(a).wrapping_div(signed(b)) as u128),
                _ => Bv::from_u128(w, signed(a).wrapping_rem(signed(b)) as u128),
            }
        }
        K::And => a.and(&b),
        K::Or => a.or(&b),
        K::Xor => a.xor(&b),
        // Shifts by the width or more give zero (the sign for `ashr`).
        K::Shl => a.shl(b.amount()),
        K::Lshr => a.lshr(b.amount()),
        K::Ashr => a.ashr(b.amount()),
        K::Neg => a.neg(),
        K::Not => a.not(),
        K::Eq => bool8(a == b),
        K::Ne => bool8(a != b),
        K::Ult => bool8(a.ucmp(&b) == Less),
        K::Ule => bool8(a.ucmp(&b) != Greater),
        K::Slt => bool8(a.scmp(&b) == Less),
        K::Sle => bool8(a.scmp(&b) != Greater),
        K::Carry => bool8(a.add(&b).ucmp(&a) == Less),
        K::Scarry => {
            let s = a.add(&b);
            bool8(a.sign() == b.sign() && s.sign() != a.sign())
        }
        K::Sborrow => {
            let s = a.sub(&b);
            bool8(a.sign() != b.sign() && s.sign() != a.sign())
        }
        K::BoolNot => bool8(a.is_zero()),
        K::BoolAnd => bool8(!a.is_zero() && !b.is_zero()),
        K::BoolOr => bool8(!a.is_zero() || !b.is_zero()),
        K::BoolXor => bool8(a.is_zero() != b.is_zero()),
        K::Zext => a.resize(w),
        K::Sext => a.sext(w),
        K::Extract => a.extract(o.lo, w),
        K::Insert => a.insert(&b, o.lo),
        K::Concat => Bv::concat(&a, &b),
        K::Popcount => Bv::new(w, a.popcount() as u64),
        K::Lzcount => Bv::new(w, a.leading_zeros() as u64),
        K::Select => {
            if a.is_zero() {
                c
            } else {
                b
            }
        }
        K::Bitcast => a.resize(w),
        K::Fadd | K::Fsub | K::Fmul | K::Fdiv => {
            float("arithmetic")?;
            if w == 32 {
                let (x, y) = (as_f32(a), as_f32(b));
                fx.f32(match o.k {
                    K::Fadd => x + y,
                    K::Fsub => x - y,
                    K::Fmul => x * y,
                    _ => x / y,
                })
            } else {
                let (x, y) = (as_f64(a), as_f64(b));
                fx.f64(match o.k {
                    K::Fadd => x + y,
                    K::Fsub => x - y,
                    K::Fmul => x * y,
                    _ => x / y,
                })
            }
        }
        K::Fsqrt => {
            float("fsqrt")?;
            if w == 32 {
                fx.f32(as_f32(a).sqrt())
            } else {
                fx.f64(as_f64(a).sqrt())
            }
        }
        // Sign-bit operations: exact, NaNs included.
        K::Fneg => a.xor(&Bv::new(w, 1).shl(w as u64 - 1)),
        K::Fabs => a.and(&Bv::new(w, 1).shl(w as u64 - 1).not()),
        K::Fma => {
            float("fma")?;
            if w == 32 {
                fx.f32(as_f32(a).mul_add(as_f32(b), as_f32(c)))
            } else {
                fx.f64(as_f64(a).mul_add(as_f64(b), as_f64(c)))
            }
        }
        K::Fcmp(pred) => {
            float("fcmp")?;
            let (x, y) = if o.aw[0] == 32 {
                (as_f32(a) as f64, as_f32(b) as f64)
            } else {
                (as_f64(a), as_f64(b))
            };
            let uno = x.is_nan() || y.is_nan();
            bool8(match pred {
                "oeq" => !uno && x == y,
                "une" => uno || x != y,
                "olt" => !uno && x < y,
                "ole" => !uno && x <= y,
                "uno" => uno,
                other => return Err(format!("fcmp {other}")),
            })
        }
        K::Sitofp => {
            if o.aw[0] > 64 {
                return Err(format!("sitofp of {} bits", o.aw[0]));
            }
            let x = a.sext(64).lo64() as i64;
            match w {
                32 => fx.f32(x as f32),
                64 => fx.f64(x as f64),
                _ => return Err(format!("sitofp to f{w}")),
            }
        }
        K::Fptosi => {
            float("fptosi")?;
            if w > 64 {
                return Err(format!("fptosi to {w} bits"));
            }
            let x = if o.aw[0] == 32 {
                as_f32(a) as f64
            } else {
                as_f64(a)
            };
            let lim = 2f64.powi(w as i32 - 1);
            let t = x.trunc();
            // NaN or out of range: the integer indefinite, only the sign bit set.
            if x.is_nan() || t >= lim || t < -lim {
                Bv::new(w, 1).shl(w as u64 - 1)
            } else {
                Bv::new(w, t as i64 as u64)
            }
        }
        K::Fpext => match (o.aw[0], w) {
            (32, 64) => fx.f64(as_f32(a) as f64),
            (16, 32) => match f16_to_f32(a.lo64() as u16) {
                Some(x) => Bv::new(32, x as u64),
                None => fx.nan(32),
            },
            (f, t) => return Err(format!("fpext f{f} to f{t}")),
        },
        K::Fptrunc(mode) => match (o.aw[0], w) {
            (64, 32) if mode == Mode::Rne => fx.f32(as_f64(a) as f32),
            (32, 16) => match f32_to_f16(a.lo64() as u32, mode) {
                Some(x) => Bv::new(16, x as u64),
                None => fx.nan(16),
            },
            (f, t) => return Err(format!("fptrunc f{f} to f{t} {mode:?}")),
        },
        K::Fint(mode) => {
            float("rounding")?;
            if w == 32 {
                let x = as_f32(a);
                fx.f32(match mode {
                    Mode::Rne => x.round_ties_even(),
                    Mode::Rtn => x.floor(),
                    Mode::Rtp => x.ceil(),
                    Mode::Rtz => x.trunc(),
                })
            } else {
                let x = as_f64(a);
                fx.f64(match mode {
                    Mode::Rne => x.round_ties_even(),
                    Mode::Rtn => x.floor(),
                    Mode::Rtp => x.ceil(),
                    Mode::Rtz => x.trunc(),
                })
            }
        }
        K::Aes(op) => Bv::from_u128(128, aes::run(op, a.u128(), b.u128())),
        K::Marker => Bv::zero(1),
        K::Load | K::Store => unreachable!(),
    })
}

// ---------------------------------------------------------------------------------------------
// binary16

/// binary16 to binary32 (exact); `None` for a NaN.
pub fn f16_to_f32(h: u16) -> Option<u32> {
    let (s, e, m) = (
        (h >> 15) as u32,
        ((h >> 10) & 31) as u32,
        (h & 0x3ff) as u32,
    );
    Some(match (e, m) {
        (0, 0) => s << 31,
        // Subnormal: m * 2^-24, exact in binary32.
        (0, _) => (s << 31) | (m as f32 * 2f32.powi(-24)).to_bits(),
        (31, 0) => (s << 31) | 0x7f80_0000,
        (31, _) => return None,
        _ => (s << 31) | ((e + 112) << 23) | (m << 13),
    })
}

/// binary32 to binary16 in the given rounding mode; `None` for a NaN.
pub fn f32_to_f16(x: u32, mode: Mode) -> Option<u16> {
    let sign = (x >> 31) as u16;
    let (exp, man) = ((x >> 23) & 0xff, x & 0x7f_ffff);
    if exp == 255 {
        return if man != 0 {
            None
        } else {
            Some(sign << 15 | 0x7c00)
        };
    }
    if exp == 0 && man == 0 {
        return Some(sign << 15);
    }
    // The value is m * 2^e.
    let (m, e): (u64, i32) = if exp == 0 {
        (man as u64, -149)
    } else {
        ((man | 0x80_0000) as u64, exp as i32 - 150)
    };
    let top = e + (63 - m.leading_zeros() as i32);
    // Exponent of the result's last place: 10 fraction bits, subnormals below 2^-14.
    let mut q = top.max(-14) - 10;
    let sh = q - e;
    let (mut n, rem, half) = if sh <= 0 {
        (m << -sh, 0, 1)
    } else if sh >= 64 {
        (0, 1, 2)
    } else {
        (m >> sh, m & ((1u64 << sh) - 1), 1u64 << (sh - 1))
    };
    let up = match mode {
        Mode::Rne => rem > half || (rem == half && n & 1 == 1),
        Mode::Rtz => false,
        Mode::Rtp => rem > 0 && sign == 0,
        Mode::Rtn => rem > 0 && sign == 1,
    };
    if up {
        n += 1;
    }
    if n == 1 << 11 {
        n >>= 1;
        q += 1;
    }
    if n < 1 << 10 {
        return Some(sign << 15 | n as u16);
    }
    let e16 = q + 10;
    if e16 > 15 {
        let max = sign << 15 | 0x7bff;
        let inf = sign << 15 | 0x7c00;
        return Some(match mode {
            Mode::Rne => inf,
            Mode::Rtz => max,
            Mode::Rtp => {
                if sign == 0 {
                    inf
                } else {
                    max
                }
            }
            Mode::Rtn => {
                if sign == 1 {
                    inf
                } else {
                    max
                }
            }
        });
    }
    Some(sign << 15 | ((e16 + 15) as u16) << 10 | (n as u16 & 0x3ff))
}

// ---------------------------------------------------------------------------------------------
// AES round functions (FIPS-197; the state is 16 little-endian bytes, column-major)

pub mod aes {
    fn xtime(a: u8) -> u8 {
        (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 }
    }

    fn gmul(mut a: u8, mut b: u8) -> u8 {
        let mut r = 0;
        while b != 0 {
            if b & 1 != 0 {
                r ^= a;
            }
            a = xtime(a);
            b >>= 1;
        }
        r
    }

    fn sbox() -> [u8; 256] {
        let mut s = [0u8; 256];
        for (x, out) in s.iter_mut().enumerate() {
            // The multiplicative inverse (x^254), then the affine map.
            let mut inv = 1u8;
            for _ in 0..254 {
                inv = gmul(inv, x as u8);
            }
            if x == 0 {
                inv = 0;
            }
            let mut r = 0u8;
            for i in 0..8 {
                let bit = (inv >> i)
                    ^ (inv >> ((i + 4) % 8))
                    ^ (inv >> ((i + 5) % 8))
                    ^ (inv >> ((i + 6) % 8))
                    ^ (inv >> ((i + 7) % 8))
                    ^ (0x63 >> i);
                r |= (bit & 1) << i;
            }
            *out = r;
        }
        s
    }

    fn tables() -> &'static ([u8; 256], [u8; 256]) {
        static T: std::sync::OnceLock<([u8; 256], [u8; 256])> = std::sync::OnceLock::new();
        T.get_or_init(|| {
            let s = sbox();
            let mut inv = [0u8; 256];
            for (i, v) in s.iter().enumerate() {
                inv[*v as usize] = i as u8;
            }
            (s, inv)
        })
    }

    type State = [u8; 16];

    fn shift_rows(s: State) -> State {
        std::array::from_fn(|i| s[(i + 4 * (i % 4)) % 16])
    }

    fn inv_shift_rows(s: State) -> State {
        std::array::from_fn(|i| s[(i + 16 - 4 * (i % 4)) % 16])
    }

    fn sub(s: State, t: &[u8; 256]) -> State {
        s.map(|b| t[b as usize])
    }

    fn mix(s: State, m: [u8; 4]) -> State {
        std::array::from_fn(|i| {
            let (c, r) = (i / 4, i % 4);
            (0..4).fold(0, |acc, k| acc ^ gmul(s[4 * c + k], m[(k + 4 - r) % 4]))
        })
    }

    pub fn run(op: &str, a: u128, b: u128) -> u128 {
        let (sb, inv) = tables();
        let s = a.to_le_bytes();
        let out = |s: State| u128::from_le_bytes(s);
        match op {
            "aesenc" => out(mix(sub(shift_rows(s), sb), [2, 3, 1, 1])) ^ b,
            "aesenclast" => out(sub(shift_rows(s), sb)) ^ b,
            "aesdec" => out(mix(sub(inv_shift_rows(s), inv), [14, 11, 13, 9])) ^ b,
            "aesdeclast" => out(sub(inv_shift_rows(s), inv)) ^ b,
            "aesimc" => out(mix(s, [14, 11, 13, 9])),
            _ => {
                // aeskeygenassist: b is the round constant.
                let word = |i: usize| u32::from_le_bytes(s[4 * i..4 * i + 4].try_into().unwrap());
                let subword = |w: u32| u32::from_le_bytes(w.to_le_bytes().map(|x| sb[x as usize]));
                let (s1, s3) = (subword(word(1)), subword(word(3)));
                let rcon = b as u32 & 0xff;
                let parts = [s1, s1.rotate_right(8) ^ rcon, s3, s3.rotate_right(8) ^ rcon];
                parts
                    .iter()
                    .enumerate()
                    .fold(0u128, |acc, (i, p)| acc | (*p as u128) << (32 * i))
            }
        }
    }

    /// FIPS-197 appendix B, round 1.
    pub fn self_test() {
        let st = u128::from_le_bytes([
            0x19, 0x3d, 0xe3, 0xbe, 0xa0, 0xf4, 0xe2, 0x2b, 0x9a, 0xc6, 0x8d, 0x2a, 0xe9, 0xf8,
            0x48, 0x08,
        ]);
        let key = u128::from_le_bytes([
            0xa0, 0xfa, 0xfe, 0x17, 0x88, 0x54, 0x2c, 0xb1, 0x23, 0xa3, 0x39, 0x39, 0x2a, 0x6c,
            0x76, 0x05,
        ]);
        let want = u128::from_le_bytes([
            0xa4, 0x9c, 0x7f, 0xf2, 0x68, 0x9f, 0x35, 0x2b, 0x6b, 0x5b, 0xea, 0x43, 0x02, 0x6a,
            0x50, 0x49,
        ]);
        assert_eq!(run("aesenc", st, key), want, "AES round self-test");
    }
}

/// Memory for a run: the machine's buffer and stack bytes at the runner's addresses.
pub fn memory_of(m: &Machine, buf: u64, stk: u64) -> Mem {
    let mut mem = Mem::new(buf, stk - (STK_WINDOW as u64 / 2));
    mem.buf[..MEM_LEN].copy_from_slice(&m.mem);
    let at = STK_WINDOW / 2 - super::STK_BELOW;
    mem.stk[at..at + m.stk.len()].copy_from_slice(&m.stk);
    mem
}
