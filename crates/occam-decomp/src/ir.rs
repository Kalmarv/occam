//! Function slices as typed bit-vector SSA over a CFG (`occam bin ir`), for SMT and Verus.
//!
//! Instructions are lifted to Ghidra's raw p-code by the pure-Rust SLEIGH runtime, so every
//! operation carries SLEIGH's x86-64 semantics, flags included. Each register becomes an SSA
//! location (the outermost register containing it; partial reads and writes are `extract` and
//! `insert`), memory is one array value threaded through loads, stores and calls, and anything
//! not modeled exactly is an explicit opaque node listed in `unsupported`. The JSON schema is
//! `occam.bin.ir` in `docs/json-schemas.md`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use anyhow::{Result, bail};
use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter, Mnemonic, OpKind};
use serde::Serialize;

use crate::program::{Mapped, Program};
use crate::sla::calc_mask;
use crate::sleigh::{Lifter, PcodeOp, Varnode};

mod simd;
mod slice;
pub use slice::{Criterion, slice};

pub const SCHEMA: &str = "occam.bin.ir";
pub const SCHEMA_VERSION: u32 = 3;

/// Ghidra `OpCode` numbers of raw p-code.
mod pc {
    pub const COPY: u32 = 1;
    pub const LOAD: u32 = 2;
    pub const STORE: u32 = 3;
    pub const BRANCH: u32 = 4;
    pub const CBRANCH: u32 = 5;
    pub const BRANCHIND: u32 = 6;
    pub const CALL: u32 = 7;
    pub const CALLIND: u32 = 8;
    pub const CALLOTHER: u32 = 9;
    pub const RETURN: u32 = 10;
    pub const INT_ZEXT: u32 = 17;
    pub const INT_SEXT: u32 = 18;
    pub const INT_2COMP: u32 = 24;
    pub const INT_NEGATE: u32 = 25;
    pub const BOOL_NEGATE: u32 = 37;
    pub const FLOAT_EQUAL: u32 = 41;
    pub const FLOAT_ROUND: u32 = 59;
    pub const PIECE: u32 = 62;
    pub const SUBPIECE: u32 = 63;
    pub const POPCOUNT: u32 = 72;
    pub const LZCOUNT: u32 = 73;
}

fn binary_op(opc: u32) -> Option<&'static str> {
    Some(match opc {
        11 => "eq",
        12 => "ne",
        13 => "slt",
        14 => "sle",
        15 => "ult",
        16 => "ule",
        19 => "add",
        20 => "sub",
        21 => "carry",
        22 => "scarry",
        23 => "sborrow",
        26 => "xor",
        27 => "and",
        28 => "or",
        29 => "shl",
        30 => "lshr",
        31 => "ashr",
        32 => "mul",
        33 => "udiv",
        34 => "sdiv",
        35 => "urem",
        36 => "srem",
        38 => "bool_xor",
        39 => "bool_and",
        40 => "bool_or",
        _ => return None,
    })
}

fn pcode_name(opc: u32) -> &'static str {
    const NAMES: [&str; 74] = [
        "BLANK",
        "COPY",
        "LOAD",
        "STORE",
        "BRANCH",
        "CBRANCH",
        "BRANCHIND",
        "CALL",
        "CALLIND",
        "CALLOTHER",
        "RETURN",
        "INT_EQUAL",
        "INT_NOTEQUAL",
        "INT_SLESS",
        "INT_SLESSEQUAL",
        "INT_LESS",
        "INT_LESSEQUAL",
        "INT_ZEXT",
        "INT_SEXT",
        "INT_ADD",
        "INT_SUB",
        "INT_CARRY",
        "INT_SCARRY",
        "INT_SBORROW",
        "INT_2COMP",
        "INT_NEGATE",
        "INT_XOR",
        "INT_AND",
        "INT_OR",
        "INT_LEFT",
        "INT_RIGHT",
        "INT_SRIGHT",
        "INT_MULT",
        "INT_DIV",
        "INT_SDIV",
        "INT_REM",
        "INT_SREM",
        "BOOL_NEGATE",
        "BOOL_XOR",
        "BOOL_AND",
        "BOOL_OR",
        "FLOAT_EQUAL",
        "FLOAT_NOTEQUAL",
        "FLOAT_LESS",
        "FLOAT_LESSEQUAL",
        "UNUSED1",
        "FLOAT_NAN",
        "FLOAT_ADD",
        "FLOAT_DIV",
        "FLOAT_MULT",
        "FLOAT_SUB",
        "FLOAT_NEG",
        "FLOAT_ABS",
        "FLOAT_SQRT",
        "FLOAT_INT2FLOAT",
        "FLOAT_FLOAT2FLOAT",
        "FLOAT_TRUNC",
        "FLOAT_CEIL",
        "FLOAT_FLOOR",
        "FLOAT_ROUND",
        "MULTIEQUAL",
        "INDIRECT",
        "PIECE",
        "SUBPIECE",
        "CAST",
        "PTRADD",
        "PTRSUB",
        "SEGMENTOP",
        "CPOOLREF",
        "NEW",
        "INSERT",
        "EXTRACT",
        "POPCOUNT",
        "LZCOUNT",
    ];
    NAMES.get(opc as usize).copied().unwrap_or("UNKNOWN")
}

/// Win64 integer and float parameter registers, in order.
pub const PARAMS: [&str; 4] = ["RCX", "RDX", "R8", "R9"];
pub const FLOAT_PARAMS: [&str; 4] = ["XMM0", "XMM1", "XMM2", "XMM3"];
/// Locations a call leaves unchanged (Win64). Every other register location is clobbered,
/// XMM6-XMM15 included (their upper bits are volatile; the low halves are an over-approximation).
pub const CALL_PRESERVES: [&str; 19] = [
    "RBX",
    "RBP",
    "RSI",
    "RDI",
    "RSP",
    "R12",
    "R13",
    "R14",
    "R15",
    "DF",
    "CS",
    "DS",
    "ES",
    "FS",
    "GS",
    "SS",
    "FS_OFFSET",
    "GS_OFFSET",
    "MXCSR",
];
/// Userops that only mark atomicity (`lock` prefix) and have no other semantics.
const MARKERS: [&str; 4] = ["LOCK", "UNLOCK", "XACQUIRE", "XRELEASE"];

#[derive(Clone, Debug)]
pub struct IrOptions {
    /// Fail (rather than truncate) beyond this many instructions.
    pub max_insns: usize,
    /// Keep pure values nothing uses (flag computations etc.).
    pub keep_dead: bool,
    /// Inline direct callees up to this call depth (0: the function alone).
    pub inline_depth: u32,
    /// Unroll every natural loop to this many iterations, with a `loop_bound_exceeded` exit
    /// where one more would start (0: keep loops).
    pub unroll_loops: u32,
}

impl Default for IrOptions {
    fn default() -> Self {
        Self {
            max_insns: 50_000,
            keep_dead: false,
            inline_depth: 0,
            unroll_loops: 0,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Output

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Ty {
    Bv(u32),
    /// IEEE-754 binary16 / binary32 / binary64.
    F16,
    F32,
    F64,
    Mem,
    None,
}

impl Ty {
    fn float(bytes: u32) -> Option<Ty> {
        match bytes {
            4 => Some(Ty::F32),
            8 => Some(Ty::F64),
            _ => None,
        }
    }
}

impl Serialize for Ty {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Ty::Bv(w) => s.serialize_str(&format!("bv{w}")),
            Ty::F16 => s.serialize_str("f16"),
            Ty::F32 => s.serialize_str("f32"),
            Ty::F64 => s.serialize_str("f64"),
            Ty::Mem => s.serialize_str("mem"),
            Ty::None => s.serialize_str("none"),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct IrFunction {
    pub schema: &'static str,
    pub schema_version: u32,
    pub function: FunctionMeta,
    pub semantics: Semantics,
    pub abi: Abi,
    pub inputs: Vec<Input>,
    pub consts: Vec<Const>,
    pub blocks: Vec<Block>,
    pub loops: Vec<Loop>,
    pub unsupported: Vec<Unsupported>,
    pub inlining: Inlining,
    /// Present when the function was sliced (`--slice-ret` / `--slice-store`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slice: Option<SliceInfo>,
    /// Present when loops were unrolled (`--unroll-loops N`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unrolling: Option<Unrolling>,
    pub stats: Stats,
}

#[derive(Clone, Debug, Serialize)]
pub struct Unrolling {
    /// Iterations kept per loop entry.
    pub bound: u32,
    /// The loops found before unrolling (outermost first per nest).
    pub loops: Vec<UnrolledLoop>,
    /// Number of `loop_bound_exceeded` exits.
    pub exits: u32,
}

#[derive(Clone, Debug, Serialize)]
pub struct UnrolledLoop {
    pub ctx: u32,
    pub header_va: u64,
    /// Enclosing loops.
    pub depth: u32,
}

#[derive(Clone, Debug, Serialize)]
pub struct SliceInfo {
    /// `ret` or `store`.
    pub criterion: &'static str,
    /// `store` by instruction: the store instruction whose stores are the criterion.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub store_va: Option<u64>,
    /// `store` by address: the memory bytes `[lo, hi)` at every exit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub range: Option<[u64; 2]>,
    pub kept_ops: usize,
    pub removed_ops: usize,
    pub removed_phis: usize,
    /// Branches whose condition cannot affect the criterion, now `choice` terminators.
    pub choices: usize,
    /// Every block reaches an exit, so control dependence is exact; otherwise every branch
    /// condition is kept.
    pub control_dependence: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Inlining {
    /// The `--inline-depth` bound.
    pub depth: u32,
    /// Context 0 is the function itself; the others are inlined callee instances (a callee
    /// inlined at two call sites has two contexts).
    pub contexts: Vec<Context>,
    /// Every call site that stays a call (or tail call), with the reason.
    pub not_inlined: Vec<NotInlined>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Context {
    pub id: u32,
    pub function: String,
    pub entry_va: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<u32>,
    /// The inlined `call` instruction in the parent context.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call_va: Option<u64>,
    pub depth: u32,
}

#[derive(Clone, Debug, Serialize)]
pub struct NotInlined {
    pub ctx: u32,
    pub va: u64,
    /// The `call`/`call_indirect` op (absent for a `tail_call` terminator).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<u32>,
    pub target: CallTarget,
    /// `depth_limit`, `recursive`, `indirect`, `import`, `noreturn`, `unknown_target`,
    /// `insn_budget` or `tail_call`.
    pub reason: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct FunctionMeta {
    pub name: String,
    pub entry_va: u64,
    /// One past the highest decoded instruction byte.
    pub end_va: u64,
    /// Address ranges instructions were decoded from (`[start, end)`).
    pub ranges: Vec<[u64; 2]>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Semantics {
    pub lifter: &'static str,
    /// SHA-256 of the `x86-64.sla` the instructions were lifted with.
    pub sla_sha256: String,
    pub language: &'static str,
    pub endian: &'static str,
    pub dead_values_removed: bool,
    pub float: FloatSemantics,
}

/// What the `f32`/`f64` ops assume about the SSE environment.
#[derive(Clone, Debug, Serialize)]
pub struct FloatSemantics {
    /// IEEE-754 rounding of every float op: `rne` (MXCSR.RC = 0, the default).
    pub rounding: &'static str,
    /// Denormal inputs and results are kept (MXCSR.FTZ = MXCSR.DAZ = 0).
    pub denormals: &'static str,
    /// NaN results are some quiet NaN: sign and payload are not modeled.
    pub nan: &'static str,
    /// `fptosi` of NaN or an out-of-range value gives the x86 integer indefinite (only the
    /// sign bit set).
    pub fptosi_invalid: &'static str,
    /// MXCSR exception flags are not updated.
    pub exception_flags: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Abi {
    pub convention: &'static str,
    pub params: Vec<AbiReg>,
    pub float_params: Vec<AbiReg>,
    /// Entry `RSP` points at the return address; stack arguments start at `RSP + 0x28`.
    pub stack_args_offset: u32,
    pub returns: Vec<AbiReg>,
    pub call_preserves: Vec<String>,
    /// `RSP` after a call returns is `RSP` at the `call` op plus this (the callee pops the
    /// return address the call pushed).
    pub call_extrapop: u32,
}

/// An ABI register: the SSA location holding it and its bit range there.
#[derive(Clone, Debug, Serialize)]
pub struct AbiReg {
    pub reg: String,
    pub loc: String,
    pub lo: u32,
    pub width: u32,
}

#[derive(Clone, Debug, Serialize)]
pub struct Input {
    pub id: u32,
    pub loc: String,
    pub ty: Ty,
}

#[derive(Clone, Debug, Serialize)]
pub struct Const {
    pub id: u32,
    pub ty: Ty,
    /// Hex, zero-extended to `ty`.
    pub value: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Block {
    pub id: u32,
    /// Inlining context (`inlining.contexts`).
    pub ctx: u32,
    pub start_va: u64,
    pub instructions: Vec<Insn>,
    pub preds: Vec<u32>,
    pub phis: Vec<Phi>,
    pub ops: Vec<Op>,
    pub term: Term,
    pub succs: Vec<Edge>,
    /// In an unrolled loop: the iteration of each enclosing loop, outermost first.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub iteration: Vec<u32>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Insn {
    pub va: u64,
    pub len: u32,
    pub text: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Phi {
    pub id: u32,
    pub loc: String,
    pub ty: Ty,
    pub incoming: Vec<Incoming>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Incoming {
    pub block: u32,
    pub value: u32,
}

#[derive(Clone, Debug, Serialize)]
pub struct Op {
    pub id: u32,
    pub op: &'static str,
    pub ty: Ty,
    pub args: Vec<u32>,
    pub va: u64,
    /// Location this value is the new contents of.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loc: Option<String>,
    /// `extract`/`insert`: lowest bit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lo: Option<u32>,
    /// `load`/`store`: access width in bytes (little-endian).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<CallTarget>,
    /// `opaque`: `float`, `userop`, `pcode` or `space`; `marker`: the userop.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class: Option<&'static str>,
    /// `opaque`: the p-code op (and userop name).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// `fcmp`: `oeq`, `une`, `olt`, `ole` or `uno`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pred: Option<&'static str>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct CallTarget {
    /// `direct`, `import` (through an IAT slot), `vtable` (`[[obj]+slot*8]`) or `unknown`.
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub va: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slot: Option<u32>,
    /// The object pointer whose vtable is read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object: Option<u32>,
    pub noreturn: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Term {
    Jump {
        target: u32,
    },
    /// `cond != 0` goes to `then`.
    Branch {
        va: u64,
        cond: u32,
        then: u32,
        #[serde(rename = "else")]
        els: u32,
    },
    /// A sliced-away branch: either successor (the criterion does not depend on which).
    Choice {
        va: u64,
        then: u32,
        #[serde(rename = "else")]
        els: u32,
    },
    Return {
        va: u64,
        state: BTreeMap<String, u32>,
    },
    TailCall {
        va: u64,
        target: CallTarget,
        state: BTreeMap<String, u32>,
    },
    /// A switch jump through a decoded table: control goes to the case whose `va` equals
    /// `target` (the jump address). One case per table entry, in table order.
    Switch {
        va: u64,
        target: u32,
        text: String,
        cases: Vec<SwitchCase>,
    },
    /// `jmp reg/[mem]`: unresolved (switch or tail call).
    Indirect {
        va: u64,
        target: u32,
        text: String,
        state: BTreeMap<String, u32>,
    },
    /// The block ends in a call that does not return.
    Noreturn {
        va: u64,
        call: u32,
    },
    /// `--unroll-loops`: the back edge at `va` would start iteration `bound + 1` of the loop
    /// at `header_va`. Reaching it means the unrolled function does not cover the execution.
    LoopBoundExceeded {
        va: u64,
        header_va: u64,
        bound: u32,
    },
    /// Decoding or lifting failed here; nothing past this point is modeled.
    Unsupported {
        va: u64,
        text: String,
        reason: String,
    },
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct SwitchCase {
    pub va: u64,
    pub block: u32,
}

#[derive(Clone, Debug, Serialize)]
pub struct Edge {
    pub block: u32,
    /// The target dominates the source (a natural-loop back edge).
    pub back_edge: bool,
    /// A retreating edge whose target does not dominate it (irreducible loop).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub irreducible: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Loop {
    pub header: u32,
    pub latches: Vec<u32>,
    pub blocks: Vec<u32>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Unsupported {
    pub va: u64,
    pub text: String,
    /// `float`, `userop`, `pcode`, `space`, `indirect_call`, `indirect_jump`, `undecodable`.
    pub kind: &'static str,
    pub detail: String,
    /// The opaque op or terminator value, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<u32>,
    pub block: u32,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Stats {
    pub instructions: usize,
    pub pcode_ops: usize,
    pub blocks: usize,
    pub values: usize,
    pub phis: usize,
    pub ops: usize,
    pub unsupported: usize,
}

// ---------------------------------------------------------------------------------------------
// Locations

fn merge_intervals(mut raw: Vec<(u32, u64, u64)>) -> Vec<(u32, u64, u64)> {
    raw.sort_unstable();
    let mut merged: Vec<(u32, u64, u64)> = Vec::with_capacity(raw.len());
    for (s, lo, hi) in raw {
        match merged.last_mut() {
            Some(m) if m.0 == s && lo < m.2 => m.2 = m.2.max(hi),
            _ => merged.push((s, lo, hi)),
        }
    }
    merged
}

/// The language's registers: outermost intervals and the name of each exact interval.
struct RegTable {
    merged: Vec<(u32, u64, u64)>,
    exact: HashMap<(u32, u64, u64), String>,
}

impl RegTable {
    fn new(lifter: &Lifter, reg_space: u32) -> Self {
        let regs = &lifter.sla.registers;
        let merged = merge_intervals(
            regs.values()
                .filter(|r| r.0 == reg_space)
                .map(|r| (r.0, r.1, r.1 + r.2 as u64))
                .collect(),
        );
        let mut exact: HashMap<(u32, u64, u64), String> = HashMap::new();
        for (n, r) in regs {
            let k = (r.0, r.1, r.1 + r.2 as u64);
            if exact.get(&k).is_none_or(|old| n < old) {
                exact.insert(k, n.clone());
            }
        }
        Self { merged, exact }
    }
}

const MEM: usize = 0;

struct Locs {
    names: Vec<String>,
    /// Width in bytes (0 for memory).
    sizes: Vec<u32>,
    /// `(space, lo, hi, loc)` sorted by `(space, lo)`.
    intervals: Vec<(u32, u64, u64, usize)>,
    /// Register locations something in the function can read: its own varnodes, call
    /// arguments and exit state. A call clobbers only these; no other value is ever observed.
    readable: Vec<usize>,
}

impl Locs {
    /// Locations for the varnodes a function touches plus the ABI registers: each register
    /// varnode widens to the outermost register containing it; temporaries merge by overlap.
    fn new(lifter: &Lifter, reg_space: u32, table: &RegTable, seen: &HashSet<Varnode>) -> Self {
        let base = |v: &Varnode| -> (u32, u64, u64) {
            let (lo, hi) = (v.offset, v.offset + v.size as u64);
            if v.space == reg_space {
                let i = table
                    .merged
                    .partition_point(|&(s, l, _)| (s, l) <= (v.space, lo));
                if let Some(&b) = i.checked_sub(1).and_then(|i| table.merged.get(i))
                    && b.0 == v.space
                    && hi <= b.2
                {
                    return b;
                }
            }
            (v.space, lo, hi)
        };
        let abi = ["RSP", "RAX", "XMM0"]
            .iter()
            .chain(PARAMS.iter())
            .chain(FLOAT_PARAMS.iter())
            .chain(CALL_PRESERVES.iter())
            .filter_map(|r| lifter.sla.registers.get(*r))
            .map(|&(space, offset, size)| Varnode {
                space,
                offset,
                size,
            });
        let merged = merge_intervals(seen.iter().copied().chain(abi).map(|v| base(&v)).collect());
        let mut locs = Locs {
            names: vec!["mem".into()],
            sizes: vec![0],
            intervals: Vec::with_capacity(merged.len()),
            readable: Vec::new(),
        };
        for (s, lo, hi) in merged {
            let name = match table.exact.get(&(s, lo, hi)) {
                Some(n) => n.clone(),
                None if s == reg_space => format!("reg_{lo:x}_{}", hi - lo),
                None => format!("tmp_{lo:x}_{}", hi - lo),
            };
            let loc = locs.names.len();
            locs.intervals.push((s, lo, hi, loc));
            if s == reg_space {
                locs.readable.push(loc);
            }
            locs.names.push(name);
            locs.sizes.push((hi - lo) as u32);
        }
        locs
    }

    /// Location containing the varnode and the varnode's byte offset in it.
    fn find(&self, v: &Varnode) -> Option<(usize, u32)> {
        let i = self
            .intervals
            .partition_point(|&(s, lo, _, _)| (s, lo) <= (v.space, v.offset));
        let &(s, lo, hi, loc) = self.intervals.get(i.checked_sub(1)?)?;
        (s == v.space && v.offset + v.size as u64 <= hi).then_some((loc, (v.offset - lo) as u32))
    }

    fn by_reg(&self, lifter: &Lifter, name: &str) -> Option<(usize, u32, u32)> {
        let &(space, offset, size) = lifter.sla.registers.get(name)?;
        let (loc, lo) = self.find(&Varnode {
            space,
            offset,
            size,
        })?;
        Some((loc, lo * 8, size * 8))
    }

    fn ty(&self, loc: usize) -> Ty {
        if loc == MEM {
            Ty::Mem
        } else {
            Ty::Bv(self.sizes[loc] * 8)
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Pre-SSA statements

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Arg {
    Loc(usize),
    Val(u32),
}

#[derive(Clone, Debug)]
struct Stmt {
    id: u32,
    op: &'static str,
    ty: Ty,
    args: Vec<Arg>,
    va: u64,
    /// Location this statement defines.
    def: Option<usize>,
    lo: Option<u32>,
    bytes: Option<u32>,
    target: Option<CallTarget>,
    class: Option<&'static str>,
    detail: Option<String>,
    pred: Option<&'static str>,
}

#[derive(Clone, Debug)]
enum PreTerm {
    Jump(usize),
    Branch {
        va: u64,
        cond: Arg,
        then: usize,
        els: usize,
    },
    Return {
        va: u64,
    },
    TailCall {
        va: u64,
        target: CallTarget,
    },
    Indirect {
        va: u64,
        target: Arg,
        text: String,
    },
    /// Cases in table order: (case address, block).
    Switch {
        va: u64,
        target: Arg,
        text: String,
        cases: Vec<(u64, usize)>,
    },
    Noreturn {
        va: u64,
        call: u32,
    },
    Unsupported {
        va: u64,
        text: String,
        reason: String,
    },
    LoopBound {
        va: u64,
        header_va: u64,
        bound: u32,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ValDef {
    Const(u64),
    Input(usize),
    Stmt,
    Phi,
}

#[derive(Clone)]
struct PreBlock {
    ctx: u32,
    start_va: u64,
    insns: Vec<usize>,
    stmts: Vec<Stmt>,
    term: PreTerm,
    succs: Vec<usize>,
    preds: Vec<usize>,
    iteration: Vec<u32>,
}

/// One decoded instruction.
struct Decoded {
    /// Inlining context (0: the function itself).
    ctx: u32,
    va: u64,
    len: u32,
    text: String,
    ops: std::result::Result<Vec<PcodeOp>, String>,
    /// `cmovcc`-style: a `CBRANCH` to the instruction's end over pure register writes, lowered
    /// as `select` instead of a CFG split.
    select_at: Option<usize>,
    /// Control can fall through to the next instruction.
    fall: bool,
}

impl Decoded {
    /// `vfmadd*`, `vfmsub*`, `vfnmadd*`, `vfnmsub*` (FMA3 and FMA4): one rounding.
    fn fused_multiply_add(&self) -> bool {
        self.text.starts_with("vfm") || self.text.starts_with("vfnm")
    }

    /// `cvtss2si`, `cvtps2dq`, ... (not `cvtt*`): float to integer rounds by MXCSR.RC.
    fn rounds_by_mxcsr(&self) -> bool {
        let t = self.text.strip_prefix('v').unwrap_or(&self.text);
        t.starts_with("cvt") && !t.starts_with("cvtt")
    }
}

/// One instance of a function in the lifted slice: context 0 is the function itself, the
/// others are inlined callees.
struct CtxInfo {
    function: String,
    entry: u64,
    parent: Option<u32>,
    call_va: u64,
    depth: u32,
}

enum Plan {
    Inline(u32),
    /// Kept as a call, for this reason.
    Keep(&'static str),
}

/// A conditional tail jump, lowered into its own block.
struct Stub {
    ctx: u32,
    va: u64,
    text: String,
    target: CallTarget,
}

enum BranchDest {
    /// To another instruction (absolute).
    Va(u64),
    /// To op `n` of the same instruction (`n == ops.len()` is the fall-through).
    Op(usize),
}

// ---------------------------------------------------------------------------------------------
// Lifting a function

/// Lifts functions of one program; reuse it across functions to keep its caches.
pub struct Builder<'a> {
    lifter: &'a Lifter,
    program: &'a dyn Program,
    ram: u32,
    reg_space: u32,
    unique: u32,
    fmt: IntelFormatter,
    regs: RegTable,
    calls: std::cell::RefCell<HashMap<u64, CallTarget>>,
    /// Switch jumps met by `discover`, with their case targets.
    switches: HashMap<u64, Vec<u64>>,
}

impl<'a> Builder<'a> {
    pub fn new(lifter: &'a Lifter, program: &'a dyn Program) -> Result<Self> {
        let sla = &lifter.sla;
        if sla.big_endian {
            bail!("big-endian languages are not supported");
        }
        let reg_space = sla
            .space_by_name("register")
            .map(|s| s.index)
            .ok_or_else(|| anyhow::anyhow!("language has no register space"))?;
        let fmt = occam_bin::disasm::formatter();
        Ok(Self {
            lifter,
            program,
            ram: sla.default_space,
            reg_space,
            unique: sla.unique_space(),
            fmt,
            regs: RegTable::new(lifter, reg_space),
            calls: Default::default(),
            switches: HashMap::new(),
        })
    }

    fn decode(&mut self, va: u64) -> Decoded {
        let mut buf = [0u8; 16];
        let n = self.program.read(va, &mut buf);
        let mut dec = Decoder::with_ip(64, &buf[..n], va, DecoderOptions::NONE);
        let ins = dec.decode();
        let (len, text) = if n == 0 || ins.is_invalid() {
            (1, "(bad)".to_string())
        } else {
            let mut t = String::new();
            self.fmt.format(&ins, &mut t);
            (ins.len() as u32, t)
        };
        let ops = if n == 0 {
            Err("no bytes at address".into())
        } else if ins.is_invalid() {
            Err("invalid instruction".into())
        } else {
            match self.lifter.lift(va, &buf[..n]) {
                Ok(l) if l.length == len => self.fix_pcode(&ins, l.ops),
                Ok(l) => Err(format!(
                    "SLEIGH length {} disagrees with the decoder ({len})",
                    l.length
                )),
                Err(e) => Err(format!("{e:#}")),
            }
        };
        Decoded {
            ctx: 0,
            va,
            len,
            text,
            ops,
            select_at: None,
            fall: false,
        }
    }

    /// Replace p-code that Ghidra's x86-64 spec gets wrong (each found by `tests/simd.rs`
    /// against the CPU). Keeps SLEIGH's ops up to the memory operand's load, if any.
    fn fix_pcode(
        &self,
        ins: &iced_x86::Instruction,
        ops: Vec<PcodeOp>,
    ) -> std::result::Result<Vec<PcodeOp>, String> {
        use iced_x86::Mnemonic as M;
        const INT_EQUAL: u32 = 11;
        const INT_AND: u32 = 27;
        const INT_OR: u32 = 28;
        const INT_SRIGHT: u32 = 31;
        const INT_MULT: u32 = 32;
        let flag = |name: &str| {
            let &(space, offset, size) = self.lifter.sla.registers.get(name)?;
            Some(Varnode {
                space,
                offset,
                size,
            })
        };
        if self.program.is_dispatch(ins) {
            let mut ops = ops;
            let flow = ops
                .iter_mut()
                .rev()
                .find(|op| matches!(op.opc, pc::CALL | pc::CALLIND | pc::BRANCH | pc::BRANCHIND))
                .ok_or("missing guard dispatch transfer")?;
            flow.opc = if ins.mnemonic() == M::Call {
                pc::CALLIND
            } else {
                pc::BRANCHIND
            };
            flow.ins[0] = flag("RAX").ok_or("missing dispatch register")?;
            return Ok(ops);
        }
        let reg = |r: iced_x86::Register| flag(&format!("{r:?}"));
        let part = |v: Varnode, at: u32, size: u32| Varnode {
            offset: v.offset + at as u64,
            size,
            ..v
        };
        let op = |opc: u32, out: Varnode, ins: Vec<Varnode>| PcodeOp {
            opc,
            out: Some(out),
            ins,
        };
        // The memory operand's loaded value: SLEIGH's ops through its first `LOAD` (or the
        // first `size`-byte capture into a temporary, for `vpinsrd`).
        let loaded = |pick: &dyn Fn(&PcodeOp) -> bool| -> Option<(Vec<PcodeOp>, Varnode)> {
            let k = ops.iter().position(pick)?;
            Some((ops[..=k].to_vec(), ops[k].out?))
        };
        let load = |o: &PcodeOp| o.opc == pc::LOAD;
        // A constant address (`[rip + d]`, `[d]`) is a `ram` varnode, not a `LOAD`.
        let fixed_address = || {
            use iced_x86::Register as R;
            if matches!(ins.memory_segment(), R::FS | R::GS) {
                return None;
            }
            let at = if ins.is_ip_rel_memory_operand() {
                ins.ip_rel_memory_address()
            } else if ins.memory_base() == R::None && ins.memory_index() == R::None {
                ins.memory_displacement64()
            } else {
                return None;
            };
            Some(at)
        };
        let operand = |n: u32, size: u32| -> Option<(Vec<PcodeOp>, Varnode)> {
            match ins.op_kind(n) {
                OpKind::Register => Some((Vec::new(), part(reg(ins.op_register(n))?, 0, size))),
                OpKind::Memory => match fixed_address() {
                    Some(offset) => Some((
                        Vec::new(),
                        Varnode {
                            space: self.ram,
                            offset,
                            size,
                        },
                    )),
                    None => loaded(&load).map(|(p, v)| (p, part(v, 0, size))),
                },
                _ => None,
            }
        };
        let scalar = match ins.mnemonic() {
            M::Vaddss | M::Vsubss | M::Vmulss | M::Vsqrtss => Some(4),
            M::Vaddsd | M::Vsubsd | M::Vmulsd | M::Vsqrtsd => Some(8),
            _ => None,
        };
        let fixed = (|| match ins.mnemonic() {
            // `vpinsrd x1, x2, r/m32, imm8`: SLEIGH writes the dword to every lane (imm8 = 0)
            // or to none.
            M::Vpinsrd => {
                let (dest, src1) = (reg(ins.op0_register())?, reg(ins.op1_register())?);
                let full = reg(ins.op0_register().full_register())?;
                let (mut fixed, dword) = loaded(&|o: &PcodeOp| {
                    matches!(o.opc, pc::COPY | pc::LOAD)
                        && o.out.is_some_and(|v| v.space == self.unique && v.size == 4)
                })?;
                let lane = part(dest, 4 * (ins.immediate8() & 3) as u32, 4);
                fixed.push(op(pc::COPY, dest, vec![src1]));
                fixed.push(op(pc::COPY, lane, vec![dword]));
                fixed.push(op(pc::INT_ZEXT, full, vec![dest]));
                Some(fixed)
            }
            // VEX scalar `vaddss x1, x2, x3/m32` and kin: SLEIGH zeroes x1 above lane 0 (and
            // `vsqrtss`/`vsqrtsd` swap the sources); x1 keeps x2's upper lanes.
            _ if scalar.is_some() => {
                let w = scalar?;
                let (dest, src1) = (reg(ins.op0_register())?, reg(ins.op1_register())?);
                let full = reg(ins.op0_register().full_register())?;
                let (mut fixed, src2) = operand(2, w)?;
                let t = Varnode {
                    space: self.unique,
                    offset: 0x7000_0000,
                    size: w,
                };
                let (opc, args) = match ins.mnemonic() {
                    M::Vaddss | M::Vaddsd => (47, vec![part(src1, 0, w), src2]),
                    M::Vsubss | M::Vsubsd => (50, vec![part(src1, 0, w), src2]),
                    M::Vmulss | M::Vmulsd => (49, vec![part(src1, 0, w), src2]),
                    _ => (53, vec![src2]),
                };
                fixed.push(op(opc, t, args));
                fixed.push(op(pc::COPY, dest, vec![src1]));
                fixed.push(op(pc::COPY, part(dest, 0, w), vec![t]));
                fixed.push(op(pc::INT_ZEXT, full, vec![dest]));
                Some(fixed)
            }
            // Legacy `psrad x1, x2/m128`: SLEIGH shifts by the count's low dword; the count is
            // the whole low qword.
            M::Psrad if ins.op1_kind() != OpKind::Immediate8 => {
                let dest = reg(ins.op0_register())?;
                let (mut fixed, src) = operand(1, 8)?;
                // The count may be the destination itself (`psrad xmm0, xmm0`).
                let count = Varnode {
                    space: self.unique,
                    offset: 0x7000_0000,
                    size: 8,
                };
                fixed.push(op(pc::COPY, count, vec![src]));
                for i in 0..4 {
                    let lane = part(dest, 4 * i, 4);
                    fixed.push(op(INT_SRIGHT, lane, vec![lane, count]));
                }
                Some(fixed)
            }
            // `vcvtps2ph m64, xmm, imm8`: SLEIGH loads the destination and never stores.
            M::Vcvtps2ph if ins.op0_kind() == OpKind::Memory && ins.op1_register().size() == 16 => {
                let k = ops.iter().position(|o| o.opc == pc::LOAD)?;
                let call = ops.iter().rfind(|o| o.opc == pc::CALLOTHER)?;
                let out = call.out?;
                let mut fixed = ops[..k].to_vec();
                fixed.push(call.clone());
                fixed.push(PcodeOp {
                    opc: pc::STORE,
                    out: None,
                    ins: vec![ops[k].ins[0], ops[k].ins[1], part(out, 0, 8)],
                });
                Some(fixed)
            }
            // `vpextrw r32, xmm, imm8` (0F3A 15): SLEIGH writes the ModRM reg register.
            M::Vpextrw | M::Pextrw if ins.op0_kind() == OpKind::Register => {
                let dest = reg(ins.op0_register())?;
                let full = reg(ins.op0_register().full_register())?;
                let src = reg(ins.op1_register())?;
                let t = Varnode {
                    space: self.unique,
                    offset: 0x7000_0000,
                    size: 2,
                };
                let at = Varnode {
                    space: 0,
                    offset: 2 * (ins.immediate8() & 7) as u64,
                    size: 4,
                };
                Some(vec![
                    op(pc::SUBPIECE, t, vec![src, at]),
                    op(pc::INT_ZEXT, dest, vec![t]),
                    op(pc::INT_ZEXT, full, vec![dest]),
                ])
            }
            // `lzcnt r, r` with one register: SLEIGH sets CF from the count it just wrote.
            M::Lzcnt
                if ins.op1_kind() == OpKind::Register
                    && ins.op1_register() == ins.op0_register() =>
            {
                let src = reg(ins.op1_register())?;
                let cf = flag("CF")?;
                let t = Varnode {
                    space: self.unique,
                    offset: 0x7000_0000,
                    size: src.size,
                };
                let mut fixed = vec![op(pc::COPY, t, vec![src])];
                for o in &ops {
                    let mut o = o.clone();
                    if o.out == Some(cf) {
                        o.ins.iter_mut().filter(|v| **v == src).for_each(|v| *v = t);
                    }
                    fixed.push(o);
                }
                Some(fixed)
            }
            // `shr`/`shrd` by imm8 or CL: SLEIGH writes `OF = count == 1 ? 0 : x`; the CPU
            // writes `x` for count 1 and leaves OF for count 0 (`x` is undefined above 1).
            M::Shr | M::Shrd if ops.iter().any(|o| o.out == flag("CF")) => {
                let of = flag("OF")?;
                let at = ops.iter().rposition(|o| o.out == Some(of))?;
                let def = |v: Varnode, before: usize| {
                    ops[..before].iter().rposition(|o| o.out == Some(v))
                };
                let or = &ops[at];
                if or.opc != INT_OR || or.ins.len() != 2 {
                    return Some(ops.clone());
                }
                let q = def(or.ins[1], at)?;
                if ops[q].opc != INT_MULT {
                    return Some(ops.clone());
                }
                let x = ops[q].ins[1];
                // The count: the `INT_EQUAL count, 1` the selection copies.
                let c1 = ops[..at]
                    .iter()
                    .rfind(|o| o.opc == INT_EQUAL && o.ins[1].space == 0 && o.ins[1].offset == 1)?;
                let count = c1.ins[0];
                let u = |k: u64, size: u32| Varnode {
                    space: self.unique,
                    offset: 0x7000_0000 + k * 0x100,
                    size,
                };
                let zero = Varnode {
                    space: 0,
                    offset: 0,
                    size: count.size,
                };
                let mut fixed = ops[..at].to_vec();
                fixed.push(op(INT_EQUAL, u(0, 1), vec![count, zero]));
                fixed.push(op(INT_AND, u(1, 1), vec![u(0, 1), of]));
                fixed.push(op(pc::BOOL_NEGATE, u(2, 1), vec![u(0, 1)]));
                fixed.push(op(INT_AND, u(3, 1), vec![u(2, 1), x]));
                fixed.push(op(INT_OR, of, vec![u(1, 1), u(3, 1)]));
                fixed.extend(ops[at + 1..].iter().cloned());
                Some(fixed)
            }
            // Legacy `extractps m32, xmm, imm8`: SLEIGH stores 8 bytes.
            M::Extractps if ins.op0_kind() == OpKind::Memory => Some(
                ops.iter()
                    .map(|o| {
                        let mut o = o.clone();
                        if o.opc == pc::STORE && o.ins[2].size == 8 {
                            o.ins[2].size = 4;
                        }
                        o
                    })
                    .collect(),
            ),
            _ => Some(ops.clone()),
        })();
        let mut fixed =
            fixed.ok_or_else(|| format!("{:?}: unexpected operands", ins.mnemonic()))?;
        self.fix_widths(ins, &mut fixed);
        Ok(fixed)
    }

    /// Writes SLEIGH leaves too narrow, for every instruction:
    /// - an unconditional 32-bit GPR write zero-extends into the 64-bit register;
    /// - a VEX instruction zeroes its XMM/YMM destination up to bit 511 of the ZMM register;
    /// - with a 0x67 prefix, the 32-bit address is zero-extended, not sign-extended.
    fn fix_widths(&self, ins: &iced_x86::Instruction, ops: &mut Vec<PcodeOp>) {
        use iced_x86::{OpAccess, Register as R};
        let reg = |r: R| {
            let &(space, offset, size) = self.lifter.sla.registers.get(&format!("{r:?}"))?;
            Some(Varnode {
                space,
                offset,
                size,
            })
        };
        let writes = |v: Varnode| {
            ops.iter().any(|o| {
                o.out.is_some_and(|w| {
                    w.space == v.space
                        && w.offset <= v.offset
                        && v.offset + v.size as u64 <= w.offset + w.size as u64
                })
            })
        };
        let mut factory = iced_x86::InstructionInfoFactory::new();
        let info = factory.info(ins);
        let mut extra = Vec::new();
        // iced reports a 32-bit write as one of the whole 64-bit register.
        for u in info.used_registers() {
            let r = u.register();
            if !matches!(u.access(), OpAccess::Write | OpAccess::ReadWrite) {
                continue;
            }
            if r.is_gpr64()
                && let Some(full) = reg(r)
                && let r32 = (Varnode { size: 4, ..full })
                && ops.iter().any(|o| o.out == Some(r32))
                && !writes(full)
            {
                extra.push(PcodeOp {
                    opc: pc::INT_ZEXT,
                    out: Some(full),
                    ins: vec![r32],
                });
            }
        }
        if ins.encoding() == iced_x86::EncodingKind::VEX
            && ins.op_count() > 0
            && ins.op0_kind() == OpKind::Register
            && (ins.op0_register().is_xmm() || ins.op0_register().is_ymm())
            && matches!(info.op0_access(), OpAccess::Write | OpAccess::ReadWrite)
            && let (Some(v), Some(z)) = (
                reg(ins.op0_register()),
                reg(ins.op0_register().full_register()),
            )
        {
            extra.push(PcodeOp {
                opc: pc::INT_ZEXT,
                out: Some(z),
                ins: vec![v],
            });
        }
        ops.extend(extra);
        if ins.memory_base().is_gpr32()
            || ins.memory_index().is_gpr32()
            || ins.memory_base() == R::EIP
        {
            let addrs: Vec<Varnode> = ops
                .iter()
                .filter(|o| matches!(o.opc, pc::LOAD | pc::STORE))
                .map(|o| o.ins[1])
                .collect();
            for o in ops.iter_mut() {
                if o.opc == pc::INT_SEXT
                    && o.ins[0].size == 4
                    && o.out.is_some_and(|v| v.size == 8 && addrs.contains(&v))
                {
                    o.opc = pc::INT_ZEXT;
                }
            }
        }
    }

    fn branch_dest(&self, op: &PcodeOp, idx: usize) -> Result<BranchDest> {
        let v = &op.ins[0];
        if v.space == 0 {
            let bits = v.size * 8;
            let rel = if bits >= 64 {
                v.offset as i64
            } else {
                ((v.offset << (64 - bits)) as i64) >> (64 - bits)
            };
            let t = idx as i64 + rel;
            if t < 0 {
                bail!("relative p-code branch before the instruction");
            }
            Ok(BranchDest::Op(t as usize))
        } else if v.space == self.ram {
            Ok(BranchDest::Va(v.offset))
        } else {
            bail!("branch into space {}", v.space)
        }
    }

    fn call_info(&self, va: u64) -> CallTarget {
        if let Some(t) = self.calls.borrow().get(&va) {
            return t.clone();
        }
        let t = self.resolve_call(va);
        self.calls.borrow_mut().insert(va, t.clone());
        t
    }

    fn resolve_call(&self, va: u64) -> CallTarget {
        if let Some(f) = self.program.function_at(va) {
            let noreturn = f.noreturn || f.prototype.as_ref().is_some_and(|p| p.noreturn);
            return CallTarget {
                kind: "direct",
                va: Some(va),
                name: Some(f.name),
                slot: None,
                object: None,
                noreturn,
            };
        }
        let (name, noreturn) = match self.program.mapped(va) {
            Mapped::Function(f) => (Some(f.name), false),
            Mapped::Import { name, noreturn, .. } => (Some(name), noreturn),
            Mapped::Data(d) => (Some(d.name), false),
            Mapped::Hole { .. } => (None, false),
        };
        CallTarget {
            kind: "direct",
            va: Some(va),
            name,
            slot: None,
            object: None,
            noreturn,
        }
    }

    /// How control leaves an instruction: falls through, and/or branches to these addresses.
    fn exits(&self, d: &Decoded) -> Result<(bool, Vec<u64>)> {
        let ops = match &d.ops {
            Ok(o) => o,
            Err(_) => return Ok((false, Vec::new())),
        };
        let n = ops.len();
        let next = d.va + d.len as u64;
        let mut seen = vec![false; n + 1];
        let mut stack = vec![0usize];
        let (mut fall, mut targets) = (false, Vec::new());
        let go = |stack: &mut Vec<usize>, dest: BranchDest, targets: &mut Vec<u64>| match dest {
            BranchDest::Va(t) if t == next => stack.push(n),
            BranchDest::Va(t) => targets.push(t),
            BranchDest::Op(i) => stack.push(i),
        };
        while let Some(i) = stack.pop() {
            if i > n {
                bail!("p-code branch past the instruction end");
            }
            if std::mem::replace(&mut seen[i], true) {
                continue;
            }
            if i == n {
                fall = true;
                continue;
            }
            let op = &ops[i];
            match op.opc {
                pc::BRANCH => go(&mut stack, self.branch_dest(op, i)?, &mut targets),
                pc::CBRANCH => {
                    go(&mut stack, self.branch_dest(op, i)?, &mut targets);
                    stack.push(i + 1);
                }
                pc::BRANCHIND | pc::RETURN => {}
                pc::CALL
                    if op.ins[0].space == self.ram && self.call_info(op.ins[0].offset).noreturn => {
                }
                _ => stack.push(i + 1),
            }
        }
        Ok((fall, targets))
    }

    /// The `cmovcc` shape: one `CBRANCH` to the end of the instruction, followed only by
    /// data operations.
    fn select_shape(&self, d: &Decoded) -> Option<usize> {
        let ops = d.ops.as_ref().ok()?;
        let n = ops.len();
        let is_flow = |o: &PcodeOp| {
            matches!(
                o.opc,
                pc::BRANCH
                    | pc::CBRANCH
                    | pc::BRANCHIND
                    | pc::CALL
                    | pc::CALLIND
                    | pc::CALLOTHER
                    | pc::RETURN
            )
        };
        let k = ops.iter().position(is_flow)?;
        if ops[k].opc != pc::CBRANCH || ops[k + 1..].iter().any(is_flow) {
            return None;
        }
        match self.branch_dest(&ops[k], k).ok()? {
            BranchDest::Va(t) if t == d.va + d.len as u64 => Some(k),
            BranchDest::Op(i) if i == n => Some(k),
            _ => None,
        }
    }

    /// Instructions reachable from `entry` inside `ranges` (as context `ctx`), or `None` past
    /// `limit`.
    fn discover(
        &mut self,
        ctx: u32,
        entry: u64,
        ranges: &[(u64, u64)],
        limit: usize,
    ) -> Result<Option<Vec<Decoded>>> {
        let inside = |t: u64| ranges.iter().any(|&(b, e)| t >= b && t < e);
        let mut insns: BTreeMap<u64, Decoded> = BTreeMap::new();
        let mut work = vec![entry];
        while let Some(va) = work.pop() {
            if insns.contains_key(&va) {
                continue;
            }
            if insns.len() >= limit {
                return Ok(None);
            }
            let mut d = self.decode(va);
            d.ctx = ctx;
            d.select_at = self.select_shape(&d);
            let (fall, targets) = self.exits(&d)?;
            d.fall = fall;
            if fall {
                work.push(va + d.len as u64);
            }
            work.extend(targets.into_iter().filter(|&t| inside(t)));
            // A switch jump with a known table continues at its cases (which may lie past
            // the function's recorded end, but never in another function).
            let indirect = d
                .ops
                .as_ref()
                .is_ok_and(|o| o.last().is_some_and(|op| op.opc == pc::BRANCHIND));
            if indirect
                && let Some(cases) = self.program.switch_targets(va).filter(|c| {
                    !c.is_empty()
                        && c.iter()
                            .all(|&t| inside(t) || self.program.function_at(t).is_none())
                })
            {
                work.extend(cases.iter().copied());
                self.switches.insert(va, cases);
            }
            insns.insert(va, d);
        }
        Ok(Some(insns.into_values().collect()))
    }

    /// Direct `CALL` sites: (context, instruction, target).
    fn call_sites(&self, ds: &[Decoded]) -> Vec<(u32, u64, u64)> {
        ds.iter()
            .filter_map(|d| {
                let ops = d.ops.as_ref().ok()?;
                let op = ops
                    .iter()
                    .find(|o| o.opc == pc::CALL && o.ins[0].space == self.ram)?;
                Some((d.ctx, d.va, op.ins[0].offset))
            })
            .collect()
    }

    /// Follow `jmp rel` thunks to a function entry; `Err(import)` for a thunk through an
    /// import slot.
    fn thunk_target(&self, mut va: u64) -> std::result::Result<u64, String> {
        for _ in 0..8 {
            let mut buf = [0u8; 16];
            let n = self.program.read(va, &mut buf);
            let ins = Decoder::with_ip(64, &buf[..n], va, DecoderOptions::NONE).decode();
            if ins.is_invalid() || ins.mnemonic() != Mnemonic::Jmp {
                break;
            }
            if ins.op0_kind() == OpKind::NearBranch64 {
                let t = ins.near_branch_target();
                if t == va || self.program.function_at(t).is_none() {
                    break;
                }
                va = t;
            } else {
                if ins.op0_kind() == OpKind::Memory
                    && ins.is_ip_rel_memory_operand()
                    && let Mapped::Import { name, .. } =
                        self.program.mapped(ins.ip_rel_memory_address())
                {
                    return Err(name);
                }
                break;
            }
        }
        Ok(va)
    }

    /// Decide whether the call at `(c, va)` to `target` is inlined; on success the callee's
    /// instructions join `all` as a new context.
    fn plan_call(
        &mut self,
        ctxs: &mut Vec<CtxInfo>,
        all: &mut Vec<Decoded>,
        (c, va, target): (u32, u64, u64),
        opts: &IrOptions,
    ) -> Result<Plan> {
        let depth = ctxs[c as usize].depth;
        if self.call_info(target).noreturn {
            return Ok(Plan::Keep("noreturn"));
        }
        if depth >= opts.inline_depth {
            return Ok(Plan::Keep("depth_limit"));
        }
        let Ok(entry) = self.thunk_target(target) else {
            return Ok(Plan::Keep("import"));
        };
        let Some(f) = self.program.function_at(entry) else {
            return Ok(Plan::Keep("unknown_target"));
        };
        let mut up = Some(c);
        while let Some(x) = up {
            if ctxs[x as usize].entry == entry {
                return Ok(Plan::Keep("recursive"));
            }
            up = ctxs[x as usize].parent;
        }
        let ranges = self.program.function_ranges(entry);
        if !ranges.iter().any(|&(b, e)| entry >= b && entry < e) {
            return Ok(Plan::Keep("unknown_target"));
        }
        let id = ctxs.len() as u32;
        let budget = opts.max_insns.saturating_sub(all.len());
        let Some(body) = self.discover(id, entry, &ranges, budget)? else {
            return Ok(Plan::Keep("insn_budget"));
        };
        all.extend(body);
        ctxs.push(CtxInfo {
            function: f.name,
            entry,
            parent: Some(c),
            call_va: va,
            depth: depth + 1,
        });
        Ok(Plan::Inline(id))
    }

    pub fn build(
        &mut self,
        name: &str,
        entry: u64,
        ranges: &[(u64, u64)],
        opts: &IrOptions,
    ) -> Result<IrFunction> {
        if !ranges.iter().any(|&(b, e)| entry >= b && entry < e) {
            bail!("entry 0x{entry:x} is outside the function ranges");
        }
        // 1. Recursive descent over p-code control flow; then inline direct callees breadth
        // first while depth and the instruction budget allow. Context 0 is the function.
        let Some(mut decoded) = self.discover(0, entry, ranges, opts.max_insns)? else {
            bail!(
                "more than {} instructions reachable from 0x{entry:x}; raise --max-insns",
                opts.max_insns
            );
        };
        let mut ctxs = vec![CtxInfo {
            function: name.to_string(),
            entry,
            parent: None,
            call_va: 0,
            depth: 0,
        }];
        let mut plans: HashMap<(u32, u64), Plan> = HashMap::new();
        let mut queue: VecDeque<(u32, u64, u64)> = self.call_sites(&decoded).into();
        while let Some(site) = queue.pop_front() {
            let before = decoded.len();
            let plan = self.plan_call(&mut ctxs, &mut decoded, site, opts)?;
            queue.extend(self.call_sites(&decoded[before..]));
            plans.insert((site.0, site.1), plan);
        }
        // Contexts were appended in id order, each sorted by address.
        let order: Vec<(u32, u64)> = decoded.iter().map(|d| (d.ctx, d.va)).collect();
        let index: HashMap<(u32, u64), usize> =
            order.iter().enumerate().map(|(i, &v)| (v, i)).collect();
        let inlined = |d: &Decoded| match plans.get(&(d.ctx, d.va)) {
            Some(Plan::Inline(c)) => Some(*c as usize),
            _ => None,
        };
        let mut notes: HashMap<(u32, u64), &'static str> = plans
            .iter()
            .filter_map(|(&k, p)| match p {
                Plan::Keep(r) => Some((k, *r)),
                Plan::Inline(_) => None,
            })
            .collect();

        // 2. Locations from every varnode the function touches.
        let mut seen = HashSet::new();
        for d in &decoded {
            if let Ok(ops) = &d.ops {
                for op in ops {
                    for v in op.out.iter().chain(op.ins.iter()) {
                        if v.space == self.reg_space || v.space == self.unique {
                            seen.insert(*v);
                        }
                    }
                }
            }
        }
        let locs = Locs::new(self.lifter, self.reg_space, &self.regs, &seen);

        // 3. Basic blocks over (instruction, op) positions.
        // A position is (insn index, op index); op index == ops.len() is the instruction end.
        let nops = |i: usize| decoded[i].ops.as_ref().map_or(0, |o| o.len());
        let next_of = |i: usize| (decoded[i].ctx, decoded[i].va + decoded[i].len as u64);
        let mut leaders: BTreeSet<(usize, usize)> = BTreeSet::new();
        for (c, x) in ctxs.iter().enumerate() {
            leaders.insert((index[&(c as u32, x.entry)], 0));
        }
        for (i, d) in decoded.iter().enumerate() {
            let next = next_of(i);
            if d.fall && (i + 1 >= decoded.len() || order[i + 1] != next) {
                leaders.insert((index[&next], 0));
            }
            let Ok(ops) = &d.ops else {
                leaders.insert((i, 0));
                continue;
            };
            for (k, op) in ops.iter().enumerate() {
                if d.select_at == Some(k) {
                    continue;
                }
                let ends = match op.opc {
                    pc::BRANCH | pc::CBRANCH => {
                        match self.branch_dest(op, k)? {
                            BranchDest::Va(t) if t == next.1 => {
                                leaders.insert((index[&next], 0));
                            }
                            BranchDest::Va(t) => {
                                if let Some(&j) = index.get(&(d.ctx, t)) {
                                    leaders.insert((j, 0));
                                }
                            }
                            BranchDest::Op(o) if o >= ops.len() => {
                                leaders.insert((index[&next], 0));
                            }
                            BranchDest::Op(o) => {
                                leaders.insert((i, o));
                            }
                        }
                        true
                    }
                    pc::BRANCHIND => {
                        if let Some(cases) = self.switches.get(&d.va) {
                            for t in cases {
                                if let Some(&j) = index.get(&(d.ctx, *t)) {
                                    leaders.insert((j, 0));
                                }
                            }
                        }
                        true
                    }
                    pc::RETURN => true,
                    pc::CALL => {
                        op.ins[0].space == self.ram
                            && (self.call_info(op.ins[0].offset).noreturn || inlined(d).is_some())
                    }
                    _ => false,
                };
                if ends && k + 1 < ops.len() {
                    leaders.insert((i, k + 1));
                } else if ends && d.fall {
                    leaders.insert((index[&next], 0));
                }
            }
        }
        let leader_list: Vec<(usize, usize)> = leaders.iter().copied().collect();
        let block_of: HashMap<(usize, usize), usize> = leader_list
            .iter()
            .enumerate()
            .map(|(b, &p)| (p, b))
            .collect();
        // A position past an instruction's last op is the next instruction's start.
        let norm = |(i, k): (usize, usize)| -> (usize, usize) {
            if k >= nops(i) && k > 0 {
                (index[&next_of(i)], 0)
            } else {
                (i, k)
            }
        };
        // Per context: its entry block, and the block its `ret` continues at (after the call).
        let mut ctx_entry = vec![0usize; ctxs.len()];
        let mut ctx_cont = vec![usize::MAX; ctxs.len()];
        for (i, d) in decoded.iter().enumerate() {
            if let Some(c) = inlined(d) {
                ctx_entry[c] = block_of[&(index[&(c as u32, ctxs[c].entry)], 0)];
                let k = d
                    .ops
                    .as_ref()
                    .unwrap()
                    .iter()
                    .position(|o| o.opc == pc::CALL)
                    .unwrap();
                ctx_cont[c] = block_of[&norm((i, k + 1))];
            }
        }

        let mut lw = Lower {
            locs: &locs,
            vals: Vec::new(),
            consts: HashMap::new(),
            stmts: Vec::new(),
            shadow: None,
            ram: self.ram,
            reg_space: self.reg_space,
            unique: self.unique,
            lifter: self.lifter,
            unsupported: Vec::new(),
            cur_block: 0,
            cur_text: String::new(),
            fused: None,
            mxcsr_cvt: None,
            stored_at: HashMap::new(),
            stubs: Vec::new(),
        };
        let mut blocks: Vec<PreBlock> = Vec::with_capacity(leader_list.len());
        let mut pcode_ops = 0usize;
        for (b, &(li, lk)) in leader_list.iter().enumerate() {
            lw.cur_block = b;
            let (mut i, mut k) = (li, lk);
            let mut binsns = Vec::new();
            let ctx = decoded[li].ctx;
            let term = loop {
                let d = &decoded[i];
                if binsns.last() != Some(&i) {
                    binsns.push(i);
                }
                lw.cur_text = d.text.clone();
                lw.fused = d.fused_multiply_add().then(HashMap::new);
                lw.mxcsr_cvt = d.rounds_by_mxcsr().then(HashSet::new);
                let ops = match &d.ops {
                    Ok(o) => o,
                    Err(e) => {
                        lw.unsupported.push(Unsupported {
                            va: d.va,
                            text: d.text.clone(),
                            kind: "undecodable",
                            detail: e.clone(),
                            value: None,
                            block: b as u32,
                        });
                        break PreTerm::Unsupported {
                            va: d.va,
                            text: d.text.clone(),
                            reason: e.clone(),
                        };
                    }
                };
                lw.stored_at = if d.text.starts_with("vmaskmov") || d.text.starts_with("vpmaskmov")
                {
                    ops.iter()
                        .filter(|o| o.opc == pc::STORE)
                        .map(|o| (o.ins[2], o.ins[1]))
                        .collect()
                } else {
                    HashMap::new()
                };
                let next = d.va + d.len as u64;
                let mut t = None;
                while k < ops.len() {
                    let op = &ops[k];
                    pcode_ops += 1;
                    if d.select_at == Some(k) {
                        let cond = lw.read(&op.ins[1], d.va);
                        lw.shadow = Some((cond, BTreeMap::new()));
                        k += 1;
                        continue;
                    }
                    let dest = |s: &Self| -> Result<Option<usize>> {
                        Ok(match s.branch_dest(op, k)? {
                            BranchDest::Va(t) if t == next => {
                                block_of.get(&(index[&(ctx, next)], 0)).copied()
                            }
                            BranchDest::Va(t) => index
                                .get(&(ctx, t))
                                .and_then(|&j| block_of.get(&(j, 0)).copied()),
                            BranchDest::Op(o) => block_of.get(&norm((i, o))).copied(),
                        })
                    };
                    match op.opc {
                        pc::BRANCH => {
                            t = Some(match dest(self)? {
                                Some(tb) => PreTerm::Jump(tb),
                                None if ctx == 0 => PreTerm::TailCall {
                                    va: d.va,
                                    target: self.call_info(op.ins[0].offset),
                                },
                                // A tail jump out of an inlined callee: a call that returns
                                // to the inlined call's continuation.
                                None => {
                                    notes.insert((ctx, d.va), "tail_call");
                                    let target = self.call_info(op.ins[0].offset);
                                    let noreturn = target.noreturn;
                                    let id = lw.call(None, target, d.va);
                                    if noreturn {
                                        PreTerm::Noreturn { va: d.va, call: id }
                                    } else {
                                        PreTerm::Jump(ctx_cont[ctx as usize])
                                    }
                                }
                            });
                        }
                        pc::CBRANCH => {
                            let cond = lw.read(&op.ins[1], d.va);
                            let then = match dest(self)? {
                                Some(tb) => tb,
                                // Conditional tail jump: a stub block holds the tail call.
                                None => {
                                    lw.stubs.push(Stub {
                                        ctx,
                                        va: d.va,
                                        text: d.text.clone(),
                                        target: self.call_info(op.ins[0].offset),
                                    });
                                    usize::MAX - (lw.stubs.len() - 1)
                                }
                            };
                            let els = block_of[&norm((i, k + 1))];
                            t = Some(PreTerm::Branch {
                                va: d.va,
                                cond,
                                then,
                                els,
                            });
                        }
                        pc::BRANCHIND if self.switches.contains_key(&d.va) => {
                            let target = lw.read(&op.ins[0], d.va);
                            let cases = self.switches[&d.va]
                                .iter()
                                .map(|&t| (t, block_of[&(index[&(ctx, t)], 0)]))
                                .collect();
                            t = Some(PreTerm::Switch {
                                va: d.va,
                                target,
                                text: d.text.clone(),
                                cases,
                            });
                        }
                        pc::BRANCHIND => {
                            let target = lw.read(&op.ins[0], d.va);
                            lw.unsupported.push(Unsupported {
                                va: d.va,
                                text: d.text.clone(),
                                kind: "indirect_jump",
                                detail: "unresolved indirect jump (switch table or tail call)"
                                    .into(),
                                value: None,
                                block: b as u32,
                            });
                            t = Some(PreTerm::Indirect {
                                va: d.va,
                                target,
                                text: d.text.clone(),
                            });
                        }
                        pc::RETURN if ctx == 0 => t = Some(PreTerm::Return { va: d.va }),
                        // An inlined callee returns to its call's continuation (the `ret`
                        // p-code already popped the return address).
                        pc::RETURN => t = Some(PreTerm::Jump(ctx_cont[ctx as usize])),
                        pc::CALL if inlined(d).is_some() => {
                            t = Some(PreTerm::Jump(ctx_entry[inlined(d).unwrap()]));
                        }
                        pc::CALL => {
                            let target = self.call_info(op.ins[0].offset);
                            let noreturn = target.noreturn;
                            let id = lw.call(None, target, d.va);
                            if noreturn {
                                t = Some(PreTerm::Noreturn { va: d.va, call: id });
                            }
                        }
                        _ => lw.lower(op, d.va),
                    }
                    k += 1;
                    if t.is_some() {
                        break;
                    }
                    if k < ops.len() && leaders.contains(&(i, k)) {
                        break;
                    }
                }
                if k >= ops.len() {
                    lw.end_select(d.va);
                }
                if let Some(t) = t {
                    break t;
                }
                if k < ops.len() {
                    break PreTerm::Jump(block_of[&(i, k)]);
                }
                if !d.fall {
                    // Every exit was a branch handled above; unreachable for valid p-code.
                    bail!(
                        "instruction at 0x{:x} neither branches nor falls through",
                        d.va
                    );
                }
                let ni = index[&(ctx, next)];
                if leaders.contains(&(ni, 0)) {
                    break PreTerm::Jump(block_of[&(ni, 0)]);
                }
                (i, k) = (ni, 0);
            };
            blocks.push(PreBlock {
                ctx,
                start_va: decoded[li].va,
                insns: binsns,
                stmts: std::mem::take(&mut lw.stmts),
                term,
                succs: Vec::new(),
                preds: Vec::new(),
                iteration: Vec::new(),
            });
        }
        // Stub blocks for conditional tail jumps (in an inlined callee: a call, then the
        // continuation).
        let stubs = std::mem::take(&mut lw.stubs);
        let nreal = blocks.len();
        for (s, stub) in stubs.into_iter().enumerate() {
            for blk in blocks.iter_mut().take(nreal) {
                if let PreTerm::Branch { then, .. } = &mut blk.term
                    && *then == usize::MAX - s
                {
                    *then = nreal + s;
                }
            }
            lw.cur_block = nreal + s;
            lw.cur_text = stub.text;
            let term = if stub.ctx == 0 {
                PreTerm::TailCall {
                    va: stub.va,
                    target: stub.target,
                }
            } else {
                notes.insert((stub.ctx, stub.va), "tail_call");
                let noreturn = stub.target.noreturn;
                let id = lw.call(None, stub.target, stub.va);
                if noreturn {
                    PreTerm::Noreturn {
                        va: stub.va,
                        call: id,
                    }
                } else {
                    PreTerm::Jump(ctx_cont[stub.ctx as usize])
                }
            };
            blocks.push(PreBlock {
                ctx: stub.ctx,
                start_va: stub.va,
                insns: Vec::new(),
                stmts: std::mem::take(&mut lw.stmts),
                term,
                succs: Vec::new(),
                preds: Vec::new(),
                iteration: Vec::new(),
            });
        }
        for blk in blocks.iter_mut() {
            blk.succs = match &blk.term {
                PreTerm::Jump(t) => vec![*t],
                PreTerm::Branch { then, els, .. } if then == els => vec![*then],
                PreTerm::Branch { then, els, .. } => vec![*then, *els],
                PreTerm::Switch { cases, .. } => switch_succs(cases),
                _ => Vec::new(),
            };
        }
        // Drop p-code tails no path reaches (ops after an unconditional branch or a noreturn
        // call inside one instruction).
        let mut reach = vec![false; blocks.len()];
        let mut work = vec![0usize];
        while let Some(b) = work.pop() {
            if !std::mem::replace(&mut reach[b], true) {
                work.extend(blocks[b].succs.iter().copied());
            }
        }
        let mut remap = vec![usize::MAX; blocks.len()];
        let mut kept = Vec::with_capacity(blocks.len());
        for (b, blk) in blocks.into_iter().enumerate() {
            if reach[b] {
                remap[b] = kept.len();
                kept.push(blk);
            } else {
                lw.unsupported.retain(|u| u.block as usize != b);
            }
        }
        for u in lw.unsupported.iter_mut() {
            u.block = remap[u.block as usize] as u32;
        }
        let mut blocks = kept;
        for blk in blocks.iter_mut() {
            let fix = |t: &mut usize| *t = remap[*t];
            match &mut blk.term {
                PreTerm::Jump(t) => fix(t),
                PreTerm::Branch { then, els, .. } => {
                    fix(then);
                    fix(els);
                }
                PreTerm::Switch { cases, .. } => cases.iter_mut().for_each(|c| fix(&mut c.1)),
                _ => {}
            }
            blk.succs.iter_mut().for_each(fix);
        }
        // A branch back to the first instruction (a loop at the entry, `rep stos`) needs an
        // entry block without predecessors, where the inputs are defined.
        if blocks.iter().any(|b| b.succs.contains(&0)) {
            for blk in blocks.iter_mut() {
                let fix = |t: &mut usize| *t += 1;
                match &mut blk.term {
                    PreTerm::Jump(t) => fix(t),
                    PreTerm::Branch { then, els, .. } => {
                        fix(then);
                        fix(els);
                    }
                    PreTerm::Switch { cases, .. } => cases.iter_mut().for_each(|c| fix(&mut c.1)),
                    _ => {}
                }
                blk.succs.iter_mut().for_each(fix);
            }
            for u in lw.unsupported.iter_mut() {
                u.block += 1;
            }
            let first = &blocks[0];
            let entry_block = PreBlock {
                ctx: first.ctx,
                start_va: first.start_va,
                insns: Vec::new(),
                stmts: Vec::new(),
                term: PreTerm::Jump(1),
                succs: vec![1],
                preds: Vec::new(),
                iteration: Vec::new(),
            };
            blocks.insert(0, entry_block);
        }
        let unrolling = if opts.unroll_loops > 0 {
            let (b, u) = unroll(blocks, opts.unroll_loops, &mut lw, &decoded, opts.max_insns)?;
            blocks = b;
            Some(u)
        } else {
            None
        };
        for b in 0..blocks.len() {
            for i in 0..blocks[b].succs.len() {
                let s = blocks[b].succs[i];
                blocks[s].preds.push(b);
            }
        }

        let ssa = Ssa::run(&mut lw, &mut blocks, opts)?;
        let ranges_out = ranges.iter().map(|&(b, e)| [b, e]).collect();
        let end_va = decoded
            .iter()
            .filter(|d| d.ctx == 0)
            .map(|d| d.va + d.len as u64)
            .max()
            .unwrap_or(entry);
        let mut r = ssa.emit(
            self,
            &lw,
            &blocks,
            &decoded,
            FunctionMeta {
                name: name.to_string(),
                entry_va: entry,
                end_va,
                ranges: ranges_out,
            },
            pcode_ops,
            opts,
            &ctxs,
            &notes,
        );
        r.unrolling = unrolling;
        Ok(r)
    }
}

// ---------------------------------------------------------------------------------------------
// Lowering p-code to statements over locations

struct Lower<'l> {
    locs: &'l Locs,
    vals: Vec<(Ty, ValDef)>,
    consts: HashMap<(u64, u32), u32>,
    stmts: Vec<Stmt>,
    /// Inside a `select`-shaped instruction tail: the skip condition and shadowed writes.
    shadow: Option<(Arg, BTreeMap<usize, Arg>)>,
    ram: u32,
    reg_space: u32,
    unique: u32,
    lifter: &'l Lifter,
    unsupported: Vec<Unsupported>,
    cur_block: usize,
    cur_text: String,
    /// In a fused multiply-add instruction: the operands of each `FLOAT_MULT` (or its
    /// `FLOAT_NEG`) by output varnode, so the following `FLOAT_ADD`/`FLOAT_SUB` becomes one
    /// `fma` (SLEIGH splits it into two rounded ops).
    fused: Option<HashMap<Varnode, (Arg, Arg)>>,
    /// In a converting instruction that rounds by MXCSR: the `FLOAT_ROUND` outputs so far.
    /// SLEIGH writes `FLOAT_ROUND` (ties away from zero) or a bare `TRUNC` there.
    mxcsr_cvt: Option<HashSet<Varnode>>,
    /// In a masked-move store (`vmaskmovps [m], mask, src`): the address varnode of the store
    /// of each value varnode.
    stored_at: HashMap<Varnode, Varnode>,
    stubs: Vec<Stub>,
}

impl Lower<'_> {
    fn new_val(&mut self, ty: Ty, def: ValDef) -> u32 {
        self.vals.push((ty, def));
        (self.vals.len() - 1) as u32
    }

    fn konst(&mut self, value: u64, bytes: u32) -> Arg {
        let v = value & calc_mask(bytes);
        let bits = bytes * 8;
        if let Some(&id) = self.consts.get(&(v, bits)) {
            return Arg::Val(id);
        }
        let id = self.new_val(Ty::Bv(bits), ValDef::Const(v));
        self.consts.insert((v, bits), id);
        Arg::Val(id)
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_full(
        &mut self,
        op: &'static str,
        ty: Ty,
        args: Vec<Arg>,
        va: u64,
        def: Option<usize>,
        lo: Option<u32>,
        bytes: Option<u32>,
    ) -> u32 {
        let id = self.new_val(ty, ValDef::Stmt);
        self.stmts.push(Stmt {
            id,
            op,
            ty,
            args,
            va,
            def,
            lo,
            bytes,
            target: None,
            class: None,
            detail: None,
            pred: None,
        });
        id
    }

    fn emit(&mut self, op: &'static str, ty: Ty, args: Vec<Arg>, va: u64) -> u32 {
        self.emit_full(op, ty, args, va, None, None, None)
    }

    /// Current contents of a location (shadowed inside a `select` tail).
    fn cur(&self, loc: usize) -> Arg {
        if let Some((_, sh)) = &self.shadow
            && let Some(a) = sh.get(&loc)
        {
            return *a;
        }
        Arg::Loc(loc)
    }

    /// Define `loc := value` (a copy, folded away during SSA renaming).
    fn define(&mut self, loc: usize, value: Arg, va: u64) {
        if let Some((_, sh)) = &mut self.shadow {
            sh.insert(loc, value);
            return;
        }
        // The value just computed: it defines the location itself.
        if let Arg::Val(id) = value
            && let Some(last) = self.stmts.last_mut()
            && last.id == id
            && last.def.is_none()
        {
            last.def = Some(loc);
            return;
        }
        let ty = self.locs.ty(loc);
        self.emit_full("copy", ty, vec![value], va, Some(loc), None, None);
    }

    fn opaque(
        &mut self,
        class: &'static str,
        detail: String,
        ty: Ty,
        args: Vec<Arg>,
        va: u64,
    ) -> u32 {
        let id = self.emit("opaque", ty, args, va);
        let s = self.stmts.last_mut().unwrap();
        s.class = Some(class);
        s.detail = Some(detail.clone());
        self.unsupported.push(Unsupported {
            va,
            text: self.cur_text.clone(),
            kind: class,
            detail,
            value: Some(id),
            block: self.cur_block as u32,
        });
        id
    }

    fn read(&mut self, v: &Varnode, va: u64) -> Arg {
        if v.space == 0 {
            return self.konst(v.offset, v.size);
        }
        if v.space == self.ram {
            let addr = self.konst(v.offset, 8);
            let mem = self.cur(MEM);
            let id = self.emit_full(
                "load",
                Ty::Bv(v.size * 8),
                vec![mem, addr],
                va,
                None,
                None,
                Some(v.size),
            );
            return Arg::Val(id);
        }
        if v.space == self.reg_space || v.space == self.unique {
            let (loc, lo) = self
                .locs
                .find(v)
                .expect("every touched varnode has a location");
            let base = self.cur(loc);
            if lo == 0 && v.size == self.locs.sizes[loc] {
                return base;
            }
            let id = self.emit_full(
                "extract",
                Ty::Bv(v.size * 8),
                vec![base],
                va,
                None,
                Some(lo * 8),
                None,
            );
            return Arg::Val(id);
        }
        let name = self
            .lifter
            .sla
            .spaces
            .get(v.space as usize)
            .map_or("?".into(), |s| s.name.clone());
        Arg::Val(self.opaque(
            "space",
            format!("read {name}:0x{:x}:{}", v.offset, v.size),
            Ty::Bv(v.size * 8),
            Vec::new(),
            va,
        ))
    }

    fn write(&mut self, v: &Varnode, value: Arg, va: u64) {
        if v.space == self.ram {
            let addr = self.konst(v.offset, 8);
            let mem = self.cur(MEM);
            let id = self.emit_full(
                "store",
                Ty::Mem,
                vec![mem, addr, value],
                va,
                None,
                None,
                Some(v.size),
            );
            self.define(MEM, Arg::Val(id), va);
            return;
        }
        if v.space == self.reg_space || v.space == self.unique {
            let (loc, lo) = self
                .locs
                .find(v)
                .expect("every touched varnode has a location");
            if lo == 0 && v.size == self.locs.sizes[loc] {
                self.define(loc, value, va);
            } else {
                let base = self.cur(loc);
                let ty = self.locs.ty(loc);
                let id = self.emit_full(
                    "insert",
                    ty,
                    vec![base, value],
                    va,
                    None,
                    Some(lo * 8),
                    None,
                );
                self.define(loc, Arg::Val(id), va);
            }
            return;
        }
        let name = self
            .lifter
            .sla
            .spaces
            .get(v.space as usize)
            .map_or("?".into(), |s| s.name.clone());
        let mem = self.cur(MEM);
        let id = self.opaque(
            "space",
            format!("write {name}:0x{:x}:{}", v.offset, v.size),
            Ty::Mem,
            vec![mem, value],
            va,
        );
        self.define(MEM, Arg::Val(id), va);
    }

    /// Close a `select` tail: each shadowed location becomes `select(skip, old, new)`.
    fn end_select(&mut self, va: u64) {
        let Some((cond, sh)) = self.shadow.take() else {
            return;
        };
        for (loc, new) in sh {
            let ty = self.locs.ty(loc);
            let id = self.emit("select", ty, vec![cond, Arg::Loc(loc), new], va);
            self.define(loc, Arg::Val(id), va);
        }
    }

    fn reg_arg(&mut self, name: &str) -> Option<Arg> {
        let (loc, lo, width) = self.locs.by_reg(self.lifter, name)?;
        let _ = (lo, width);
        Some(self.cur(loc))
    }

    /// A call: reads memory, `RSP` and the parameter registers, writes memory and every
    /// register location not in [`CALL_PRESERVES`], then pops the pushed return address.
    fn call(&mut self, indirect: Option<Arg>, target: CallTarget, va: u64) -> u32 {
        let mut args = vec![self.cur(MEM)];
        if let Some(t) = indirect {
            args.push(t);
        }
        for r in ["RSP"]
            .iter()
            .chain(PARAMS.iter())
            .chain(FLOAT_PARAMS.iter())
        {
            if let Some(a) = self.reg_arg(r) {
                args.push(a);
            }
        }
        let op = if indirect.is_some() {
            "call_indirect"
        } else {
            "call"
        };
        let id = self.emit(op, Ty::Mem, args, va);
        self.stmts.last_mut().unwrap().target = Some(target);
        if indirect.is_some() {
            self.unsupported.push(Unsupported {
                va,
                text: self.cur_text.clone(),
                kind: "indirect_call",
                detail: "callee unknown".into(),
                value: Some(id),
                block: self.cur_block as u32,
            });
        }
        self.define(MEM, Arg::Val(id), va);
        let preserved: HashSet<usize> = CALL_PRESERVES
            .iter()
            .filter_map(|r| self.locs.by_reg(self.lifter, r).map(|x| x.0))
            .collect();
        for &loc in &self.locs.readable {
            if preserved.contains(&loc) {
                continue;
            }
            let ty = self.locs.ty(loc);
            let c = self.emit("call_def", ty, vec![Arg::Val(id)], va);
            self.define(loc, Arg::Val(c), va);
        }
        if let Some((rsp, _, _)) = self.locs.by_reg(self.lifter, "RSP") {
            let eight = self.konst(8, 8);
            let cur = self.cur(rsp);
            let n = self.emit("add", Ty::Bv(64), vec![cur, eight], va);
            self.define(rsp, Arg::Val(n), va);
        }
        id
    }

    /// `FLOAT_*` on binary32/binary64 as typed IEEE-754 ops: operands are `bitcast` from their
    /// register bits, results `bitcast` back. Returns false for other formats (x87 80-bit).
    fn lower_float(&mut self, op: &PcodeOp, va: u64) -> bool {
        const INT2FLOAT: u32 = 54;
        const FLOAT2FLOAT: u32 = 55;
        const TRUNC: u32 = 56;
        let Some(out) = op.out else { return false };
        let float_ins = op.opc != INT2FLOAT;
        if float_ins && op.ins.iter().any(|v| Ty::float(v.size).is_none()) {
            return false;
        }
        let out_float = !matches!(op.opc, 41..=46 | TRUNC);
        if out_float && Ty::float(out.size).is_none() {
            return false;
        }
        let mut fargs = Vec::with_capacity(op.ins.len() + 1);
        for v in &op.ins {
            let a = self.read(v, va);
            fargs.push(if float_ins {
                Arg::Val(self.emit("bitcast", Ty::float(v.size).unwrap(), vec![a], va))
            } else {
                a
            });
        }
        let fty = Ty::float(out.size).unwrap_or(Ty::None);
        if let Some(fused) = &self.fused {
            let hit = op.ins.iter().position(|v| fused.contains_key(v));
            match (op.opc, hit) {
                // a*b + c, c + a*b, a*b - c = fma(a, b, -c), c - a*b = fma(-a, b, c):
                // negation is exact, so each is one rounding.
                (47 | 50, Some(i)) => {
                    let (a, b) = fused[&op.ins[i]];
                    let c = fargs[1 - i];
                    let (a, c) = match (op.opc, i) {
                        (47, _) => (a, c),
                        (_, 0) => (a, Arg::Val(self.emit("fneg", fty, vec![c], va))),
                        _ => (Arg::Val(self.emit("fneg", fty, vec![a], va)), c),
                    };
                    let id = self.emit("fma", fty, vec![a, b, c], va);
                    let bits = self.emit("bitcast", Ty::Bv(out.size * 8), vec![Arg::Val(id)], va);
                    self.write(&out, Arg::Val(bits), va);
                    return true;
                }
                (49, _) => {
                    let ab = (fargs[0], fargs[1]);
                    self.fused.as_mut().unwrap().insert(out, ab);
                }
                (51, Some(_)) => {
                    let (a, b) = fused[&op.ins[0]];
                    let na = Arg::Val(self.emit("fneg", fty, vec![a], va));
                    self.fused.as_mut().unwrap().insert(out, (na, b));
                }
                _ => {}
            }
        }
        // MXCSR rounding is `froundeven` under `semantics.float`; a `TRUNC` not fed by a
        // `FLOAT_ROUND` rounds first.
        if let Some(rounded) = &self.mxcsr_cvt {
            let unrounded = op.opc == TRUNC && !rounded.contains(&op.ins[0]);
            // `vcvtsd2si r64`: SLEIGH writes the rounded float to the destination register
            // and never converts it.
            let mnemonic = self.cur_text.split_whitespace().next().unwrap_or("");
            let to_int = ["2si", "2dq", "2pi"].iter().any(|s| mnemonic.contains(s));
            if op.opc == 59 && to_int && out.space != self.unique {
                let fin = Ty::float(op.ins[0].size).unwrap();
                let r = self.emit("froundeven", fin, vec![fargs[0]], va);
                let id = self.emit("fptosi", Ty::Bv(out.size * 8), vec![Arg::Val(r)], va);
                self.write(&out, Arg::Val(id), va);
                return true;
            }
            if op.opc == 59 {
                self.mxcsr_cvt.as_mut().unwrap().insert(out);
            } else if unrounded {
                let fin = Ty::float(op.ins[0].size).unwrap();
                fargs[0] = Arg::Val(self.emit("froundeven", fin, vec![fargs[0]], va));
            }
        }
        let (name, ty, pred) = match op.opc {
            41 => ("fcmp", Ty::Bv(8), Some("oeq")),
            42 => ("fcmp", Ty::Bv(8), Some("une")),
            43 => ("fcmp", Ty::Bv(8), Some("olt")),
            44 => ("fcmp", Ty::Bv(8), Some("ole")),
            46 => {
                fargs.push(fargs[0]);
                ("fcmp", Ty::Bv(8), Some("uno"))
            }
            47 => ("fadd", fty, None),
            48 => ("fdiv", fty, None),
            49 => ("fmul", fty, None),
            50 => ("fsub", fty, None),
            51 => ("fneg", fty, None),
            52 => ("fabs", fty, None),
            53 => ("fsqrt", fty, None),
            INT2FLOAT => ("sitofp", fty, None),
            FLOAT2FLOAT if out.size > op.ins[0].size => ("fpext", fty, None),
            FLOAT2FLOAT if out.size < op.ins[0].size => ("fptrunc", fty, None),
            FLOAT2FLOAT => {
                let back = self.emit("bitcast", Ty::Bv(out.size * 8), vec![fargs[0]], va);
                self.write(&out, Arg::Val(back), va);
                return true;
            }
            TRUNC => ("fptosi", Ty::Bv(out.size * 8), None),
            57 => ("fceil", fty, None),
            58 => ("ffloor", fty, None),
            _ if self.mxcsr_cvt.is_some() => ("froundeven", fty, None),
            _ => ("fround", fty, None),
        };
        let id = self.emit(name, ty, fargs, va);
        self.stmts.last_mut().unwrap().pred = pred;
        if name == "fround" {
            // p-code FLOAT_ROUND rounds ties away from zero; outside the MXCSR converts no
            // instruction is known to mean that.
            self.unsupported.push(Unsupported {
                va,
                text: self.cur_text.clone(),
                kind: "fp_rounding",
                detail: "FLOAT_ROUND rounds ties away from zero, which may not be what the instruction does".into(),
                value: Some(id),
                block: self.cur_block as u32,
            });
        }
        let result = if matches!(ty, Ty::F32 | Ty::F64) {
            self.emit("bitcast", Ty::Bv(out.size * 8), vec![Arg::Val(id)], va)
        } else {
            id
        };
        self.write(&out, Arg::Val(result), va);
        true
    }

    fn lower(&mut self, op: &PcodeOp, va: u64) {
        let out_ty = op.out.map(|o| Ty::Bv(o.size * 8));
        match op.opc {
            pc::COPY => {
                let a = self.read(&op.ins[0], va);
                self.write(&op.out.unwrap(), a, va);
            }
            pc::LOAD => {
                let out = op.out.unwrap();
                let addr = self.read(&op.ins[1], va);
                let id = if op.ins[0].offset == self.ram as u64 {
                    let mem = self.cur(MEM);
                    self.emit_full(
                        "load",
                        out_ty.unwrap(),
                        vec![mem, addr],
                        va,
                        None,
                        None,
                        Some(out.size),
                    )
                } else {
                    self.opaque(
                        "space",
                        format!("LOAD from space {}", op.ins[0].offset),
                        out_ty.unwrap(),
                        vec![addr],
                        va,
                    )
                };
                self.write(&out, Arg::Val(id), va);
            }
            pc::STORE => {
                let addr = self.read(&op.ins[1], va);
                let val = self.read(&op.ins[2], va);
                let mem = self.cur(MEM);
                let id = if op.ins[0].offset == self.ram as u64 {
                    self.emit_full(
                        "store",
                        Ty::Mem,
                        vec![mem, addr, val],
                        va,
                        None,
                        None,
                        Some(op.ins[2].size),
                    )
                } else {
                    self.opaque(
                        "space",
                        format!("STORE to space {}", op.ins[0].offset),
                        Ty::Mem,
                        vec![mem, addr, val],
                        va,
                    )
                };
                self.define(MEM, Arg::Val(id), va);
            }
            pc::CALLIND => {
                let t = self.read(&op.ins[0], va);
                let target = CallTarget {
                    kind: "unknown",
                    va: None,
                    name: None,
                    slot: None,
                    object: None,
                    noreturn: false,
                };
                self.call(Some(t), target, va);
            }
            pc::CALLOTHER => {
                let idx = op.ins[0].offset as usize;
                let name = self
                    .lifter
                    .sla
                    .userops
                    .get(idx)
                    .cloned()
                    .unwrap_or_else(|| format!("userop{idx}"));
                if MARKERS.contains(&name.as_str()) && op.out.is_none() {
                    let id = self.emit("marker", Ty::None, Vec::new(), va);
                    let s = self.stmts.last_mut().unwrap();
                    s.class = Some("marker");
                    s.detail = Some(name);
                    let _ = id;
                    return;
                }
                if let Some(out) = op.out
                    && self.lower_vector_userop(&name, &op.ins[1..], out, va)
                {
                    return;
                }
                let mut args = vec![self.cur(MEM)];
                for v in &op.ins[1..] {
                    args.push(self.read(v, va));
                }
                let id = self.opaque("userop", format!("CALLOTHER {name}"), Ty::Mem, args, va);
                self.define(MEM, Arg::Val(id), va);
                if let Some(out) = op.out {
                    let o = self.emit("opaque_out", out_ty.unwrap(), vec![Arg::Val(id)], va);
                    self.write(&out, Arg::Val(o), va);
                }
            }
            pc::INT_ZEXT
            | pc::INT_SEXT
            | pc::INT_2COMP
            | pc::INT_NEGATE
            | pc::BOOL_NEGATE
            | pc::POPCOUNT
            | pc::LZCOUNT => {
                let name = match op.opc {
                    pc::INT_ZEXT => "zext",
                    pc::INT_SEXT => "sext",
                    pc::INT_2COMP => "neg",
                    pc::INT_NEGATE => "not",
                    pc::BOOL_NEGATE => "bool_not",
                    pc::POPCOUNT => "popcount",
                    _ => "lzcount",
                };
                let a = self.read(&op.ins[0], va);
                let id = self.emit(name, out_ty.unwrap(), vec![a], va);
                self.write(&op.out.unwrap(), Arg::Val(id), va);
            }
            pc::PIECE => {
                let hi = self.read(&op.ins[0], va);
                let lo = self.read(&op.ins[1], va);
                let id = self.emit("concat", out_ty.unwrap(), vec![hi, lo], va);
                self.write(&op.out.unwrap(), Arg::Val(id), va);
            }
            pc::SUBPIECE => {
                let out = op.out.unwrap();
                let a = self.read(&op.ins[0], va);
                let in_bits = op.ins[0].size * 8;
                let lo = (op.ins[1].offset as u32).saturating_mul(8);
                let want = out.size * 8;
                let id = if lo >= in_bits {
                    match self.konst(0, out.size) {
                        Arg::Val(v) => v,
                        Arg::Loc(_) => unreachable!(),
                    }
                } else if lo + want <= in_bits {
                    self.emit_full("extract", Ty::Bv(want), vec![a], va, None, Some(lo), None)
                } else {
                    let part = self.emit_full(
                        "extract",
                        Ty::Bv(in_bits - lo),
                        vec![a],
                        va,
                        None,
                        Some(lo),
                        None,
                    );
                    self.emit("zext", Ty::Bv(want), vec![Arg::Val(part)], va)
                };
                self.write(&out, Arg::Val(id), va);
            }
            opc if binary_op(opc).is_some() => {
                let a = self.read(&op.ins[0], va);
                let b = self.read(&op.ins[1], va);
                let id = self.emit(binary_op(opc).unwrap(), out_ty.unwrap(), vec![a, b], va);
                self.write(&op.out.unwrap(), Arg::Val(id), va);
            }
            opc if (pc::FLOAT_EQUAL..=pc::FLOAT_ROUND).contains(&opc)
                && self.lower_float(op, va) => {}
            opc if (pc::FLOAT_EQUAL..=pc::FLOAT_ROUND).contains(&opc) => {
                let args: Vec<Arg> = op.ins.iter().map(|v| self.read(v, va)).collect();
                let id = self.opaque(
                    "float",
                    pcode_name(opc).to_string(),
                    out_ty.unwrap_or(Ty::None),
                    args,
                    va,
                );
                if let Some(out) = op.out {
                    self.write(&out, Arg::Val(id), va);
                }
            }
            opc => {
                // Anything else (not produced by raw x86 p-code): opaque, may write memory.
                let mut args = vec![self.cur(MEM)];
                for v in &op.ins {
                    args.push(self.read(v, va));
                }
                let id = self.opaque("pcode", pcode_name(opc).to_string(), Ty::Mem, args, va);
                self.define(MEM, Arg::Val(id), va);
                if let Some(out) = op.out {
                    let o = self.emit("opaque_out", out_ty.unwrap(), vec![Arg::Val(id)], va);
                    self.write(&out, Arg::Val(o), va);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// SSA construction

struct Ssa {
    rpo: Vec<usize>,
    /// Phis per block: (value id, loc, incoming per pred in `preds` order).
    phis: Vec<Vec<(u32, usize, Vec<u32>)>>,
    /// Incoming values as renaming found them: (pred, value) per phi.
    raw_incoming: Vec<Vec<Vec<(usize, u32)>>>,
    /// Final state of selected locations at each exit block.
    states: HashMap<usize, BTreeMap<usize, u32>>,
    /// Resolved terminator arguments (cond / indirect target) per block.
    term_args: HashMap<usize, u32>,
    inputs: BTreeMap<usize, u32>,
    /// Value replacement (copies folded, trivial phis removed).
    repl: IdMap<u32>,
    live: IdMap<()>,
    back: HashSet<(usize, usize)>,
    irreducible: HashSet<(usize, usize)>,
    loc_label: IdMap<usize>,
}

/// A map keyed by dense value ids.
struct IdMap<T: Copy>(Vec<Option<T>>);

impl<T: Copy> IdMap<T> {
    fn new() -> Self {
        Self(Vec::new())
    }

    fn get(&self, k: &u32) -> Option<&T> {
        self.0.get(*k as usize).and_then(|x| x.as_ref())
    }

    fn contains_key(&self, k: &u32) -> bool {
        self.get(k).is_some()
    }

    fn insert(&mut self, k: u32, v: T) {
        let i = k as usize;
        if i >= self.0.len() {
            self.0.resize(i + 1, None);
        }
        self.0[i] = Some(v);
    }

    fn get_or_insert_with(&mut self, k: u32, f: impl FnOnce() -> T) -> T {
        if let Some(v) = self.get(&k) {
            return *v;
        }
        let v = f();
        self.insert(k, v);
        v
    }

    fn len(&self) -> usize {
        self.0.iter().filter(|x| x.is_some()).count()
    }
}

fn find(repl: &IdMap<u32>, mut v: u32) -> u32 {
    while let Some(&n) = repl.get(&v) {
        if n == v {
            break;
        }
        v = n;
    }
    v
}

impl Ssa {
    fn run(lw: &mut Lower, blocks: &mut [PreBlock], opts: &IrOptions) -> Result<Self> {
        let n = blocks.len();
        // Reverse postorder from block 0.
        let mut rpo = Vec::with_capacity(n);
        let mut state = vec![0u8; n];
        let mut stack: Vec<(usize, usize)> = vec![(0, 0)];
        state[0] = 1;
        let mut irreducible_candidates = Vec::new();
        while let Some(&(b, i)) = stack.last() {
            if i < blocks[b].succs.len() {
                let s = blocks[b].succs[i];
                stack.last_mut().unwrap().1 += 1;
                match state[s] {
                    0 => {
                        state[s] = 1;
                        stack.push((s, 0));
                    }
                    1 => irreducible_candidates.push((b, s)),
                    _ => {}
                }
            } else {
                state[b] = 2;
                rpo.push(b);
                stack.pop();
            }
        }
        rpo.reverse();
        if rpo.len() != n {
            bail!("internal: {} of {n} blocks unreachable", n - rpo.len());
        }
        let mut order = vec![0usize; n];
        for (i, &b) in rpo.iter().enumerate() {
            order[b] = i;
        }
        // Dominators (Cooper, Harvey, Kennedy).
        let mut idom = vec![usize::MAX; n];
        idom[0] = 0;
        let mut changed = true;
        while changed {
            changed = false;
            for &b in rpo.iter().skip(1) {
                let mut new = usize::MAX;
                for &p in &blocks[b].preds {
                    if idom[p] == usize::MAX {
                        continue;
                    }
                    new = if new == usize::MAX {
                        p
                    } else {
                        let (mut x, mut y) = (p, new);
                        while x != y {
                            while order[x] > order[y] {
                                x = idom[x];
                            }
                            while order[y] > order[x] {
                                y = idom[y];
                            }
                        }
                        x
                    };
                }
                if idom[b] != new {
                    idom[b] = new;
                    changed = true;
                }
            }
        }
        let dominates = |a: usize, mut b: usize| loop {
            if a == b {
                return true;
            }
            if b == 0 {
                return false;
            }
            b = idom[b];
        };
        let mut back = HashSet::new();
        let mut irreducible = HashSet::new();
        for (b, s) in irreducible_candidates {
            if dominates(s, b) {
                back.insert((b, s));
            } else {
                irreducible.insert((b, s));
            }
        }
        // Dominance frontiers.
        let mut df: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
        for b in 0..n {
            if blocks[b].preds.len() >= 2 {
                for &p in &blocks[b].preds {
                    let mut r = p;
                    while r != idom[b] {
                        df[r].insert(b);
                        if r == 0 {
                            break;
                        }
                        r = idom[r];
                    }
                }
            }
        }
        // Semi-pruned SSA: phis only for locations read before written in some block.
        let nlocs = lw.locs.names.len();
        let mut global = vec![false; nlocs];
        let mut defs: Vec<Vec<usize>> = vec![Vec::new(); nlocs];
        for (b, blk) in blocks.iter().enumerate() {
            let mut killed = vec![false; nlocs];
            let use_arg = |a: &Arg, killed: &[bool], global: &mut [bool]| {
                if let Arg::Loc(l) = a
                    && !killed[*l]
                {
                    global[*l] = true;
                }
            };
            for s in &blk.stmts {
                for a in &s.args {
                    use_arg(a, &killed, &mut global);
                }
                if let Some(l) = s.def {
                    killed[l] = true;
                    if defs[l].last() != Some(&b) {
                        defs[l].push(b);
                    }
                }
            }
            match &blk.term {
                PreTerm::Branch { cond: a, .. }
                | PreTerm::Indirect { target: a, .. }
                | PreTerm::Switch { target: a, .. } => use_arg(a, &killed, &mut global),
                _ => {}
            }
            // Exits read the state locations.
            if let Some(params) = exit_params(&blk.term) {
                for l in state_locs(lw, params) {
                    if !killed[l] {
                        global[l] = true;
                    }
                }
            }
        }
        let mut phis: Vec<Vec<(u32, usize, Vec<u32>)>> = vec![Vec::new(); n];
        for l in 0..nlocs {
            if !global[l] {
                continue;
            }
            let mut has = vec![false; n];
            let mut work: Vec<usize> = defs[l].clone();
            let mut queued: HashSet<usize> = work.iter().copied().collect();
            while let Some(b) = work.pop() {
                for &d in &df[b] {
                    if !has[d] {
                        has[d] = true;
                        let id = lw.new_val(lw.locs.ty(l), ValDef::Phi);
                        phis[d].push((id, l, Vec::new()));
                        if queued.insert(d) {
                            work.push(d);
                        }
                    }
                }
            }
        }
        // Rename over the dominator tree.
        let mut children: Vec<Vec<usize>> = vec![Vec::new(); n];
        for &b in rpo.iter().skip(1) {
            children[idom[b]].push(b);
        }
        let mut ssa = Ssa {
            rpo,
            raw_incoming: phis.iter().map(|p| vec![Vec::new(); p.len()]).collect(),
            phis,
            states: HashMap::new(),
            term_args: HashMap::new(),
            inputs: BTreeMap::new(),
            repl: IdMap::new(),
            live: IdMap::new(),
            back,
            irreducible,
            loc_label: IdMap::new(),
        };
        let mut stacks: Vec<Vec<u32>> = vec![Vec::new(); nlocs];
        let state_sets = [state_locs(lw, false), state_locs(lw, true)];
        enum Step {
            Enter(usize),
            Leave(Vec<usize>),
        }
        let mut walk = vec![Step::Enter(0)];
        while let Some(step) = walk.pop() {
            let b = match step {
                Step::Leave(pushed) => {
                    for l in pushed {
                        stacks[l].pop();
                    }
                    continue;
                }
                Step::Enter(b) => b,
            };
            let mut pushed = Vec::new();
            for (id, l, _) in &ssa.phis[b] {
                stacks[*l].push(*id);
                pushed.push(*l);
            }
            let top = |l: usize,
                       stacks: &Vec<Vec<u32>>,
                       lw: &mut Lower,
                       inputs: &mut BTreeMap<usize, u32>|
             -> u32 {
                match stacks[l].last() {
                    Some(&v) => v,
                    None => *inputs
                        .entry(l)
                        .or_insert_with(|| lw.new_val(lw.locs.ty(l), ValDef::Input(l))),
                }
            };
            for s in blocks[b].stmts.iter_mut() {
                for a in s.args.iter_mut() {
                    if let Arg::Loc(l) = *a {
                        *a = Arg::Val(top(l, &stacks, lw, &mut ssa.inputs));
                    }
                }
                if let Some(l) = s.def {
                    let v = if s.op == "copy" {
                        let Arg::Val(src) = s.args[0] else {
                            unreachable!()
                        };
                        ssa.repl.insert(s.id, src);
                        ssa.loc_label.get_or_insert_with(src, || l);
                        src
                    } else {
                        ssa.loc_label.insert(s.id, l);
                        s.id
                    };
                    stacks[l].push(v);
                    pushed.push(l);
                }
            }
            let mut term_arg = None;
            match &mut blocks[b].term {
                PreTerm::Branch { cond: a, .. }
                | PreTerm::Indirect { target: a, .. }
                | PreTerm::Switch { target: a, .. } => {
                    if let Arg::Loc(l) = *a {
                        *a = Arg::Val(top(l, &stacks, lw, &mut ssa.inputs));
                    }
                    if let Arg::Val(v) = *a {
                        term_arg = Some(v);
                    }
                }
                _ => {}
            }
            if let Some(v) = term_arg {
                ssa.term_args.insert(b, v);
            }
            if let Some(params) = exit_params(&blocks[b].term) {
                let st = state_sets[params as usize]
                    .iter()
                    .map(|&l| (l, top(l, &stacks, lw, &mut ssa.inputs)))
                    .collect();
                ssa.states.insert(b, st);
            }
            for &s in &blocks[b].succs {
                let ph: Vec<usize> = ssa.phis[s].iter().map(|p| p.1).collect();
                for (i, l) in ph.into_iter().enumerate() {
                    let v = top(l, &stacks, lw, &mut ssa.inputs);
                    ssa.raw_incoming[s][i].push((b, v));
                }
            }
            walk.push(Step::Leave(pushed));
            for &c in children[b].iter().rev() {
                walk.push(Step::Enter(c));
            }
        }
        for (s, blk) in blocks.iter().enumerate() {
            for (i, raw) in ssa.raw_incoming[s].iter().enumerate() {
                let by_pred: HashMap<usize, u32> = raw.iter().copied().collect();
                ssa.phis[s][i].2 = blk.preds.iter().map(|p| by_pred[p]).collect();
            }
        }
        ssa.simplify(lw, blocks);
        ssa.remove_trivial_phis();
        ssa.simplify(lw, blocks);
        ssa.mark_live(blocks, opts);
        Ok(ssa)
    }

    /// Exact rewrites in reverse postorder: constant folding (up to 64 bits) and
    /// `extract`/`insert`/`zext`/`concat` identities, so a 32-bit register read after a
    /// 32-bit write is the written value rather than a chain of bit surgery.
    fn simplify(&mut self, lw: &mut Lower, blocks: &mut [PreBlock]) {
        struct Shape {
            op: &'static str,
            args: Vec<u32>,
            lo: Option<u32>,
        }
        let mut shapes: HashMap<u32, Shape> = HashMap::new();
        let width = |lw: &Lower, v: u32| match lw.vals[v as usize].0 {
            Ty::Bv(w) => w,
            _ => 0,
        };
        for &b in &self.rpo {
            for s in blocks[b].stmts.iter_mut() {
                if self.repl.contains_key(&s.id) {
                    continue;
                }
                for a in s.args.iter_mut() {
                    if let Arg::Val(v) = a {
                        *v = find(&self.repl, *v);
                    }
                }
                for _ in 0..4 {
                    let args: Vec<u32> = s
                        .args
                        .iter()
                        .map(|a| match a {
                            Arg::Val(v) => *v,
                            Arg::Loc(_) => unreachable!("renamed"),
                        })
                        .collect();
                    if s.op == "bitcast"
                        && let Some(Shape {
                            op: "bitcast",
                            args: a,
                            ..
                        }) = shapes.get(&args[0])
                        && lw.vals[a[0] as usize].0 == s.ty
                    {
                        self.repl.insert(s.id, a[0]);
                        break;
                    }
                    let Ty::Bv(w) = s.ty else { break };
                    if let Some(c) = fold(lw, s.op, w, &args, s.lo) {
                        let k = lw.konst(c, w / 8);
                        let Arg::Val(k) = k else { unreachable!() };
                        self.repl.insert(s.id, k);
                        break;
                    }
                    let shape = |v: u32| shapes.get(&v);
                    let rewrite: Option<(&'static str, Vec<u32>, Option<u32>)> =
                        match (s.op, args.as_slice()) {
                            ("zext" | "sext", &[x]) if width(lw, x) == w => {
                                self.repl.insert(s.id, x);
                                break;
                            }
                            ("extract", &[x]) => {
                                let lo = s.lo.unwrap_or(0);
                                if lo == 0 && width(lw, x) == w {
                                    self.repl.insert(s.id, x);
                                    break;
                                }
                                match shape(x) {
                                    Some(Shape {
                                        op: "zext" | "sext",
                                        args: a,
                                        ..
                                    }) if lo == 0 && width(lw, a[0]) >= w => {
                                        Some(("extract", vec![a[0]], Some(0)))
                                    }
                                    Some(Shape {
                                        op: "zext",
                                        args: a,
                                        ..
                                    }) if lo >= width(lw, a[0]) => {
                                        let k = lw.konst(0, w / 8);
                                        let Arg::Val(k) = k else { unreachable!() };
                                        self.repl.insert(s.id, k);
                                        break;
                                    }
                                    Some(Shape {
                                        op: "extract",
                                        args: a,
                                        lo: l2,
                                    }) => Some(("extract", vec![a[0]], Some(l2.unwrap_or(0) + lo))),
                                    Some(Shape {
                                        op: "insert",
                                        args: a,
                                        lo: l2,
                                    }) => {
                                        let (pl, pw) = (l2.unwrap_or(0), width(lw, a[1]));
                                        if lo == pl && w == pw {
                                            self.repl.insert(s.id, a[1]);
                                            break;
                                        } else if lo >= pl && lo + w <= pl + pw {
                                            Some(("extract", vec![a[1]], Some(lo - pl)))
                                        } else if lo + w <= pl || lo >= pl + pw {
                                            Some(("extract", vec![a[0]], Some(lo)))
                                        } else {
                                            None
                                        }
                                    }
                                    Some(Shape {
                                        op: "concat",
                                        args: a,
                                        ..
                                    }) => {
                                        let lw_bits = width(lw, a[1]);
                                        if lo + w <= lw_bits {
                                            Some(("extract", vec![a[1]], Some(lo)))
                                        } else if lo >= lw_bits {
                                            Some(("extract", vec![a[0]], Some(lo - lw_bits)))
                                        } else {
                                            None
                                        }
                                    }
                                    _ => None,
                                }
                            }
                            _ => None,
                        };
                    match rewrite {
                        Some((op, a, lo)) => {
                            s.op = op;
                            s.args = a.into_iter().map(Arg::Val).collect();
                            s.lo = lo;
                        }
                        None => break,
                    }
                }
                if !self.repl.contains_key(&s.id)
                    && matches!(
                        s.op,
                        "zext" | "sext" | "extract" | "insert" | "concat" | "bitcast"
                    )
                {
                    shapes.insert(
                        s.id,
                        Shape {
                            op: s.op,
                            args: s
                                .args
                                .iter()
                                .map(|a| match a {
                                    Arg::Val(v) => *v,
                                    Arg::Loc(_) => unreachable!(),
                                })
                                .collect(),
                            lo: s.lo,
                        },
                    );
                }
            }
        }
    }

    fn remove_trivial_phis(&mut self) {
        loop {
            let mut changed = false;
            for b in 0..self.phis.len() {
                for (id, _, inc) in &self.phis[b] {
                    if self.repl.contains_key(id) {
                        continue;
                    }
                    let mut same = None;
                    let mut trivial = true;
                    for &v in inc {
                        let v = find(&self.repl, v);
                        if v == *id || Some(v) == same {
                            continue;
                        }
                        if same.is_some() {
                            trivial = false;
                            break;
                        }
                        same = Some(v);
                    }
                    if trivial && let Some(v) = same {
                        self.repl.insert(*id, v);
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }
    }

    fn mark_live(&mut self, blocks: &[PreBlock], opts: &IrOptions) {
        // Where each value is defined: (block, phi index) or (block, stmt index).
        #[derive(Clone, Copy)]
        enum At {
            Phi(usize, usize),
            Stmt(usize, usize),
        }
        let mut at: IdMap<At> = IdMap::new();
        let mut work: Vec<u32> = Vec::new();
        for (b, blk) in blocks.iter().enumerate() {
            for (i, (id, _, _)) in self.phis[b].iter().enumerate() {
                if !self.repl.contains_key(id) {
                    at.insert(*id, At::Phi(b, i));
                }
            }
            for (i, s) in blk.stmts.iter().enumerate() {
                if self.repl.contains_key(&s.id) {
                    continue;
                }
                let pure = matches!(s.op, "call_def" | "opaque_out")
                    || (!matches!(
                        s.op,
                        "load" | "store" | "call" | "call_indirect" | "opaque" | "marker"
                    ));
                if !pure || opts.keep_dead {
                    work.push(s.id);
                }
                at.insert(s.id, At::Stmt(b, i));
            }
        }
        work.extend(self.term_args.values().copied());
        for st in self.states.values() {
            work.extend(st.values().copied());
        }
        for blk in blocks {
            if let PreTerm::Noreturn { call, .. } = blk.term {
                work.push(call);
            }
        }
        if opts.keep_dead {
            for phis in &self.phis {
                work.extend(phis.iter().map(|p| p.0));
            }
        }
        while let Some(v) = work.pop() {
            let v = find(&self.repl, v);
            if self.live.contains_key(&v) {
                continue;
            }
            self.live.insert(v, ());
            match at.get(&v) {
                Some(&At::Phi(b, i)) => work.extend(self.phis[b][i].2.iter().copied()),
                Some(&At::Stmt(b, i)) => {
                    work.extend(blocks[b].stmts[i].args.iter().map(|a| match a {
                        Arg::Val(v) => *v,
                        Arg::Loc(_) => unreachable!("renamed"),
                    }))
                }
                None => {}
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit(
        &self,
        builder: &Builder,
        lw: &Lower,
        blocks: &[PreBlock],
        decoded: &[Decoded],
        function: FunctionMeta,
        pcode_ops: usize,
        opts: &IrOptions,
        ctxs: &[CtxInfo],
        notes: &HashMap<(u32, u64), &'static str>,
    ) -> IrFunction {
        let locs = lw.locs;
        // Renumber: inputs, consts, then block order (phis, ops).
        let mut new_id: IdMap<u32> = IdMap::new();
        let mut next = 0u32;
        let mut alloc = |v: u32, new_id: &mut IdMap<u32>| -> u32 {
            new_id.get_or_insert_with(v, || {
                next += 1;
                next - 1
            })
        };
        let mut inputs = Vec::new();
        for (&l, &v) in &self.inputs {
            if self.live.contains_key(&v) {
                inputs.push(Input {
                    id: alloc(v, &mut new_id),
                    loc: locs.names[l].clone(),
                    ty: locs.ty(l),
                });
            }
        }
        let mut const_list: Vec<(u32, u64, u32)> = lw
            .consts
            .iter()
            .filter(|(_, v)| self.live.contains_key(v))
            .map(|(&(val, bits), &v)| (v, val, bits))
            .collect();
        const_list.sort_by_key(|&(_, val, bits)| (bits, val));
        let consts: Vec<Const> = const_list
            .iter()
            .map(|&(v, val, bits)| Const {
                id: alloc(v, &mut new_id),
                ty: Ty::Bv(bits),
                value: format!("0x{val:x}"),
            })
            .collect();
        // Block order: reverse postorder, so definitions precede uses outside phis.
        let mut block_id = vec![0u32; blocks.len()];
        for (i, &b) in self.rpo.iter().enumerate() {
            block_id[b] = i as u32;
        }
        for &b in &self.rpo {
            for (id, _, _) in &self.phis[b] {
                if self.live.contains_key(id) && !self.repl.contains_key(id) {
                    alloc(*id, &mut new_id);
                }
            }
            for s in &blocks[b].stmts {
                if self.live.contains_key(&s.id) && !self.repl.contains_key(&s.id) {
                    alloc(s.id, &mut new_id);
                }
            }
        }
        let map = |v: u32| -> u32 { *new_id.get(&find(&self.repl, v)).expect("live value") };
        let state_map = |st: &BTreeMap<usize, u32>| -> BTreeMap<String, u32> {
            st.iter()
                .map(|(&l, &v)| (locs.names[l].clone(), map(v)))
                .collect()
        };
        let mut stmt_by_id: HashMap<u32, &Stmt> = HashMap::new();
        if blocks
            .iter()
            .any(|b| b.stmts.iter().any(|s| s.op == "call_indirect"))
        {
            stmt_by_id = blocks
                .iter()
                .flat_map(|b| b.stmts.iter())
                .map(|s| (s.id, s))
                .collect();
        }
        let mut out_blocks = Vec::with_capacity(blocks.len());
        let mut nphis = 0;
        let mut nops = 0;
        for &b in &self.rpo {
            let blk = &blocks[b];
            let phis: Vec<Phi> = self.phis[b]
                .iter()
                .filter(|(id, _, _)| self.live.contains_key(id) && !self.repl.contains_key(id))
                .map(|(id, l, inc)| Phi {
                    id: map(*id),
                    loc: locs.names[*l].clone(),
                    ty: locs.ty(*l),
                    incoming: blk
                        .preds
                        .iter()
                        .zip(inc)
                        .map(|(&p, &v)| Incoming {
                            block: block_id[p],
                            value: map(v),
                        })
                        .collect(),
                })
                .collect();
            nphis += phis.len();
            let mut ops = Vec::new();
            for s in &blk.stmts {
                if !self.live.contains_key(&s.id) || self.repl.contains_key(&s.id) {
                    continue;
                }
                let args: Vec<u32> = s
                    .args
                    .iter()
                    .map(|a| match a {
                        Arg::Val(v) => map(*v),
                        Arg::Loc(_) => unreachable!(),
                    })
                    .collect();
                let mut target = s.target.clone();
                if s.op == "call_indirect"
                    && let Some(t) = target.as_mut()
                {
                    resolve_indirect(builder, lw, &stmt_by_id, &self.repl, s.args[1], t);
                    if let Some(o) = t.object {
                        t.object = Some(map(o));
                    }
                }
                ops.push(Op {
                    id: map(s.id),
                    op: s.op,
                    ty: s.ty,
                    args,
                    va: s.va,
                    loc: self.loc_label.get(&s.id).map(|&l| locs.names[l].clone()),
                    lo: s.lo,
                    bytes: s.bytes,
                    target,
                    class: s.class,
                    detail: s.detail.clone(),
                    pred: s.pred,
                });
            }
            nops += ops.len();
            let term = match &blk.term {
                PreTerm::Jump(t) => Term::Jump {
                    target: block_id[*t],
                },
                PreTerm::Branch { va, then, els, .. } => Term::Branch {
                    va: *va,
                    cond: map(self.term_args[&b]),
                    then: block_id[*then],
                    els: block_id[*els],
                },
                PreTerm::Return { va } => Term::Return {
                    va: *va,
                    state: state_map(&self.states[&b]),
                },
                PreTerm::TailCall { va, target } => Term::TailCall {
                    va: *va,
                    target: target.clone(),
                    state: state_map(&self.states[&b]),
                },
                PreTerm::Indirect { va, text, .. } => Term::Indirect {
                    va: *va,
                    target: map(self.term_args[&b]),
                    text: text.clone(),
                    state: state_map(&self.states[&b]),
                },
                PreTerm::Switch {
                    va, text, cases, ..
                } => Term::Switch {
                    va: *va,
                    target: map(self.term_args[&b]),
                    text: text.clone(),
                    cases: cases
                        .iter()
                        .map(|&(cva, blk)| SwitchCase {
                            va: cva,
                            block: block_id[blk],
                        })
                        .collect(),
                },
                PreTerm::Noreturn { va, call } => Term::Noreturn {
                    va: *va,
                    call: map(*call),
                },
                PreTerm::Unsupported { va, text, reason } => Term::Unsupported {
                    va: *va,
                    text: text.clone(),
                    reason: reason.clone(),
                },
                &PreTerm::LoopBound {
                    va,
                    header_va,
                    bound,
                } => Term::LoopBoundExceeded {
                    va,
                    header_va,
                    bound,
                },
            };
            out_blocks.push(Block {
                id: block_id[b],
                ctx: blk.ctx,
                start_va: blk.start_va,
                instructions: blk
                    .insns
                    .iter()
                    .map(|&i| Insn {
                        va: decoded[i].va,
                        len: decoded[i].len,
                        text: decoded[i].text.clone(),
                    })
                    .collect(),
                preds: blk.preds.iter().map(|&p| block_id[p]).collect(),
                phis,
                ops,
                term,
                succs: blk
                    .succs
                    .iter()
                    .map(|&s| Edge {
                        block: block_id[s],
                        back_edge: self.back.contains(&(b, s)),
                        irreducible: self.irreducible.contains(&(b, s)),
                    })
                    .collect(),
                iteration: blk.iteration.clone(),
            });
        }
        // Natural loops, merged per header.
        let mut loops: BTreeMap<usize, (BTreeSet<usize>, BTreeSet<usize>)> = BTreeMap::new();
        for &(latch, header) in &self.back {
            let e = loops.entry(header).or_default();
            e.0.insert(latch);
            e.1.insert(header);
            let mut work = vec![latch];
            while let Some(x) = work.pop() {
                if e.1.insert(x) {
                    work.extend(blocks[x].preds.iter().copied());
                }
            }
        }
        let loops = loops
            .into_iter()
            .map(|(h, (latches, body))| Loop {
                header: block_id[h],
                latches: latches.iter().map(|&b| block_id[b]).collect(),
                blocks: {
                    let mut v: Vec<u32> = body.iter().map(|&b| block_id[b]).collect();
                    v.sort();
                    v
                },
            })
            .collect();
        let targets: HashMap<u32, &CallTarget> = out_blocks
            .iter()
            .flat_map(|b| b.ops.iter())
            .filter_map(|o| o.target.as_ref().map(|t| (o.id, t)))
            .collect();
        let unsupported: Vec<Unsupported> = lw
            .unsupported
            .iter()
            // An approximation nothing uses was removed with its op.
            .filter(|u| {
                u.kind != "fp_approx"
                    || u.value.is_some_and(|v| {
                        let v = find(&self.repl, v);
                        self.live.contains_key(&v) && !self.repl.contains_key(&v)
                    })
            })
            .map(|u| {
                let value = u.value.map(map);
                let detail = match value.and_then(|v| targets.get(&v)) {
                    Some(t) if u.kind == "indirect_call" => match t.kind {
                        "import" => {
                            format!("through import slot {}", t.name.as_deref().unwrap_or("?"))
                        }
                        "vtable" => format!("virtual call, slot {}", t.slot.unwrap_or(0)),
                        _ => u.detail.clone(),
                    },
                    _ => u.detail.clone(),
                };
                Unsupported {
                    value,
                    detail,
                    block: block_id[u.block as usize],
                    ..u.clone()
                }
            })
            .collect();
        let abi_reg = |r: &str| -> Option<AbiReg> {
            let (loc, lo, width) = locs.by_reg(builder.lifter, r)?;
            Some(AbiReg {
                reg: r.to_string(),
                loc: locs.names[loc].clone(),
                lo,
                width,
            })
        };
        let mut not_inlined = Vec::new();
        for b in &out_blocks {
            for o in &b.ops {
                let reason = match (o.op, &o.target) {
                    ("call_indirect", Some(t)) if t.kind == "import" => "import",
                    ("call_indirect", _) => "indirect",
                    ("call", _) => notes
                        .get(&(b.ctx, o.va))
                        .copied()
                        .unwrap_or("unknown_target"),
                    _ => continue,
                };
                not_inlined.push(NotInlined {
                    ctx: b.ctx,
                    va: o.va,
                    value: Some(o.id),
                    target: o.target.clone().expect("calls carry a target"),
                    reason,
                });
            }
            if let Term::TailCall { va, target, .. } = &b.term {
                not_inlined.push(NotInlined {
                    ctx: b.ctx,
                    va: *va,
                    value: None,
                    target: target.clone(),
                    reason: "tail_call",
                });
            }
        }
        not_inlined.sort_by_key(|n| (n.ctx, n.va));
        let inlining = Inlining {
            depth: opts.inline_depth,
            contexts: ctxs
                .iter()
                .enumerate()
                .map(|(i, c)| Context {
                    id: i as u32,
                    function: c.function.clone(),
                    entry_va: c.entry,
                    parent: c.parent,
                    call_va: c.parent.map(|_| c.call_va),
                    depth: c.depth,
                })
                .collect(),
            not_inlined,
        };
        let stats = Stats {
            instructions: decoded.len(),
            pcode_ops,
            blocks: out_blocks.len(),
            values: new_id.len(),
            phis: nphis,
            ops: nops,
            unsupported: unsupported.len(),
        };
        IrFunction {
            schema: SCHEMA,
            schema_version: SCHEMA_VERSION,
            function,
            semantics: Semantics {
                lifter: "ghidra-sleigh",
                sla_sha256: builder.lifter.sla.sha256.clone(),
                language: "x86:LE:64:default",
                endian: "little",
                dead_values_removed: !opts.keep_dead,
                float: FloatSemantics {
                    rounding: "rne",
                    denormals: "ieee",
                    nan: "unspecified_payload",
                    fptosi_invalid: "integer_indefinite",
                    exception_flags: false,
                },
            },
            abi: Abi {
                convention: "win64",
                params: PARAMS.iter().filter_map(|r| abi_reg(r)).collect(),
                float_params: FLOAT_PARAMS.iter().filter_map(|r| abi_reg(r)).collect(),
                stack_args_offset: 0x28,
                returns: ["RAX", "XMM0"].iter().filter_map(|r| abi_reg(r)).collect(),
                call_preserves: CALL_PRESERVES.iter().map(|s| s.to_string()).collect(),
                call_extrapop: 8,
            },
            inputs,
            consts,
            blocks: out_blocks,
            loops,
            unsupported,
            inlining,
            slice: None,
            unrolling: None,
            stats,
        }
    }
}

/// Evaluate an op whose arguments are all constants of at most 64 bits (p-code semantics:
/// shifts by the width or more give 0, or the sign for `ashr`; division by zero is not folded).
fn fold(lw: &Lower, op: &str, w: u32, args: &[u32], lo: Option<u32>) -> Option<u64> {
    if w > 64 || args.is_empty() {
        return None;
    }
    let mut c = Vec::with_capacity(args.len());
    for &a in args {
        match lw.vals[a as usize] {
            (Ty::Bv(bits), ValDef::Const(v)) if bits <= 64 => c.push((v, bits)),
            _ => return None,
        }
    }
    let mask = |bits: u32| {
        if bits >= 64 {
            u64::MAX
        } else {
            (1u64 << bits) - 1
        }
    };
    let sx = |v: u64, bits: u32| -> i64 {
        if bits >= 64 {
            v as i64
        } else {
            ((v << (64 - bits)) as i64) >> (64 - bits)
        }
    };
    let (a, ab) = c[0];
    let b = c.get(1).map(|x| x.0).unwrap_or(0);
    let r = match op {
        "add" => a.wrapping_add(b),
        "sub" => a.wrapping_sub(b),
        "mul" => a.wrapping_mul(b),
        "udiv" if b != 0 => a / b,
        "urem" if b != 0 => a % b,
        "and" => a & b,
        "or" => a | b,
        "xor" => a ^ b,
        "shl" => {
            if b >= ab as u64 {
                0
            } else {
                a << b
            }
        }
        "lshr" => {
            if b >= ab as u64 {
                0
            } else {
                a >> b
            }
        }
        "ashr" => (sx(a, ab) >> b.min(63)) as u64,
        "neg" => a.wrapping_neg(),
        "not" => !a,
        "zext" => a,
        "sext" => sx(a, ab) as u64,
        "extract" => a.checked_shr(lo.unwrap_or(0)).unwrap_or(0),
        "eq" => (a == b) as u64,
        "ne" => (a != b) as u64,
        "ult" => (a < b) as u64,
        "ule" => (a <= b) as u64,
        "slt" => (sx(a, ab) < sx(b, ab)) as u64,
        "sle" => (sx(a, ab) <= sx(b, ab)) as u64,
        "carry" => ((a.wrapping_add(b) & mask(ab)) < a) as u64,
        "scarry" => {
            let s = sx(a.wrapping_add(b) & mask(ab), ab);
            ((sx(a, ab) < 0) == (sx(b, ab) < 0) && (s < 0) != (sx(a, ab) < 0)) as u64
        }
        "sborrow" => {
            let s = sx(a.wrapping_sub(b) & mask(ab), ab);
            ((sx(a, ab) < 0) != (sx(b, ab) < 0) && (s < 0) != (sx(a, ab) < 0)) as u64
        }
        "bool_not" => a ^ 1,
        "bool_and" => a & b,
        "bool_or" => a | b,
        "bool_xor" => a ^ b,
        "popcount" => a.count_ones() as u64,
        "lzcount" => (a.leading_zeros() - (64 - ab)) as u64,
        _ => return None,
    };
    Some(r & mask(w))
}

/// Whether a terminator exits the function, and if so whether its state includes the
/// parameter registers (a tail call or indirect jump passes them on).
/// Immediate dominators over `succs` from block 0 (every block reachable).
fn idoms(succs: &[Vec<usize>]) -> Vec<usize> {
    let n = succs.len();
    let mut preds = vec![Vec::new(); n];
    for (b, ss) in succs.iter().enumerate() {
        for &s in ss {
            preds[s].push(b);
        }
    }
    let mut order = Vec::with_capacity(n);
    let mut seen = vec![false; n];
    let mut stack = vec![(0usize, 0usize)];
    seen[0] = true;
    while let Some((b, i)) = stack.pop() {
        if i < succs[b].len() {
            stack.push((b, i + 1));
            let s = succs[b][i];
            if !std::mem::replace(&mut seen[s], true) {
                stack.push((s, 0));
            }
        } else {
            order.push(b);
        }
    }
    order.reverse();
    let mut rpo = vec![0usize; n];
    for (i, &b) in order.iter().enumerate() {
        rpo[b] = i;
    }
    let mut idom = vec![usize::MAX; n];
    idom[0] = 0;
    let mut changed = true;
    while changed {
        changed = false;
        for &b in order.iter().skip(1) {
            let mut new = usize::MAX;
            for &p in &preds[b] {
                if idom[p] == usize::MAX {
                    continue;
                }
                new = if new == usize::MAX {
                    p
                } else {
                    let (mut x, mut y) = (p, new);
                    while x != y {
                        while rpo[x] > rpo[y] {
                            x = idom[x];
                        }
                        while rpo[y] > rpo[x] {
                            y = idom[y];
                        }
                    }
                    x
                };
            }
            if idom[b] != new {
                idom[b] = new;
                changed = true;
            }
        }
    }
    idom
}

/// `--unroll-loops N`, on the pre-SSA CFG (so SSA construction does the renaming). Each
/// block is copied once per combination of iteration counts of the natural loops around it:
/// entering a loop at its header starts at 0, a back edge adds 1, and the back edge that
/// would reach `n` goes to a `loop_bound_exceeded` block instead. Paths with at most `n`
/// iterations per loop entry are kept exactly; every longer execution reaches such an exit.
/// Retreating edges into a non-header (irreducible cycles) are not loops here and stay.
fn unroll(
    blocks: Vec<PreBlock>,
    n: u32,
    lw: &mut Lower,
    decoded: &[Decoded],
    max_insns: usize,
) -> Result<(Vec<PreBlock>, Unrolling)> {
    let succs: Vec<Vec<usize>> = blocks.iter().map(|b| b.succs.clone()).collect();
    let idom = idoms(&succs);
    let dominates = |a: usize, mut b: usize| loop {
        if a == b {
            return true;
        }
        if b == 0 {
            return false;
        }
        b = idom[b];
    };
    let mut preds = vec![Vec::new(); blocks.len()];
    for (b, ss) in succs.iter().enumerate() {
        for &s in ss {
            preds[s].push(b);
        }
    }
    // Natural loops, merged per header.
    let mut bodies: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for (u, ss) in succs.iter().enumerate() {
        for &h in ss {
            if dominates(h, u) {
                let body = bodies.entry(h).or_insert_with(|| BTreeSet::from([h]));
                let mut work = vec![u];
                while let Some(x) = work.pop() {
                    if body.insert(x) {
                        work.extend(preds[x].iter().copied());
                    }
                }
            }
        }
    }
    let headers: Vec<usize> = bodies.keys().copied().collect();
    // The loops around each block, outermost (largest) first.
    let mut around: Vec<Vec<usize>> = vec![Vec::new(); blocks.len()];
    for (l, h) in headers.iter().enumerate() {
        for &b in &bodies[h] {
            around[b].push(l);
        }
    }
    for a in around.iter_mut() {
        a.sort_by_key(|&l| std::cmp::Reverse(bodies[&headers[l]].len()));
    }
    let info = Unrolling {
        bound: n,
        loops: headers
            .iter()
            .map(|&h| UnrolledLoop {
                ctx: blocks[h].ctx,
                header_va: blocks[h].start_va,
                depth: around[h].len() as u32 - 1,
            })
            .collect(),
        exits: 0,
    };
    if headers.is_empty() {
        return Ok((blocks, info));
    }
    enum Next {
        Copy(usize, Vec<u32>),
        Exceeded(usize),
    }
    let step = |b: usize, cb: &[u32], s: usize| -> Next {
        let mut cs = Vec::with_capacity(around[s].len());
        for &l in &around[s] {
            match around[b].iter().position(|&x| x == l) {
                Some(p) if headers[l] == s => {
                    if cb[p] + 1 >= n {
                        return Next::Exceeded(l);
                    }
                    cs.push(cb[p] + 1);
                }
                Some(p) => cs.push(cb[p]),
                None => cs.push(0),
            }
        }
        Next::Copy(s, cs)
    };
    let mut unsupported: HashMap<usize, Vec<Unsupported>> = HashMap::new();
    for u in std::mem::take(&mut lw.unsupported) {
        unsupported.entry(u.block as usize).or_default().push(u);
    }
    let mut index: HashMap<(usize, Vec<u32>), usize> = HashMap::new();
    let mut out: Vec<PreBlock> = Vec::new();
    let mut work = VecDeque::new();
    let mut used = vec![false; blocks.len()];
    let (mut insns, mut exits) = (0usize, 0u32);
    let entry = (0usize, vec![0u32; around[0].len()]);
    index.insert(entry.clone(), 0);
    out.push(blocks[0].clone());
    work.push_back(entry);
    while let Some((b, cb)) = work.pop_front() {
        let me = index[&(b, cb.clone())];
        let blk = &blocks[b];
        insns += blk.insns.len();
        if insns > max_insns {
            bail!("--unroll-loops {n}: the unrolled function exceeds {max_insns} instructions");
        }
        // The first copy keeps the block's value ids; later copies get fresh ones.
        let mut ids: HashMap<u32, u32> = HashMap::new();
        if std::mem::replace(&mut used[b], true) {
            for st in &blk.stmts {
                ids.insert(st.id, lw.new_val(st.ty, ValDef::Stmt));
            }
        }
        let arg = |a: Arg| match a {
            Arg::Val(v) => Arg::Val(ids.get(&v).copied().unwrap_or(v)),
            a => a,
        };
        let stmts: Vec<Stmt> = blk
            .stmts
            .iter()
            .map(|st| Stmt {
                id: ids.get(&st.id).copied().unwrap_or(st.id),
                args: st.args.iter().map(|&a| arg(a)).collect(),
                ..st.clone()
            })
            .collect();
        for u in unsupported.get(&b).into_iter().flatten() {
            lw.unsupported.push(Unsupported {
                block: me as u32,
                value: u.value.map(|v| ids.get(&v).copied().unwrap_or(v)),
                ..u.clone()
            });
        }
        let latch_va = blk.insns.last().map_or(blk.start_va, |&i| decoded[i].va);
        let mut target = |s: usize, out: &mut Vec<PreBlock>, work: &mut VecDeque<_>| -> usize {
            match step(b, &cb, s) {
                Next::Copy(s, cs) => *index.entry((s, cs.clone())).or_insert_with(|| {
                    out.push(blocks[s].clone());
                    work.push_back((s, cs));
                    out.len() - 1
                }),
                Next::Exceeded(l) => {
                    exits += 1;
                    let h = headers[l];
                    out.push(PreBlock {
                        ctx: blk.ctx,
                        start_va: blocks[h].start_va,
                        insns: Vec::new(),
                        stmts: Vec::new(),
                        term: PreTerm::LoopBound {
                            va: latch_va,
                            header_va: blocks[h].start_va,
                            bound: n,
                        },
                        succs: Vec::new(),
                        preds: Vec::new(),
                        iteration: cb.clone(),
                    });
                    out.len() - 1
                }
            }
        };
        let term = match &blk.term {
            &PreTerm::Jump(t) => PreTerm::Jump(target(t, &mut out, &mut work)),
            PreTerm::Branch {
                va,
                cond,
                then,
                els,
            } => {
                let t = target(*then, &mut out, &mut work);
                let e = if els == then {
                    t
                } else {
                    target(*els, &mut out, &mut work)
                };
                PreTerm::Branch {
                    va: *va,
                    cond: arg(*cond),
                    then: t,
                    els: e,
                }
            }
            PreTerm::Indirect { va, target, text } => PreTerm::Indirect {
                va: *va,
                target: arg(*target),
                text: text.clone(),
            },
            PreTerm::Switch {
                va,
                target: t,
                text,
                cases,
            } => PreTerm::Switch {
                va: *va,
                target: arg(*t),
                text: text.clone(),
                cases: cases
                    .iter()
                    .map(|&(cva, blk)| (cva, target(blk, &mut out, &mut work)))
                    .collect(),
            },
            &PreTerm::Noreturn { va, call } => PreTerm::Noreturn {
                va,
                call: ids.get(&call).copied().unwrap_or(call),
            },
            t => t.clone(),
        };
        let o = &mut out[me];
        o.stmts = stmts;
        o.term = term;
        o.iteration = cb.clone();
    }
    for blk in out.iter_mut() {
        blk.succs = match &blk.term {
            PreTerm::Jump(t) => vec![*t],
            PreTerm::Branch { then, els, .. } if then == els => vec![*then],
            PreTerm::Branch { then, els, .. } => vec![*then, *els],
            PreTerm::Switch { cases, .. } => switch_succs(cases),
            _ => Vec::new(),
        };
        blk.preds.clear();
    }
    Ok((out, Unrolling { exits, ..info }))
}

/// Distinct case blocks in first-seen order.
fn switch_succs(cases: &[(u64, usize)]) -> Vec<usize> {
    let mut out = Vec::new();
    for &(_, b) in cases {
        if !out.contains(&b) {
            out.push(b);
        }
    }
    out
}

fn exit_params(t: &PreTerm) -> Option<bool> {
    match t {
        PreTerm::Return { .. } => Some(false),
        PreTerm::TailCall { .. } | PreTerm::Indirect { .. } => Some(true),
        _ => None,
    }
}

/// Locations an exit reports: memory, the return registers and the callee-saved registers,
/// plus the parameter registers with `params`.
fn state_locs(lw: &Lower, params: bool) -> Vec<usize> {
    let mut v: BTreeSet<usize> = BTreeSet::new();
    v.insert(MEM);
    let extra: &[&str] = if params {
        &["RCX", "RDX", "R8", "R9", "XMM1", "XMM2", "XMM3"]
    } else {
        &[]
    };
    for r in ["RAX", "XMM0"]
        .iter()
        .chain(CALL_PRESERVES.iter())
        .chain(extra.iter())
    {
        if let Some((l, _, _)) = lw.locs.by_reg(lw.lifter, r) {
            v.insert(l);
        }
    }
    v.into_iter().collect()
}

/// Name an indirect call's target from the shape of its address: `[const]` through an import
/// slot, or `[[obj]+off]` (a vtable slot). The call stays opaque either way.
fn resolve_indirect(
    builder: &Builder,
    lw: &Lower,
    stmts: &HashMap<u32, &Stmt>,
    repl: &IdMap<u32>,
    target: Arg,
    out: &mut CallTarget,
) {
    let Arg::Val(t) = target else { return };
    let def = |v: u32| -> Option<&Stmt> { stmts.get(&find(repl, v)).copied() };
    let konst = |v: u32| -> Option<u64> {
        match lw.vals.get(find(repl, v) as usize)? {
            (_, ValDef::Const(c)) => Some(*c),
            _ => None,
        }
    };
    let arg = |s: &Stmt, i: usize| -> Option<u32> {
        match s.args.get(i)? {
            Arg::Val(v) => Some(*v),
            Arg::Loc(_) => None,
        }
    };
    let Some(load) = def(t).filter(|s| s.op == "load") else {
        return;
    };
    let Some(addr) = arg(load, 1) else { return };
    if let Some(slot) = konst(addr) {
        if let Mapped::Import { name, noreturn, .. } = builder.program.mapped(slot) {
            out.kind = "import";
            out.va = Some(slot);
            out.name = Some(name);
            out.noreturn = noreturn;
        }
        return;
    }
    // [vptr + off] where vptr = [obj]
    let (vptr, off) = match def(addr) {
        Some(s) if s.op == "add" => match (arg(s, 0), arg(s, 1).and_then(konst)) {
            (Some(b), Some(k)) => (b, k),
            _ => return,
        },
        Some(s) if s.op == "load" => (addr, 0),
        _ => return,
    };
    if let Some(vl) = def(vptr).filter(|s| s.op == "load")
        && let Some(obj) = arg(vl, 1)
        && off % 8 == 0
    {
        out.kind = "vtable";
        out.slot = Some((off / 8) as u32);
        out.object = Some(find(repl, obj));
    }
}

/// Lift the function at `entry` (decoding only inside `ranges`) to SSA.
pub fn lift_function(
    lifter: &Lifter,
    program: &dyn Program,
    name: &str,
    entry: u64,
    ranges: &[(u64, u64)],
    opts: &IrOptions,
) -> Result<IrFunction> {
    Builder::new(lifter, program)?.build(name, entry, ranges, opts)
}

/// A compact listing: `%id = op.ty(args)` per value, terminators, loops and unsupported nodes.
pub fn to_text(f: &IrFunction) -> String {
    use std::fmt::Write;
    let mut names: HashMap<u32, String> = HashMap::new();
    for i in &f.inputs {
        names.insert(i.id, format!("{}.0", i.loc));
    }
    for c in &f.consts {
        names.insert(c.id, c.value.clone());
    }
    let n = |v: u32| names.get(&v).cloned().unwrap_or_else(|| format!("%{v}"));
    let ty = |t: &Ty| match t {
        Ty::Bv(w) => format!("bv{w}"),
        Ty::F16 => "f16".into(),
        Ty::F32 => "f32".into(),
        Ty::F64 => "f64".into(),
        Ty::Mem => "mem".into(),
        Ty::None => "none".into(),
    };
    let mut s = String::new();
    let _ = writeln!(
        s,
        "IR {} @0x{:x} | {} insns, {} blocks, {} values, {} phis, {} loops, {} unsupported",
        f.function.name,
        f.function.entry_va,
        f.stats.instructions,
        f.stats.blocks,
        f.stats.values,
        f.stats.phis,
        f.loops.len(),
        f.stats.unsupported
    );
    for b in &f.blocks {
        let succs: Vec<String> = b
            .succs
            .iter()
            .map(|e| format!("b{}{}", e.block, if e.back_edge { " (back)" } else { "" }))
            .collect();
        let _ = writeln!(
            s,
            "b{} @0x{:x}  preds [{}]  succs [{}]",
            b.id,
            b.start_va,
            b.preds
                .iter()
                .map(|p| format!("b{p}"))
                .collect::<Vec<_>>()
                .join(", "),
            succs.join(", ")
        );
        for i in &b.instructions {
            let _ = writeln!(s, "    ; 0x{:x}  {}", i.va, i.text);
        }
        for p in &b.phis {
            let inc: Vec<String> = p
                .incoming
                .iter()
                .map(|i| format!("b{}: {}", i.block, n(i.value)))
                .collect();
            let _ = writeln!(
                s,
                "  %{} = phi.{} {} [{}]",
                p.id,
                ty(&p.ty),
                p.loc,
                inc.join(", ")
            );
        }
        for o in &b.ops {
            let mut extra = String::new();
            if let Some(lo) = o.lo {
                let _ = write!(extra, " lo={lo}");
            }
            if let Some(by) = o.bytes {
                let _ = write!(extra, " bytes={by}");
            }
            if let Some(t) = &o.target {
                let _ = write!(extra, " {}", t.kind);
                if let Some(name) = &t.name {
                    let _ = write!(extra, " {name}");
                } else if let Some(va) = t.va {
                    let _ = write!(extra, " 0x{va:x}");
                }
                if let Some(slot) = t.slot {
                    let _ = write!(extra, " slot {slot}");
                }
            }
            if let Some(d) = &o.detail {
                let _ = write!(extra, " {d}");
            }
            if let Some(l) = &o.loc {
                let _ = write!(extra, "  -> {l}");
            }
            let args: Vec<String> = o.args.iter().map(|&a| n(a)).collect();
            let _ = writeln!(
                s,
                "  %{} = {}.{}({}){extra}",
                o.id,
                o.op,
                ty(&o.ty),
                args.join(", ")
            );
        }
        let state = |st: &BTreeMap<String, u32>| -> String {
            ["RAX", "ZMM0", "RSP", "mem"]
                .iter()
                .filter_map(|k| st.get(*k).map(|&v| format!("{k}={}", n(v))))
                .collect::<Vec<_>>()
                .join(" ")
        };
        let t = match &b.term {
            Term::Jump { target } => format!("jump b{target}"),
            Term::Branch {
                cond, then, els, ..
            } => format!("branch {} ? b{then} : b{els}", n(*cond)),
            Term::Choice { then, els, .. } => format!("choice b{then} | b{els}"),
            Term::Return { state: st, .. } => format!("return {}", state(st)),
            Term::TailCall {
                target, state: st, ..
            } => format!(
                "tail_call {} {}",
                target
                    .name
                    .clone()
                    .unwrap_or_else(|| format!("0x{:x}", target.va.unwrap_or(0))),
                state(st)
            ),
            Term::Indirect { target, text, .. } => format!("indirect {} ({text})", n(*target)),
            Term::Switch {
                target,
                text,
                cases,
                ..
            } => format!(
                "switch {} ({text}): {}",
                n(*target),
                cases
                    .iter()
                    .map(|c| format!("0x{:x}->b{}", c.va, c.block))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Term::Noreturn { call, .. } => format!("noreturn after %{call}"),
            Term::LoopBoundExceeded {
                header_va, bound, ..
            } => format!("loop_bound_exceeded (loop 0x{header_va:x}, bound {bound})"),
            Term::Unsupported { va, text, reason } => {
                format!("unsupported at 0x{va:x} ({text}): {reason}")
            }
        };
        let _ = writeln!(s, "  {t}");
    }
    for l in &f.loops {
        let _ = writeln!(
            s,
            "LOOP header b{} latches {:?} blocks {:?}",
            l.header, l.latches, l.blocks
        );
    }
    for u in &f.unsupported {
        let _ = writeln!(
            s,
            "UNSUPPORTED 0x{:x} {:<13} {}  ({})",
            u.va, u.kind, u.detail, u.text
        );
    }
    s
}

/// Lift the function at (or containing) `rva` of an `occam-bin` index, with names, noreturn
/// knowledge and user signatures from the index and its overlay.
pub fn lift_indexed(
    lifter: &Lifter,
    db: &occam_bin::BinDb,
    rva: u32,
    opts: &IrOptions,
) -> Result<IrFunction> {
    let program = crate::BinProgram::new(db);
    Builder::new(lifter, &program)?.build_indexed(db, rva, opts)
}

impl Builder<'_> {
    /// [`lift_indexed`] with this builder (its `program` should be a `BinProgram` over `db`).
    pub fn build_indexed(
        &mut self,
        db: &occam_bin::BinDb,
        rva: u32,
        opts: &IrOptions,
    ) -> Result<IrFunction> {
        let f = db
            .function_at(rva)
            .or_else(|| db.function_containing(rva))
            .ok_or_else(|| anyhow::anyhow!("0x{:x} is not in a known function", db.va(rva)))?;
        let mut ranges: Vec<(u64, u64)> = db
            .function_ranges(f.rva)
            .into_iter()
            .map(|(b, e)| (db.va(b), db.va(e)))
            .collect();
        if ranges.is_empty() {
            ranges.push((db.va(f.rva), db.va(f.end_rva.max(f.rva + 1))));
        }
        let name = db.func_label(f.rva);
        self.build(&name, db.va(f.rva), &ranges, opts)
    }
}

/// Structural checks a consumer relies on: unique ids, every use defined, phi arity, block
/// references in range, and dominance of definitions over non-phi uses.
pub fn validate(f: &IrFunction) -> Result<()> {
    let nb = f.blocks.len() as u32;
    let mut def_block: HashMap<u32, (u32, usize)> = HashMap::new();
    for i in &f.inputs {
        if def_block.insert(i.id, (u32::MAX, 0)).is_some() {
            bail!("duplicate id {}", i.id);
        }
    }
    for c in &f.consts {
        if def_block.insert(c.id, (u32::MAX, 0)).is_some() {
            bail!("duplicate id {}", c.id);
        }
    }
    for (bi, b) in f.blocks.iter().enumerate() {
        if b.id != bi as u32 {
            bail!("block {} out of order", b.id);
        }
        for p in &b.phis {
            if def_block.insert(p.id, (b.id, 0)).is_some() {
                bail!("duplicate id {}", p.id);
            }
            if p.incoming.len() != b.preds.len() {
                bail!(
                    "phi {} has {} incoming for {} preds",
                    p.id,
                    p.incoming.len(),
                    b.preds.len()
                );
            }
        }
        for (k, o) in b.ops.iter().enumerate() {
            if def_block.insert(o.id, (b.id, k + 1)).is_some() {
                bail!("duplicate id {}", o.id);
            }
        }
    }
    // Dominators of the emitted CFG (block 0 is the entry; ids are in reverse postorder).
    let mut idom: Vec<u32> = vec![u32::MAX; nb as usize];
    if nb > 0 {
        idom[0] = 0;
    }
    let mut changed = true;
    while changed {
        changed = false;
        for b in f.blocks.iter().skip(1) {
            let mut new = u32::MAX;
            for &p in &b.preds {
                if idom[p as usize] == u32::MAX {
                    continue;
                }
                new = if new == u32::MAX {
                    p
                } else {
                    let (mut x, mut y) = (p, new);
                    while x != y {
                        while x > y {
                            x = idom[x as usize];
                        }
                        while y > x {
                            y = idom[y as usize];
                        }
                    }
                    x
                };
            }
            if idom[b.id as usize] != new {
                idom[b.id as usize] = new;
                changed = true;
            }
        }
    }
    let dominates = |a: u32, mut b: u32| loop {
        if a == b {
            return true;
        }
        if b == 0 || b == u32::MAX {
            return false;
        }
        b = idom[b as usize];
    };
    let check_use = |v: u32, at_block: u32, at_pos: usize| -> Result<()> {
        let &(db, dpos) = def_block
            .get(&v)
            .ok_or_else(|| anyhow::anyhow!("use of undefined value {v}"))?;
        if db == u32::MAX {
            return Ok(());
        }
        if db == at_block {
            if dpos >= at_pos {
                bail!("value {v} used before its definition in block {at_block}");
            }
        } else if !dominates(db, at_block) {
            bail!("value {v} (block {db}) does not dominate its use in block {at_block}");
        }
        Ok(())
    };
    if f.blocks.first().is_some_and(|b| !b.preds.is_empty()) {
        bail!("the entry block has predecessors");
    }
    check_types(f)?;
    for b in &f.blocks {
        for &p in &b.preds {
            if p >= nb {
                bail!("block {} has pred {p} out of range", b.id);
            }
        }
        for e in &b.succs {
            if e.block >= nb || !f.blocks[e.block as usize].preds.contains(&b.id) {
                bail!("edge {} -> {} not mirrored in preds", b.id, e.block);
            }
        }
        for p in &b.phis {
            for inc in &p.incoming {
                // A phi operand must be available at the end of its predecessor.
                check_use(inc.value, inc.block, usize::MAX)?;
            }
        }
        for (k, o) in b.ops.iter().enumerate() {
            for &a in &o.args {
                check_use(a, b.id, k + 1)?;
            }
        }
        let end = usize::MAX;
        match &b.term {
            Term::Jump { target } if *target >= nb => bail!("jump out of range"),
            Term::Branch {
                cond, then, els, ..
            } => {
                check_use(*cond, b.id, end)?;
                if *then >= nb || *els >= nb {
                    bail!("branch out of range");
                }
            }
            Term::Choice { then, els, .. } if *then >= nb || *els >= nb => {
                bail!("choice out of range")
            }
            Term::Return { state, .. } | Term::TailCall { state, .. } => {
                for &v in state.values() {
                    check_use(v, b.id, end)?;
                }
            }
            Term::Indirect { target, state, .. } => {
                check_use(*target, b.id, end)?;
                for &v in state.values() {
                    check_use(v, b.id, end)?;
                }
            }
            Term::Switch { target, cases, .. } => {
                check_use(*target, b.id, end)?;
                if cases.is_empty() || cases.iter().any(|c| c.block >= nb) {
                    bail!("switch case out of range");
                }
            }
            Term::Noreturn { call, .. } => check_use(*call, b.id, end)?,
            _ => {}
        }
    }
    Ok(())
}

fn ty_width(t: Ty) -> Option<u32> {
    match t {
        Ty::Bv(w) => Some(w),
        Ty::F16 => Some(16),
        Ty::F32 => Some(32),
        Ty::F64 => Some(64),
        Ty::Mem | Ty::None => None,
    }
}

/// Operand and result types of the documented ops, and one type per location across inputs,
/// phis, ops that write a location and exit states.
fn check_types(f: &IrFunction) -> Result<()> {
    let mut ty: HashMap<u32, Ty> = HashMap::new();
    let mut loc_ty: HashMap<String, Ty> = HashMap::new();
    let mut at_loc = |loc: &str, t: Ty, what: &dyn Fn() -> String| -> Result<()> {
        match loc_ty.get(loc) {
            Some(&u) if u != t => {
                bail!("{}: location {loc} is {u:?} elsewhere, {t:?} here", what())
            }
            Some(_) => Ok(()),
            None => {
                loc_ty.insert(loc.to_string(), t);
                Ok(())
            }
        }
    };
    for i in &f.inputs {
        ty.insert(i.id, i.ty);
        at_loc(&i.loc, i.ty, &|| format!("input {}", i.id))?;
    }
    for c in &f.consts {
        ty.insert(c.id, c.ty);
    }
    for b in &f.blocks {
        for p in &b.phis {
            ty.insert(p.id, p.ty);
            at_loc(&p.loc, p.ty, &|| format!("phi {}", p.id))?;
        }
        for o in &b.ops {
            ty.insert(o.id, o.ty);
            if let Some(l) = &o.loc {
                at_loc(l, o.ty, &|| format!("op {} ({})", o.id, o.op))?;
            }
        }
    }
    let get = |v: u32| ty.get(&v).copied().unwrap_or(Ty::None);
    let bool8 = Ty::Bv(8);
    for b in &f.blocks {
        for p in &b.phis {
            for inc in &p.incoming {
                if get(inc.value) != p.ty {
                    bail!(
                        "phi {} ({:?}) merges {} ({:?})",
                        p.id,
                        p.ty,
                        inc.value,
                        get(inc.value)
                    );
                }
            }
        }
        for o in &b.ops {
            let a: Vec<Ty> = o.args.iter().map(|&v| get(v)).collect();
            let w = |t: Ty| ty_width(t).unwrap_or(0);
            let bad = |why: &str| -> Result<()> {
                bail!("op {} ({} {:?} of {:?}): {why}", o.id, o.op, o.ty, a)
            };
            let n = |k: usize| -> Result<()> {
                if a.len() != k {
                    bad(&format!("{} args, expected {k}", a.len()))?;
                }
                Ok(())
            };
            let is_float = |t: Ty| matches!(t, Ty::F16 | Ty::F32 | Ty::F64);
            match o.op {
                "add" | "sub" | "mul" | "udiv" | "sdiv" | "urem" | "srem" | "and" | "or"
                | "xor" => {
                    n(2)?;
                    if a[0] != o.ty || a[1] != o.ty || !matches!(o.ty, Ty::Bv(_)) {
                        bad("operands differ from the result")?;
                    }
                }
                "shl" | "lshr" | "ashr" => {
                    n(2)?;
                    if a[0] != o.ty || !matches!(a[1], Ty::Bv(_)) {
                        bad("shift operands")?;
                    }
                }
                "neg" | "not" | "popcount" | "lzcount" => {
                    n(1)?;
                    if !matches!(a[0], Ty::Bv(_))
                        || (o.op != "popcount" && o.op != "lzcount" && a[0] != o.ty)
                    {
                        bad("operand differs from the result")?;
                    }
                }
                "eq" | "ne" | "ult" | "ule" | "slt" | "sle" | "carry" | "scarry" | "sborrow" => {
                    n(2)?;
                    if a[0] != a[1] || o.ty != bool8 {
                        bad("compare types")?;
                    }
                }
                "bool_not" => {
                    n(1)?;
                    if a[0] != bool8 || o.ty != bool8 {
                        bad("not bv8")?;
                    }
                }
                "bool_and" | "bool_or" | "bool_xor" => {
                    n(2)?;
                    if a[0] != bool8 || a[1] != bool8 || o.ty != bool8 {
                        bad("not bv8")?;
                    }
                }
                "zext" | "sext" => {
                    n(1)?;
                    if !matches!(a[0], Ty::Bv(_)) || !matches!(o.ty, Ty::Bv(_)) || w(o.ty) < w(a[0])
                    {
                        bad("not a widening")?;
                    }
                }
                "extract" => {
                    n(1)?;
                    let lo = o.lo.unwrap_or(u32::MAX);
                    if !matches!(o.ty, Ty::Bv(_)) || lo.saturating_add(w(o.ty)) > w(a[0]) {
                        bad("bits out of range")?;
                    }
                }
                "insert" => {
                    n(2)?;
                    let lo = o.lo.unwrap_or(u32::MAX);
                    if a[0] != o.ty || lo.saturating_add(w(a[1])) > w(o.ty) {
                        bad("bits out of range")?;
                    }
                }
                "concat" => {
                    n(2)?;
                    if w(o.ty) != w(a[0]) + w(a[1]) || !matches!(o.ty, Ty::Bv(_)) {
                        bad("width is not the sum")?;
                    }
                }
                "select" => {
                    n(3)?;
                    if a[1] != o.ty || a[2] != o.ty {
                        bad("arms differ from the result")?;
                    }
                }
                "load" => {
                    n(2)?;
                    if a[0] != Ty::Mem || w(o.ty) != 8 * o.bytes.unwrap_or(0) {
                        bad("load width")?;
                    }
                }
                "store" => {
                    n(3)?;
                    if a[0] != Ty::Mem || o.ty != Ty::Mem || w(a[2]) != 8 * o.bytes.unwrap_or(0) {
                        bad("store width")?;
                    }
                }
                "bitcast" => {
                    n(1)?;
                    if w(a[0]) != w(o.ty) || w(o.ty) == 0 {
                        bad("widths differ")?;
                    }
                }
                "fadd" | "fsub" | "fmul" | "fdiv" => {
                    n(2)?;
                    if !is_float(o.ty) || a[0] != o.ty || a[1] != o.ty {
                        bad("float operands")?;
                    }
                }
                "fsqrt" | "fneg" | "fabs" | "fceil" | "ffloor" | "ftrunc" | "froundeven"
                | "fround" | "frsqrte" | "frcpe" => {
                    n(1)?;
                    if !is_float(o.ty) || a[0] != o.ty {
                        bad("float operand")?;
                    }
                }
                "fma" => {
                    n(3)?;
                    if !is_float(o.ty) || a.iter().any(|&t| t != o.ty) {
                        bad("float operands")?;
                    }
                }
                "fcmp" => {
                    n(2)?;
                    if !is_float(a[0]) || a[0] != a[1] || o.ty != bool8 {
                        bad("fcmp types")?;
                    }
                }
                "sitofp" => {
                    n(1)?;
                    if !matches!(a[0], Ty::Bv(_)) || !is_float(o.ty) {
                        bad("sitofp types")?;
                    }
                }
                "fptosi" => {
                    n(1)?;
                    if !is_float(a[0]) || !matches!(o.ty, Ty::Bv(_)) {
                        bad("fptosi types")?;
                    }
                }
                "fpext" | "fptrunc" => {
                    n(1)?;
                    let ok = is_float(a[0])
                        && is_float(o.ty)
                        && if o.op == "fpext" {
                            w(o.ty) > w(a[0])
                        } else {
                            w(o.ty) < w(a[0])
                        };
                    if !ok {
                        bad("float widths")?;
                    }
                }
                _ => {}
            }
        }
        let state = match &b.term {
            Term::Return { state, .. }
            | Term::TailCall { state, .. }
            | Term::Indirect { state, .. } => Some(state),
            _ => None,
        };
        for (loc, &v) in state.into_iter().flatten() {
            at_loc(loc, get(v), &|| format!("block {} exit", b.id))?;
        }
    }
    Ok(())
}
