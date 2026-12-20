//! The arguments of each call a function makes (`occam bin call-args`), in program order: what
//! `rcx`, `rdx`, `r8`, `r9` and the stack argument slots `[rsp+0x20]`... hold at the call
//! (Win64), for reading registration and builder tables out of large functions.
//!
//! A forward dataflow over the function's blocks (`Cfg`) follows immediates (`mov`, `xor r, r`),
//! addresses (`lea r, [rip+x]`, absolute image addresses), values loaded from globals, the
//! function's own register arguments (`arg0+0x5c8`), copies, constant offsets (`add`,
//! `lea r, [r+d]`), the stack pointer (`push`, `sub rsp`, frame pointers) and stack slots
//! written with a register or an immediate; given a pointer to a stack object, the fields
//! written into it are listed. Where paths meet, a
//! register or slot keeps its value only when every path agrees. A call overwrites `rax`,
//! `rcx`, `rdx`, `r8`-`r11` (a stack probe keeps them) and leaves in `rax` a token for its
//! return value, so a later call taking that value names the call it came from (`call#k`).
//! A call also forgets its outgoing argument slots and, given a pointer to a stack slot, every
//! slot at or above it. Stores through registers not known to point into the stack are taken
//! not to touch stack slots. Floating-point (`xmm`) arguments are not followed.

use std::collections::{BTreeMap, HashMap, HashSet};

use anyhow::{Result, bail};
use iced_x86::{
    FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register,
};
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};

use crate::arity::ArgCounter;
use crate::cfg::{Cfg, gpr};
use crate::db::BinDb;

const RAX: usize = 0;
const RSP: usize = 4;
/// `rcx`, `rdx`, `r8`, `r9` as general register numbers.
const ARG_REGS: [usize; 4] = [1, 2, 8, 9];
const ARG_NAMES: [&str; 4] = ["rcx", "rdx", "r8", "r9"];
/// Registers a call overwrites (Win64).
const VOLATILE: [usize; 7] = [0, 1, 2, 8, 9, 10, 11];
/// Stack arguments read past the four register arguments (`[rsp+0x20]`...).
pub const MAX_STACK_ARGS: usize = 8;
/// Outgoing argument area a call owns: shadow space plus the stack arguments.
const OUT_AREA: i64 = 0x20 + 8 * MAX_STACK_ARGS as i64;
/// Fields of a stack object an argument points to, listed up to this far into it.
const OBJECT_REACH: i64 = 0x100;
const MAX_FIELDS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum V {
    Imm(u64),
    /// An address in the image.
    Addr(u32),
    /// The value of this many bytes at a global, zero-extended.
    Load(u32, u8),
    /// What the call at this RVA returned.
    Ret(u32),
    /// The stack pointer on entry plus this offset.
    Stack(i64),
    /// The function's own register argument (0-3) on entry plus this offset.
    Param(u8, i64),
}

#[derive(Clone, Debug, PartialEq)]
struct St {
    regs: [Option<V>; 16],
    /// `rsp` relative to its value on entry.
    delta: Option<i64>,
    /// Stack slots by offset from `rsp` on entry: value and width.
    slots: BTreeMap<i64, (V, u8)>,
}

impl St {
    fn unknown() -> Self {
        Self {
            regs: [None; 16],
            delta: None,
            slots: BTreeMap::new(),
        }
    }

    fn meet(a: &St, b: &St) -> St {
        let mut regs = [None; 16];
        for (i, r) in regs.iter_mut().enumerate() {
            if a.regs[i] == b.regs[i] {
                *r = a.regs[i];
            }
        }
        let delta = if a.delta == b.delta { a.delta } else { None };
        let slots = if delta.is_some() {
            a.slots
                .iter()
                .filter(|(k, v)| b.slots.get(k) == Some(v))
                .map(|(k, v)| (*k, *v))
                .collect()
        } else {
            BTreeMap::new()
        };
        St { regs, delta, slots }
    }

    /// Forget slots overlapping `[off, off+width)`.
    fn clobber(&mut self, off: i64, width: i64) {
        let hit: Vec<i64> = self
            .slots
            .range(off - 8..off + width)
            .filter(|(k, (_, w))| **k + *w as i64 > off)
            .map(|(k, _)| *k)
            .collect();
        for k in hit {
            self.slots.remove(&k);
        }
    }

    fn store(&mut self, off: i64, width: u8, v: Option<V>) {
        self.clobber(off, width as i64);
        if let Some(v) = v.and_then(|v| narrow(v, width)) {
            self.slots.insert(off, (v, width));
        }
    }

    fn load(&self, off: i64, width: u8) -> Option<V> {
        let &(v, w) = self.slots.get(&off)?;
        if w < width {
            return None;
        }
        narrow(v, width)
    }

    /// The stack pointer moved to an unknown place: a new frame named after the instruction,
    /// the same on every path through it.
    fn reset_frame(&mut self, ip: u64) {
        self.slots.clear();
        self.delta = Some(-(((ip & 0xffff_ffff) as i64 + 1) << 24));
    }
}

/// `v` written or read `width` bytes wide: immediates truncate, a global's value narrows to
/// its low bytes (the narrower value at the same address), a return value survives 32-bit
/// moves (an `int` or `bool` result), anything else needs all 8 bytes.
fn narrow(v: V, width: u8) -> Option<V> {
    match (v, width) {
        (_, 8) => Some(v),
        (V::Imm(x), w) => Some(V::Imm(x & ((1u64 << (w as u32 * 8)) - 1))),
        (V::Load(g, w), n) => Some(V::Load(g, w.min(n))),
        (V::Ret(_), 4) => Some(v),
        _ => None,
    }
}

fn add(v: V, d: i64) -> Option<V> {
    match v {
        V::Imm(x) => Some(V::Imm(x.wrapping_add(d as u64))),
        V::Addr(a) => Some(V::Addr((a as i64).checked_add(d)?.try_into().ok()?)),
        V::Stack(o) => Some(V::Stack(o + d)),
        V::Param(n, o) => Some(V::Param(n, o.checked_add(d)?)),
        _ => None,
    }
}

#[derive(Clone, Debug, Default)]
pub struct CallArgsOptions {
    /// Only calls to these functions (or import slots); empty: every call.
    pub callees: Vec<u32>,
}

/// One argument at a call.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CallArg {
    /// 0-based position: 0-3 in registers, 4.. on the stack.
    pub index: usize,
    /// `rcx`, `rdx`, `r8`, `r9` or `[rsp+0x20]`...
    pub loc: String,
    /// `imm`, `addr`, `load` (the value in a global), `ret` (another call's return value),
    /// `stack` (the address of a stack slot), `param` (the function's own register argument
    /// plus `offset`) or `unknown`.
    pub kind: String,
    /// `imm`: the value as hex.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// `load`: bytes read (the value is zero-extended).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width: Option<u8>,
    /// `addr`, `load`: the address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rva: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub va: Option<u64>,
    /// `addr`: `function`, `string` or `data`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// `addr` of an indexed string: its text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub string: Option<String>,
    /// `ret`: the call returning it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call_rva: Option<u32>,
    /// `ret`: that call's `index` in `calls`, when it is listed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call: Option<usize>,
    /// `param`: which of the function's register arguments (0-3).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub param: Option<u8>,
    /// `stack`: the slot's offset from `rsp` at the call; `param`: added to the argument.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<i64>,
    /// `stack`: the known fields of the object there, in address order (each with `loc`
    /// `+0x8`...), up to the first gap of more than 8 bytes.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<CallArg>,
    /// The value as text: `0x10`, `&FUN_x`, `"text"`, `[DAT_x]`, `call#3`, `&[rsp+0x40]`, `?`.
    pub text: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CallSite {
    /// Position in program (address) order among the listed calls.
    pub index: usize,
    pub rva: u32,
    pub va: u64,
    /// `call`, or `jmp` for a tail call.
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callee_rva: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callee_va: Option<u64>,
    /// The callee's name, `?` when the call is indirect and its target unknown.
    pub callee: String,
    pub args: Vec<CallArg>,
    /// Arguments not `unknown`.
    pub resolved: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Callee {
    pub rva: u32,
    pub va: u64,
    pub name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CallArgsReport {
    pub rva: u32,
    pub va: u64,
    pub function: String,
    pub instructions: usize,
    /// The functions asked for (empty: every call is listed).
    pub callees: Vec<Callee>,
    pub calls: Vec<CallSite>,
    pub args_total: usize,
    pub args_resolved: usize,
    /// Calls with every argument resolved.
    pub calls_resolved: usize,
}

/// A known field of a stack object: offset into it, value, width.
type Field = (i64, V, u8);

struct Raw {
    rva: u32,
    kind: &'static str,
    callee: Option<u32>,
    /// The call's arguments with the fields of stack objects they point to, and `rsp`'s
    /// offset from entry at the call.
    args: Vec<(Option<V>, Vec<Field>)>,
    delta: Option<i64>,
}

impl BinDb {
    /// The arguments of every call `func` makes to one of `opts.callees` (every call when
    /// empty), in address order.
    pub fn call_args(&self, func: u32, opts: &CallArgsOptions) -> Result<CallArgsReport> {
        let _snapshot = self.read_snapshot()?;
        let f = self
            .function_containing(func)
            .map(|r| r.rva)
            .or_else(|| self.function_at(func).map(|r| r.rva))
            .unwrap_or(func);
        let body = self.body(f);
        let insns = &body.insns;
        if insns.is_empty() {
            bail!("no instructions decoded at 0x{f:x}");
        }
        let wanted: HashSet<u32> = opts.callees.iter().map(|&c| self.thunk_final(c)).collect();
        let mut info = InstructionInfoFactory::new();
        let cfg = Cfg::build(insns, self.va(f), &mut info);
        let mut ctx = Ctx {
            db: self,
            arity: ArgCounter::new(self),
            wanted,
            probes: HashMap::new(),
            info: InstructionInfoFactory::new(),
            ip: 0,
        };
        let mut start = St::unknown();
        start.delta = Some(0);
        for (i, &r) in ARG_REGS.iter().enumerate() {
            start.regs[r] = Some(V::Param(i as u8, 0));
        }
        let states = cfg.solve(start, St::unknown(), St::meet, |b, st| {
            let (lo, hi) = cfg.blocks[b];
            for (k, ins) in insns.iter().enumerate().take(hi).skip(lo) {
                ctx.step(ins, cfg.regs[k].1, cfg.tail[k], st, None);
            }
        });
        let mut raw = Vec::new();
        for (b, mut st) in states.into_iter().enumerate() {
            let (lo, hi) = cfg.blocks[b];
            for (k, ins) in insns.iter().enumerate().take(hi).skip(lo) {
                ctx.step(ins, cfg.regs[k].1, cfg.tail[k], &mut st, Some(&mut raw));
            }
        }
        raw.sort_by_key(|r| r.rva);
        let index: HashMap<u32, usize> = raw.iter().enumerate().map(|(i, r)| (r.rva, i)).collect();
        let mut strings = self
            .conn
            .prepare_cached("SELECT text FROM strings WHERE rva=?1")?;
        let mut string_at = |rva: u32| -> Option<String> {
            strings
                .query_row([rva], |r| r.get::<_, String>(0))
                .optional()
                .ok()
                .flatten()
        };
        let mut calls = Vec::with_capacity(raw.len());
        let (mut args_total, mut args_resolved, mut calls_resolved) = (0, 0, 0);
        for (i, r) in raw.into_iter().enumerate() {
            let args: Vec<CallArg> = r
                .args
                .iter()
                .enumerate()
                .map(|(n, (v, fields))| {
                    let mut a = self.render_arg(n, *v, r.delta, &index, &mut string_at);
                    a.fields = fields
                        .iter()
                        .enumerate()
                        .map(|(i, &(off, fv, w))| {
                            let mut f =
                                self.render_arg(i, Some(fv), r.delta, &index, &mut string_at);
                            f.loc = format!("+0x{off:x}");
                            if w < 8 && f.kind == "imm" {
                                f.width = Some(w);
                            }
                            f
                        })
                        .collect();
                    if !a.fields.is_empty() {
                        let fs: Vec<String> = a
                            .fields
                            .iter()
                            .map(|f| format!("{}={}", f.loc, f.text))
                            .collect();
                        a.text = format!("{}{{{}}}", a.text, fs.join(", "));
                    }
                    a
                })
                .collect();
            let resolved = args.iter().filter(|a| a.kind != "unknown").count();
            args_total += args.len();
            args_resolved += resolved;
            if resolved == args.len() {
                calls_resolved += 1;
            }
            calls.push(CallSite {
                index: i,
                rva: r.rva,
                va: self.va(r.rva),
                kind: r.kind.into(),
                callee_rva: r.callee,
                callee_va: r.callee.map(|c| self.va(c)),
                callee: r.callee.map_or_else(|| "?".into(), |c| self.label(c)),
                args,
                resolved,
            });
        }
        let callees = opts
            .callees
            .iter()
            .map(|&c| Callee {
                rva: c,
                va: self.va(c),
                name: self.label(c),
            })
            .collect();
        Ok(CallArgsReport {
            rva: f,
            va: self.va(f),
            function: self.func_label(f),
            instructions: insns.len(),
            callees,
            calls,
            args_total,
            args_resolved,
            calls_resolved,
        })
    }

    fn render_arg(
        &self,
        n: usize,
        v: Option<V>,
        delta: Option<i64>,
        index: &HashMap<u32, usize>,
        string_at: &mut impl FnMut(u32) -> Option<String>,
    ) -> CallArg {
        let mut a = CallArg {
            index: n,
            loc: ARG_NAMES
                .get(n)
                .map_or_else(|| format!("[rsp+0x{:x}]", 8 * n), |s| s.to_string()),
            kind: "unknown".into(),
            value: None,
            width: None,
            rva: None,
            va: None,
            target: None,
            string: None,
            call_rva: None,
            call: None,
            param: None,
            offset: None,
            fields: Vec::new(),
            text: "?".into(),
        };
        let Some(v) = v else { return a };
        match v {
            V::Imm(x) => {
                a.kind = "imm".into();
                a.value = Some(format!("0x{x:x}"));
                let s = x as i64;
                a.text = if x < 10 {
                    x.to_string()
                } else if (-0x10000..0).contains(&s) {
                    format!("-0x{:x}", s.unsigned_abs())
                } else {
                    format!("0x{x:x}")
                };
            }
            V::Addr(rva) => {
                a.kind = "addr".into();
                a.rva = Some(rva);
                a.va = Some(self.va(rva));
                if self.function_at(rva).is_some() {
                    a.target = Some("function".into());
                    a.text = format!("&{}", self.func_label(rva));
                } else if let Some(s) = string_at(rva) {
                    a.target = Some("string".into());
                    let shown: String = s.chars().take(80).collect();
                    a.text = format!(
                        "{shown:?}{}",
                        if shown.len() < s.len() { "..." } else { "" }
                    );
                    a.string = Some(s);
                } else {
                    a.target = Some("data".into());
                    a.text = format!("&{}", self.label(rva));
                }
            }
            V::Load(rva, w) => {
                a.kind = "load".into();
                a.width = Some(w);
                a.rva = Some(rva);
                a.va = Some(self.va(rva));
                let size = match w {
                    1 => "byte",
                    2 => "word",
                    4 => "dword",
                    _ => "",
                };
                a.text = format!("{size}[{}]", self.label(rva));
            }
            V::Ret(site) => {
                a.kind = "ret".into();
                a.call_rva = Some(site);
                a.call = index.get(&site).copied();
                a.text = match a.call {
                    Some(k) => format!("call#{k}"),
                    None => format!("ret@0x{site:x}"),
                };
            }
            V::Param(p, off) => {
                a.kind = "param".into();
                a.param = Some(p);
                a.offset = Some(off);
                a.text = match off {
                    0 => format!("arg{p}"),
                    o if o < 0 => format!("arg{p}-0x{:x}", o.unsigned_abs()),
                    o => format!("arg{p}+0x{o:x}"),
                };
            }
            V::Stack(o) => {
                let Some(d) = delta else { return a };
                let off = o - d;
                a.kind = "stack".into();
                a.offset = Some(off);
                a.text = if off < 0 {
                    format!("&[rsp-0x{:x}]", off.unsigned_abs())
                } else {
                    format!("&[rsp+0x{off:x}]")
                };
            }
        }
        a
    }
}

struct Ctx<'a> {
    db: &'a BinDb,
    arity: ArgCounter<'a>,
    wanted: HashSet<u32>,
    probes: HashMap<u32, bool>,
    info: InstructionInfoFactory,
    /// The instruction being stepped.
    ip: u64,
}

/// The known slots of the stack object at `o`, from its start up to the first gap of more than
/// 8 bytes.
fn object_fields(st: &St, o: i64) -> Vec<Field> {
    let mut out = Vec::new();
    let mut end = o;
    for (&k, &(v, w)) in st.slots.range(o..o + OBJECT_REACH) {
        if k > end + 8 || out.len() == MAX_FIELDS {
            break;
        }
        out.push((k - o, v, w));
        end = k + w as i64;
    }
    out
}

impl Ctx<'_> {
    fn reg(&self, st: &St, r: Register) -> Option<V> {
        let n = gpr(r)?;
        let v = st.regs[n]?;
        narrow(v, r.size() as u8)
    }

    /// Writes `v` to register `r`: a 32-bit write zero-extends, 8- and 16-bit writes keep the
    /// rest of the register, so its value is lost.
    fn set(&self, st: &mut St, r: Register, v: Option<V>) {
        let Some(n) = gpr(r) else { return };
        if n == RSP {
            match v {
                Some(V::Stack(o)) => {
                    st.delta = Some(o);
                    st.slots.retain(|&k, _| k >= o);
                }
                _ => st.reset_frame(self.ip),
            }
            return;
        }
        st.regs[n] = match r.size() {
            8 => v,
            4 => v.and_then(|v| narrow(v, 4)),
            _ => None,
        };
    }

    /// Where a memory operand points, when it is a global or the stack.
    fn address(&self, ins: &Instruction, st: &St) -> Option<V> {
        if ins.is_ip_rel_memory_operand() {
            return self
                .db
                .pe
                .ptr_to_rva(ins.ip_rel_memory_address())
                .map(V::Addr);
        }
        if ins.memory_index() != Register::None || ins.segment_prefix() != Register::None {
            return None;
        }
        let disp = ins.memory_displacement64() as i64;
        match ins.memory_base() {
            Register::None => self.db.pe.ptr_to_rva(disp as u64).map(V::Addr),
            Register::RSP => Some(V::Stack(st.delta? + disp)),
            b => match st.regs[gpr(b)?]? {
                V::Stack(o) => Some(V::Stack(o + disp)),
                v @ V::Addr(_) => add(v, disp),
                _ => None,
            },
        }
    }

    /// The value operand `op` holds (a register, an immediate or a memory read).
    fn operand(&self, ins: &Instruction, op: u32, st: &St) -> Option<V> {
        match ins.op_kind(op) {
            OpKind::Register => self.reg(st, ins.op_register(op)),
            OpKind::Immediate8
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64
            | OpKind::Immediate64 => {
                let x = ins.immediate(op);
                // A 64-bit absolute address in the image.
                if ins.op_kind(op) == OpKind::Immediate64
                    && x >= self.db.pe.image_base
                    && let Some(rva) = self.db.pe.ptr_to_rva(x)
                {
                    return Some(V::Addr(rva));
                }
                Some(V::Imm(x))
            }
            OpKind::Memory => {
                let width = ins.memory_size().size() as u8;
                match self.address(ins, st)? {
                    V::Stack(o) => st.load(o, width),
                    V::Addr(g) if (1..=8).contains(&width) => Some(V::Load(g, width)),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn step(
        &mut self,
        ins: &Instruction,
        writes: u16,
        tail: bool,
        st: &mut St,
        out: Option<&mut Vec<Raw>>,
    ) {
        self.ip = ins.ip();
        match ins.flow_control() {
            FlowControl::Call | FlowControl::IndirectCall => {
                self.call(ins, st, "call", out);
                return;
            }
            FlowControl::UnconditionalBranch | FlowControl::IndirectBranch
                if tail || ins.flow_control() == FlowControl::IndirectBranch =>
            {
                // A tail call: listed, then nothing follows on this path.
                if tail || self.db.pe.is_dispatch(ins) || ins.is_ip_rel_memory_operand() {
                    self.call(ins, st, "jmp", out);
                }
                return;
            }
            _ => {}
        }
        let m = ins.mnemonic();
        let op0_reg = ins.op0_kind() == OpKind::Register;
        let dst = ins.op0_register();
        match m {
            Mnemonic::Mov if op0_reg => {
                let v = self.operand(ins, 1, st);
                self.set(st, dst, v);
            }
            Mnemonic::Mov | Mnemonic::Movups | Mnemonic::Movaps | Mnemonic::Movdqa
                if ins.op0_kind() == OpKind::Memory =>
            {
                let width = ins.memory_size().size() as u8;
                if let Some(V::Stack(o)) = self.address(ins, st) {
                    let v = if m == Mnemonic::Mov {
                        self.operand(ins, 1, st)
                    } else {
                        None
                    };
                    st.store(o, width, v);
                }
            }
            Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd if op0_reg => {
                let src_w = match ins.op1_kind() {
                    OpKind::Register => ins.op1_register().size(),
                    _ => ins.memory_size().size(),
                } as u32;
                let v = self.operand(ins, 1, st).and_then(|v| match v {
                    V::Imm(x) if m != Mnemonic::Movzx && src_w < 8 => {
                        let sh = 64 - src_w * 8;
                        Some(V::Imm((((x << sh) as i64) >> sh) as u64))
                    }
                    V::Imm(_) => Some(v),
                    V::Load(..) if m == Mnemonic::Movzx => Some(v),
                    V::Ret(_) if src_w >= 4 => Some(v),
                    _ => None,
                });
                self.set(st, dst, v);
            }
            Mnemonic::Lea if op0_reg => {
                let v = if ins.is_ip_rel_memory_operand()
                    || ins.memory_base() == Register::RSP
                    || ins.memory_base() == Register::None
                {
                    self.address(ins, st)
                } else if ins.memory_index() == Register::None {
                    gpr(ins.memory_base())
                        .and_then(|b| st.regs[b])
                        .and_then(|v| add(v, ins.memory_displacement64() as i64))
                } else {
                    None
                };
                self.set(st, dst, v);
            }
            Mnemonic::Xor | Mnemonic::Sub
                if op0_reg && ins.op1_kind() == OpKind::Register && ins.op1_register() == dst =>
            {
                self.set(st, dst, Some(V::Imm(0)));
            }
            Mnemonic::Add | Mnemonic::Sub
                if op0_reg && !matches!(ins.op1_kind(), OpKind::Register | OpKind::Memory) =>
            {
                let d = ins.immediate(1) as i64;
                let d = if m == Mnemonic::Sub {
                    d.wrapping_neg()
                } else {
                    d
                };
                if gpr(dst) == Some(RSP) {
                    if let Some(x) = st.delta {
                        st.delta = Some(x + d);
                    }
                } else {
                    let v = self.reg(st, dst).and_then(|v| add(v, d));
                    self.set(st, dst, v);
                }
            }
            Mnemonic::Sub
                if op0_reg && gpr(dst) == Some(RSP) && ins.op1_kind() == OpKind::Register =>
            {
                // `sub rsp, rax` after a stack probe: `rax` is usually known.
                match (st.delta, self.reg(st, ins.op1_register())) {
                    (Some(x), Some(V::Imm(n))) => st.delta = Some(x - n as i64),
                    _ => st.reset_frame(ins.ip()),
                }
            }
            Mnemonic::Push => {
                let v = self.operand(ins, 0, st);
                if let Some(d) = st.delta {
                    let d = d - 8;
                    st.delta = Some(d);
                    st.store(d, 8, v);
                }
            }
            Mnemonic::Pop => {
                let v = st.delta.and_then(|d| st.load(d, 8));
                if let Some(d) = st.delta {
                    st.clobber(d, 8);
                    st.delta = Some(d + 8);
                }
                if op0_reg && gpr(dst) != Some(RSP) {
                    self.set(st, dst, v);
                } else if op0_reg {
                    st.reset_frame(ins.ip());
                }
            }
            _ => {
                // Anything else: the registers it writes are lost, and so are stack slots it
                // writes (string stores through a stack pointer: every slot).
                for r in 0..16 {
                    if writes & (1 << r) != 0 {
                        if r == RSP {
                            st.reset_frame(ins.ip());
                        } else {
                            st.regs[r] = None;
                        }
                    }
                }
                if ins.has_rep_prefix() || ins.has_repe_prefix() || ins.has_repne_prefix() {
                    if matches!(
                        m,
                        Mnemonic::Stosb
                            | Mnemonic::Stosw
                            | Mnemonic::Stosd
                            | Mnemonic::Stosq
                            | Mnemonic::Movsb
                            | Mnemonic::Movsw
                            | Mnemonic::Movsd
                            | Mnemonic::Movsq
                    ) {
                        st.slots.clear();
                    }
                } else if (0..ins.op_count()).any(|i| ins.op_kind(i) == OpKind::Memory)
                    && let Some(V::Stack(o)) = self.address(ins, st)
                    && self.writes_memory(ins)
                {
                    st.clobber(o, ins.memory_size().size().max(1) as i64);
                }
            }
        }
    }

    fn writes_memory(&mut self, ins: &Instruction) -> bool {
        self.info.info(ins).used_memory().iter().any(|m| {
            matches!(
                m.access(),
                OpAccess::Write
                    | OpAccess::CondWrite
                    | OpAccess::ReadWrite
                    | OpAccess::ReadCondWrite
            )
        })
    }

    fn is_probe(&mut self, f: u32) -> bool {
        if let Some(&p) = self.probes.get(&f) {
            return p;
        }
        let p = self.arity.is_stack_probe(f);
        self.probes.insert(f, p);
        p
    }

    fn call(
        &mut self,
        ins: &Instruction,
        st: &mut St,
        kind: &'static str,
        out: Option<&mut Vec<Raw>>,
    ) {
        let pe = &self.db.pe;
        let callee = if self.db.pe.is_dispatch(ins) {
            // Guard dispatch: the target is in `rax`.
            match st.regs[RAX] {
                Some(V::Addr(f)) => Some(f),
                _ => None,
            }
        } else {
            match ins.op0_kind() {
                OpKind::NearBranch64 | OpKind::NearBranch32 => {
                    pe.ptr_to_rva(ins.near_branch_target())
                }
                OpKind::Memory if ins.is_ip_rel_memory_operand() => {
                    let slot = pe.ptr_to_rva(ins.ip_rel_memory_address());
                    // An import slot names the import; another global names what it holds.
                    slot.filter(|s| pe.iat_by_rva.contains_key(s)).or(slot)
                }
                OpKind::Register => match self.reg(st, ins.op0_register()) {
                    Some(V::Addr(f)) => Some(f),
                    _ => None,
                },
                _ => None,
            }
        }
        .map(|c| self.db.thunk_final(c));
        if let Some(out) = out
            && (self.wanted.is_empty() || callee.is_some_and(|c| self.wanted.contains(&c)))
        {
            let arity = callee.and_then(|c| self.arity.count(c));
            let regs = match arity {
                Some(a) if !a.open => a.count as usize,
                _ => 4,
            };
            let mut args: Vec<Option<V>> = ARG_REGS[..regs].iter().map(|&r| st.regs[r]).collect();
            // Stack arguments only to a callee that may take more than four arguments: the
            // slots from `[rsp+0x20]` up holding a value (a slot further up may be a local).
            if regs == 4
                && let Some(d) = st.delta
            {
                args.extend(
                    (0..MAX_STACK_ARGS)
                        .map(|i| d + 0x20 + 8 * i as i64)
                        .map_while(|o| st.load(o, 8).or_else(|| st.load(o, 4)))
                        .map(Some),
                );
            }
            let args = args
                .into_iter()
                .map(|v| match v {
                    Some(V::Stack(o)) => (v, object_fields(st, o)),
                    _ => (v, Vec::new()),
                })
                .collect();
            if let Some(rva) = pe.ptr_to_rva(ins.ip()) {
                out.push(Raw {
                    rva,
                    kind,
                    callee,
                    args,
                    delta: st.delta,
                });
            }
        }
        if kind == "jmp" {
            return;
        }
        if callee.is_some_and(|c| self.is_probe(c)) {
            st.regs[10] = None;
            st.regs[11] = None;
            return;
        }
        // The callee may write through stack pointers it is given and owns its argument area.
        let lowest = ARG_REGS
            .iter()
            .filter_map(|&r| match st.regs[r] {
                Some(V::Stack(o)) => Some(o),
                _ => None,
            })
            .min();
        if let Some(o) = lowest {
            st.slots.retain(|&k, (_, w)| k + (*w as i64) <= o);
        }
        if let Some(d) = st.delta {
            st.clobber(d, OUT_AREA);
        }
        for r in VOLATILE {
            st.regs[r] = None;
        }
        st.regs[RAX] = pe.ptr_to_rva(ins.ip()).map(V::Ret);
    }
}
