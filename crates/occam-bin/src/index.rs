//! The auto-indexer: functions (`.pdata`, leaf, thunks), cross-references, strings, immediates,
//! symbols and RTTI, written into the tables defined in [`crate::db`].

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::time::Instant;

use anyhow::Result;
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory,
    InstructionInfoOptions, Mnemonic, OpAccess, OpKind, Register,
};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

use crate::db::{PRIO_EXPORT, PRIO_IMPORT, PRIO_PDB, PRIO_RTTI, PRIO_THUNK, PRIO_VTABLE};
use crate::pe::PeBinary;
use crate::rtti::{self, Rtti};
use crate::switch;
use crate::sym::{SymbolIndex, SymbolSource};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct IndexStats {
    pub bytes: usize,
    pub threads: usize,
    pub functions: usize,
    pub pdata: usize,
    pub chunks: usize,
    pub leaf: usize,
    pub thunks: usize,
    pub instructions: u64,
    pub code_xrefs: usize,
    pub data_ptrs: usize,
    pub strings: usize,
    pub consts: usize,
    pub symbols: usize,
    pub rtti_types: usize,
    pub vtables: usize,
    pub vtables_stripped: usize,
    pub switches: usize,
    pub pdb: Option<String>,
    pub ms_rtti_ptrs: f64,
    pub ms_decode: f64,
    pub ms_strings: f64,
    pub ms_symbols: f64,
    pub ms_insert: f64,
    pub ms_indexes: f64,
    pub ms_total: f64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum XKind {
    Call,
    Jmp,
    ICall,
    IJmp,
    Read,
    Write,
    Lea,
    Imm,
    Ptr,
    Case,
}

impl XKind {
    pub fn as_str(self) -> &'static str {
        match self {
            XKind::Call => "call",
            XKind::Jmp => "jmp",
            XKind::ICall => "icall",
            XKind::IJmp => "ijmp",
            XKind::Read => "read",
            XKind::Write => "write",
            XKind::Lea => "lea",
            XKind::Imm => "imm",
            XKind::Ptr => "ptr",
            XKind::Case => "case",
        }
    }
}

#[derive(Clone, Copy)]
struct Xref {
    from: u32,
    to: u32,
    kind: XKind,
    func: u32,
}

#[derive(Clone, Copy)]
struct Const {
    value: u64,
    rva: u32,
    func: u32,
    width: u8,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FKind {
    Pdata,
    Leaf,
    Thunk,
}

#[derive(Clone, Copy)]
struct Func {
    end: u32,
    kind: FKind,
    unwind: Option<u32>,
    thunk_target: Option<u32>,
}

/// `lea r, [rip+table]` followed within a few instructions by `mov [base+disp], r`: code
/// storing a table's address into an object (a vtable install when the table holds code).
#[derive(Clone, Copy)]
struct Install {
    table: u32,
    rva: u32,
    func: u32,
    /// The object register, or `RIP` for a global object at RVA `disp`.
    base: Register,
    disp: i64,
}

/// An indirect call or jump that is not through a RIP-relative slot.
#[derive(Clone, Copy)]
struct ICall {
    rva: u32,
    func: u32,
    jmp: bool,
    /// `call [base+index*scale+disp]` (else `call base`).
    mem: bool,
    dispatch: bool,
    base: Register,
    index: Register,
    scale: u32,
    disp: i64,
}

#[derive(Default)]
struct Decoded {
    xrefs: Vec<Xref>,
    consts: Vec<Const>,
    insns: u64,
    /// Targets of loads whose element type is a float (`movss xmm0, [rip+x]`): data, not text.
    float_refs: Vec<u32>,
    installs: Vec<Install>,
    icalls: Vec<ICall>,
    switches: Vec<switch::Switch>,
}

/// A code range `[begin, end)` owned by function `func`.
#[derive(Clone, Copy)]
struct Range {
    begin: u32,
    end: u32,
    func: u32,
}

/// Immediates in this signed range are too common to be worth indexing.
const SMALL_IMM: std::ops::RangeInclusive<i64> = -16..=16;

fn imm_width(k: OpKind) -> u8 {
    match k {
        OpKind::Immediate8
        | OpKind::Immediate8to16
        | OpKind::Immediate8to32
        | OpKind::Immediate8to64 => 1,
        OpKind::Immediate16 => 2,
        OpKind::Immediate32 | OpKind::Immediate32to64 => 4,
        OpKind::Immediate64 => 8,
        _ => 0,
    }
}

fn decode_range(pe: &PeBinary, r: Range, out: &mut Decoded) {
    let Some(bytes) = pe.slice_at_rva(r.begin, (r.end - r.begin) as usize) else {
        return;
    };
    let base = pe.image_base;
    let bitness = if pe.is_64 { 64 } else { 32 };
    let mut dec = Decoder::with_ip(bitness, bytes, base + r.begin as u64, DecoderOptions::NONE);
    let mut ins = Instruction::default();
    let mut code: Vec<Instruction> = Vec::new();
    // Per 64-bit GPR: the data address a `lea` put there, and the instruction count then.
    let mut lea: [Option<(u32, u64)>; 16] = [None; 16];
    let mut n = 0u64;
    let mut info = InstructionInfoFactory::new();
    while dec.can_decode() {
        dec.decode_out(&mut ins);
        if ins.is_invalid() {
            lea = [None; 16];
            continue;
        }
        out.insns += 1;
        n += 1;
        let rva = (ins.ip() - base) as u32;
        scan_insn(pe, &ins, rva, r, &mut info, out);
        if pe.is_64 {
            track_installs(pe, &ins, rva, r.func, n, &mut lea, out);
        }
        code.push(ins);
    }
    for (j, ins) in code.iter().enumerate() {
        if pe.is_dispatch(ins) {
            // Keep the physical xref. The logical target is RAX, sometimes loaded from
            // a vtable slot. Stop at the first definition or control-flow boundary.
            let load = dispatch_load(&code[..j], &mut info);
            out.icalls.push(ICall {
                rva: (ins.ip() - base) as u32,
                func: r.func,
                jmp: ins.mnemonic() == Mnemonic::Jmp,
                dispatch: true,
                mem: load.is_some(),
                base: load.map_or(Register::RAX, Instruction::memory_base),
                index: load.map_or(Register::None, Instruction::memory_index),
                scale: load.map_or(1, Instruction::memory_index_scale),
                disp: load.map_or(0, |i| i.memory_displacement64() as i64),
            });
        }
        if ins.flow_control() == FlowControl::IndirectBranch
            && let Some(sw) = switch::detect(pe, &code, j, r.func, (r.begin, r.end))
        {
            out.switches.push(sw);
        }
    }
}

fn dispatch_load<'a>(
    before: &'a [Instruction],
    info: &mut InstructionInfoFactory,
) -> Option<&'a Instruction> {
    let mut target = Register::RAX;
    for i in before.iter().rev() {
        if i.flow_control() != FlowControl::Next {
            break;
        }
        if i.mnemonic() == Mnemonic::Mov && i.op0_register() == target {
            if i.op1_kind() == OpKind::Register {
                target = i.op1_register();
                continue;
            }
            return (i.op1_kind() == OpKind::Memory && i.memory_base().is_gpr64()).then_some(i);
        }
        if info.info(i).used_registers().iter().any(|r| {
            r.register().full_register() == target
                && matches!(
                    r.access(),
                    OpAccess::Write
                        | OpAccess::CondWrite
                        | OpAccess::ReadWrite
                        | OpAccess::ReadCondWrite
                )
        }) {
            break;
        }
    }
    None
}

fn gpr_slot(r: Register) -> Option<usize> {
    let f = r.full_register();
    (f >= Register::RAX && f <= Register::R15).then(|| f as usize - Register::RAX as usize)
}

/// Record `lea r, [rip+table]` ... `mov [base+disp], r` pairs (at most 8 instructions apart).
fn track_installs(
    pe: &PeBinary,
    ins: &Instruction,
    rva: u32,
    func: u32,
    n: u64,
    lea: &mut [Option<(u32, u64)>; 16],
    out: &mut Decoded,
) {
    let m = ins.mnemonic();
    if m == Mnemonic::Mov
        && ins.op_count() == 2
        && ins.op0_kind() == OpKind::Memory
        && ins.op1_kind() == OpKind::Register
        && ins.op1_register().size() == 8
        && ins.memory_index() == Register::None
    {
        if let Some((table, _)) = gpr_slot(ins.op1_register())
            .and_then(|i| lea[i])
            .filter(|&(_, at)| n - at <= 8)
        {
            let (b, disp) = if ins.is_ip_rel_memory_operand() {
                match pe.ptr_to_rva(ins.ip_rel_memory_address()) {
                    Some(g) => (Register::RIP, g as i64),
                    None => return,
                }
            } else {
                (ins.memory_base(), ins.memory_displacement64() as i64)
            };
            out.installs.push(Install {
                table,
                rva,
                func,
                base: b,
                disp,
            });
        }
        return;
    }
    if m == Mnemonic::Lea
        && ins.is_ip_rel_memory_operand()
        && let Some(i) = gpr_slot(ins.op0_register())
    {
        lea[i] = pe
            .ptr_to_rva(ins.ip_rel_memory_address())
            .filter(|&t| t != 0 && !pe.is_exec_rva(t))
            .map(|t| (t, n));
        return;
    }
    if ins.flow_control() == FlowControl::Call {
        for r in [
            Register::RAX,
            Register::RCX,
            Register::RDX,
            Register::R8,
            Register::R9,
            Register::R10,
            Register::R11,
        ] {
            lea[r as usize - Register::RAX as usize] = None;
        }
        return;
    }
    if !matches!(
        m,
        Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Push | Mnemonic::Bt
    ) {
        for op in 0..ins.op_count().min(2) {
            if ins.op_kind(op) == OpKind::Register
                && (op == 0 || m == Mnemonic::Xchg)
                && let Some(i) = gpr_slot(ins.op_register(op))
            {
                lea[i] = None;
            }
        }
    }
    if matches!(
        m,
        Mnemonic::Mul
            | Mnemonic::Imul
            | Mnemonic::Div
            | Mnemonic::Idiv
            | Mnemonic::Cpuid
            | Mnemonic::Rdtsc
            | Mnemonic::Cqo
            | Mnemonic::Cdq
    ) {
        lea[0] = None;
        lea[2] = None;
    }
}

fn scan_insn(
    pe: &PeBinary,
    ins: &Instruction,
    rva: u32,
    r: Range,
    info: &mut InstructionInfoFactory,
    out: &mut Decoded,
) {
    let fc = ins.flow_control();
    let push = |out: &mut Decoded, to: u32, kind: XKind| {
        out.xrefs.push(Xref {
            from: rva,
            to,
            kind,
            func: r.func,
        });
    };
    match fc {
        FlowControl::Call | FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch => {
            if matches!(
                ins.op0_kind(),
                OpKind::NearBranch64 | OpKind::NearBranch32 | OpKind::NearBranch16
            ) && let Some(t) = pe.ptr_to_rva(ins.near_branch_target())
            {
                if fc == FlowControl::Call {
                    push(out, t, XKind::Call);
                } else if t < r.begin || t >= r.end {
                    push(out, t, XKind::Jmp);
                }
            }
        }
        _ => {}
    }
    if matches!(fc, FlowControl::IndirectCall | FlowControl::IndirectBranch) {
        let mem = ins.op0_kind() == OpKind::Memory;
        if (mem && !ins.is_ip_rel_memory_operand() && ins.memory_base() != Register::None)
            || (!mem && ins.op0_kind() == OpKind::Register)
        {
            out.icalls.push(ICall {
                rva,
                func: r.func,
                jmp: fc == FlowControl::IndirectBranch,
                mem,
                dispatch: false,
                base: if mem {
                    ins.memory_base()
                } else {
                    ins.op0_register()
                },
                index: if mem {
                    ins.memory_index()
                } else {
                    Register::None
                },
                scale: if mem { ins.memory_index_scale() } else { 1 },
                disp: if mem {
                    ins.memory_displacement64() as i64
                } else {
                    0
                },
            });
        }
    }
    for op in 0..ins.op_count() {
        let k = ins.op_kind(op);
        if k == OpKind::Memory {
            let target = if ins.is_ip_rel_memory_operand() {
                Some(ins.ip_rel_memory_address())
            } else if !pe.is_64
                && ins.memory_base() == Register::None
                && ins.memory_index() == Register::None
            {
                Some(ins.memory_displacement64())
            } else {
                None
            };
            let Some(t) = target.and_then(|v| pe.ptr_to_rva(v)) else {
                continue;
            };
            if is_float_element(ins.memory_size()) {
                out.float_refs.push(t);
            }
            let kind = match fc {
                FlowControl::IndirectCall => XKind::ICall,
                FlowControl::IndirectBranch => XKind::IJmp,
                _ if ins.mnemonic() == Mnemonic::Lea => XKind::Lea,
                _ => {
                    let opts = InstructionInfoOptions::NO_REGISTER_USAGE
                        | InstructionInfoOptions::NO_MEMORY_USAGE;
                    match info.info_options(ins, opts).op_access(op) {
                        OpAccess::Write
                        | OpAccess::CondWrite
                        | OpAccess::ReadWrite
                        | OpAccess::ReadCondWrite => XKind::Write,
                        _ => XKind::Read,
                    }
                }
            };
            push(out, t, kind);
            continue;
        }
        let w = imm_width(k);
        if w == 0 {
            continue;
        }
        let v = ins.immediate(op);
        if w >= 4
            && let Some(t) = pe.ptr_to_rva(v)
            && pe.section_for_rva(t).is_some()
            && (!pe.is_64 || w == 8)
        {
            push(out, t, XKind::Imm);
            continue;
        }
        if SMALL_IMM.contains(&(v as i64)) {
            continue;
        }
        if ins.op0_kind() == OpKind::Register
            && matches!(ins.op0_register(), Register::RSP | Register::ESP)
        {
            continue;
        }
        if matches!(
            ins.mnemonic(),
            Mnemonic::Ret | Mnemonic::Retf | Mnemonic::Enter
        ) {
            continue;
        }
        out.consts.push(Const {
            value: v,
            rva,
            func: r.func,
            width: w,
        });
    }
}

/// A memory operand whose elements are IEEE floats (`movss`, `mulsd`, `movaps`, ...).
pub(crate) fn is_float_element(m: iced_x86::MemorySize) -> bool {
    use iced_x86::MemorySize as M;
    matches!(
        m.element_type(),
        M::Float16 | M::Float32 | M::Float64 | M::Float80 | M::BFloat16
    )
}

/// Decode ranges on all cores.
fn decode_parallel(pe: &PeBinary, ranges: &[Range], threads: usize) -> Decoded {
    if ranges.is_empty() {
        return Decoded::default();
    }
    let chunk = ranges.len().div_ceil(threads.max(1) * 8).max(64);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let parts: Vec<Decoded> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                s.spawn(|| {
                    let mut d = Decoded::default();
                    loop {
                        let i = next.fetch_add(chunk, std::sync::atomic::Ordering::Relaxed);
                        if i >= ranges.len() {
                            break;
                        }
                        for r in &ranges[i..(i + chunk).min(ranges.len())] {
                            decode_range(pe, *r, &mut d);
                        }
                    }
                    d
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("decoder thread panicked"))
            .collect()
    });
    let mut all = Decoded::default();
    for p in parts {
        decoded_merge(&mut all, p);
    }
    all
}

/// Bounds of a function without `.pdata`, found by linear decoding from `start` until a return or
/// jump past every forward branch seen so far. Returns `(end, thunk_target)`.
fn leaf_bounds(pe: &PeBinary, start: u32, limit: u32) -> Option<(u32, Option<u32>)> {
    let len = limit.saturating_sub(start).min(0x10000) as usize;
    let bytes = pe.slice_at_rva(start, len)?;
    let base = pe.image_base;
    let bitness = if pe.is_64 { 64 } else { 32 };
    let mut dec = Decoder::with_ip(bitness, bytes, base + start as u64, DecoderOptions::NONE);
    let mut ins = Instruction::default();
    let mut reach = start;
    let mut first = true;
    while dec.can_decode() {
        dec.decode_out(&mut ins);
        if ins.is_invalid() {
            return if first {
                None
            } else {
                Some(((ins.ip() - base) as u32, None))
            };
        }
        let next = (ins.next_ip() - base) as u32;
        match ins.flow_control() {
            FlowControl::UnconditionalBranch | FlowControl::IndirectBranch if first => {
                let target = if ins.flow_control() == FlowControl::UnconditionalBranch {
                    pe.ptr_to_rva(ins.near_branch_target())
                } else if ins.is_ip_rel_memory_operand() {
                    pe.ptr_to_rva(ins.ip_rel_memory_address())
                } else {
                    None
                };
                return Some((next, target));
            }
            FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch => {
                if let Some(t) = pe.ptr_to_rva(ins.near_branch_target())
                    && t > reach
                    && t < start + len as u32
                {
                    reach = t;
                }
                if ins.flow_control() == FlowControl::UnconditionalBranch && next > reach {
                    return Some((next, None));
                }
            }
            FlowControl::Return
            | FlowControl::IndirectBranch
            | FlowControl::Interrupt
            | FlowControl::Exception
                if next > reach =>
            {
                if ins.mnemonic() == Mnemonic::Int3 && first {
                    // Padding, unless code follows: `int3; ret` is a `__debugbreak()` stub
                    // (vtable slots point at them).
                    if bytes.get(1).is_none_or(|&b| b == 0xcc) {
                        return None;
                    }
                    first = false;
                    continue;
                }
                return Some((next, None));
            }
            _ => {}
        }
        first = false;
    }
    Some((start + len as u32, None))
}

/// The parent function of a chained `.pdata` entry (UNW_FLAG_CHAININFO), followed to the root.
fn chain_parent(pe: &PeBinary, unwind: u32) -> Option<u32> {
    let mut u = unwind;
    let mut parent = None;
    for _ in 0..8 {
        let hdr = pe.slice_at_rva(u, 4)?;
        if hdr[0] >> 3 & 0x4 == 0 {
            return parent;
        }
        let codes = hdr[2] as u32;
        let at = u + 4 + ((codes + 1) & !1) * 2;
        let begin = pe.read_u32(at)?;
        u = pe.read_u32(at + 8)?;
        parent = Some(begin);
    }
    parent
}

fn is_exec(pe: &PeBinary, rva: u32) -> bool {
    pe.is_exec_rva(rva)
}

/// Section kinds skipped by data scans (`.pdata`/`.reloc` hold RVAs and fixups, not data).
fn skip_data_section(name: &str) -> bool {
    matches!(name, ".pdata" | ".reloc")
}

struct StrRun {
    rva: u32,
    utf16: bool,
    len: u32,
    nul: bool,
}

/// Printable ASCII and UTF-16LE runs of at least `min` characters in data sections. `nul` marks
/// runs that end in a terminator (C strings); unterminated runs are Rust/Go-style literals.
fn scan_strings(pe: &PeBinary, min: usize) -> Vec<StrRun> {
    let printable = |b: u8| (0x20..0x7f).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r');
    let mut out = Vec::new();
    for sec in pe
        .sections
        .iter()
        .filter(|s| PeBinary::is_data(s) && !skip_data_section(&s.name))
    {
        let b = pe.section_bytes(sec);
        let base = sec.virtual_address;
        let mut i = 0;
        while i < b.len() {
            if !printable(b[i]) {
                i += 1;
                continue;
            }
            let start = i;
            while i < b.len() && printable(b[i]) {
                i += 1;
            }
            if i - start >= min {
                let nul = i < b.len() && b[i] == 0;
                out.push(StrRun {
                    rva: base + start as u32,
                    utf16: false,
                    len: (i - start) as u32,
                    nul,
                });
            }
        }
        let mut i = 0;
        while i + 1 < b.len() {
            if !(printable(b[i]) && b[i + 1] == 0) {
                i += 2;
                continue;
            }
            let start = i;
            while i + 1 < b.len() && printable(b[i]) && b[i + 1] == 0 {
                i += 2;
            }
            let n = (i - start) / 2;
            if i + 1 < b.len() && b[i] == 0 && b[i + 1] == 0 && n >= min {
                out.push(StrRun {
                    rva: base + start as u32,
                    utf16: true,
                    len: n as u32,
                    nul: true,
                });
            }
        }
    }
    out.sort_by_key(|s| s.rva);
    out
}

const MAX_STRING_TEXT: usize = 2048;

fn string_text(pe: &PeBinary, s: &StrRun) -> String {
    let n = (s.len as usize).min(MAX_STRING_TEXT);
    if s.utf16 {
        let b = pe.slice_at_rva(s.rva, n * 2).unwrap_or(&[]);
        b.as_chunks::<2>().0.iter().map(|c| c[0] as char).collect()
    } else {
        let b = pe.slice_at_rva(s.rva, n).unwrap_or(&[]);
        b.iter().map(|&c| c as char).collect()
    }
}

/// Build the whole index into `conn` (schema already created, inside no transaction).
pub fn build(conn: &Connection, pe: &PeBinary, pdb: Option<&Path>) -> Result<IndexStats> {
    let mut st = IndexStats {
        bytes: pe.data.len(),
        ..Default::default()
    };
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .min(32);
    st.threads = threads;

    // Symbols load in the background (PDB parsing dominates for large games).
    std::thread::scope(|scope| -> Result<()> {
        let sym_job = scope.spawn(|| {
            let t = Instant::now();
            let r = SymbolIndex::load(pe, pdb);
            (r, t.elapsed().as_secs_f64() * 1e3)
        });

        // 1. RTTI and aligned data pointers.
        let t = Instant::now();
        let mut rt: Rtti = rtti::scan(pe);
        let mut ptrs: Vec<Xref> = Vec::new();
        let mut col_refs = Vec::new();
        let ptr_size = if pe.is_64 { 8 } else { 4 };
        for sec in pe
            .sections
            .iter()
            .filter(|s| PeBinary::is_data(s) && !skip_data_section(&s.name))
        {
            let bytes = pe.section_bytes(sec);
            for (i, c) in bytes.chunks_exact(ptr_size).enumerate() {
                let v = if pe.is_64 {
                    u64::from_le_bytes(c.try_into().unwrap())
                } else {
                    u32::from_le_bytes(c.try_into().unwrap()) as u64
                };
                let Some(to) = pe.ptr_to_rva(v) else { continue };
                if to == 0 || pe.section_for_rva(to).is_none() {
                    continue;
                }
                let from = sec.virtual_address + (i * ptr_size) as u32;
                if rt.cols.contains_key(&to) {
                    col_refs.push((from, to));
                }
                ptrs.push(Xref {
                    from,
                    to,
                    kind: XKind::Ptr,
                    func: 0,
                });
            }
        }
        rtti::build_vtables(pe, &mut rt, &col_refs);
        st.ms_rtti_ptrs = t.elapsed().as_secs_f64() * 1e3;

        // 2. Functions: .pdata primaries, chained chunks folded into their parents.
        let t = Instant::now();
        let mut funcs: BTreeMap<u32, Func> = BTreeMap::new();
        let mut ranges: Vec<Range> = Vec::with_capacity(pe.pdata.len());
        for rf in &pe.pdata {
            match chain_parent(pe, rf.unwind_rva) {
                Some(parent) if parent != rf.begin_rva => {
                    ranges.push(Range {
                        begin: rf.begin_rva,
                        end: rf.end_rva,
                        func: parent,
                    });
                    st.chunks += 1;
                }
                _ => {
                    funcs.insert(
                        rf.begin_rva,
                        Func {
                            end: rf.end_rva,
                            kind: FKind::Pdata,
                            unwind: Some(rf.unwind_rva),
                            thunk_target: None,
                        },
                    );
                    ranges.push(Range {
                        begin: rf.begin_rva,
                        end: rf.end_rva,
                        func: rf.begin_rva,
                    });
                }
            }
        }
        ranges.sort_by_key(|r| r.begin);
        st.pdata = funcs.len();
        let mut decoded = decode_parallel(pe, &ranges, threads);

        // 3. Leaf functions and thunks reachable from code, data, exports and vtables.
        let covered = |ranges: &[Range], rva: u32| -> bool {
            let i = ranges.partition_point(|r| r.begin <= rva);
            i > 0 && rva < ranges[i - 1].end
        };
        let mut seeds: Vec<u32> = Vec::new();
        seeds.push(pe.entry_rva);
        seeds.extend(
            pe.exports
                .iter()
                .filter(|e| e.reexport.is_none())
                .map(|e| e.rva),
        );
        for vt in &rt.vtables {
            seeds.extend(vt.slots.iter().copied());
        }
        seeds.extend(ptrs.iter().map(|x| x.to));
        let mut scanned_upto = 0usize;
        for _round in 0..16 {
            let mut cands: Vec<u32> = std::mem::take(&mut seeds);
            cands.extend(
                decoded.xrefs[scanned_upto..]
                    .iter()
                    .filter(|x| {
                        matches!(x.kind, XKind::Call | XKind::Jmp | XKind::Lea | XKind::Imm)
                    })
                    .map(|x| x.to),
            );
            scanned_upto = decoded.xrefs.len();
            cands.retain(|&c| {
                c != 0 && is_exec(pe, c) && !covered(&ranges, c) && !funcs.contains_key(&c)
            });
            cands.sort_unstable();
            cands.dedup();
            if cands.is_empty() {
                break;
            }
            let mut new_ranges = Vec::new();
            for (k, &c) in cands.iter().enumerate() {
                if covered(&new_ranges, c) {
                    continue;
                }
                let next_pdata = ranges.partition_point(|r| r.begin <= c);
                let mut limit = ranges.get(next_pdata).map(|r| r.begin).unwrap_or(u32::MAX);
                if let Some(&n) = cands.get(k + 1) {
                    limit = limit.min(n);
                }
                if let Some(sec) = pe.section_for_rva(c) {
                    limit = limit.min(sec.virtual_address + sec.virtual_size.max(sec.raw_size));
                }
                let Some((end, thunk)) = leaf_bounds(pe, c, limit) else {
                    continue;
                };
                if end <= c {
                    continue;
                }
                let kind = if thunk.is_some() {
                    FKind::Thunk
                } else {
                    FKind::Leaf
                };
                funcs.insert(
                    c,
                    Func {
                        end,
                        kind,
                        unwind: None,
                        thunk_target: thunk,
                    },
                );
                new_ranges.push(Range {
                    begin: c,
                    end,
                    func: c,
                });
            }
            decoded_merge(&mut decoded, decode_parallel(pe, &new_ranges, threads));
            ranges.extend(new_ranges);
            ranges.sort_by_key(|r| r.begin);
        }
        // `.pdata` functions that are a single jump are thunks too.
        for (&rva, f) in funcs.iter_mut() {
            if f.kind != FKind::Pdata || f.end - rva > 16 {
                continue;
            }
            if let Some((end, Some(t))) = leaf_bounds(pe, rva, f.end)
                && (end == f.end
                    || pe
                        .slice_at_rva(end, (f.end - end) as usize)
                        .is_some_and(|b| b.iter().all(|&x| x == 0xcc)))
            {
                f.kind = FKind::Thunk;
                f.thunk_target = Some(t);
            }
        }
        // 3b. Stripped vtables: read-only tables of function entries whose address code stores
        // into an object (the RTTI scan finds the rest).
        let rtti_vt: HashSet<u32> = rt.vtables.iter().map(|v| v.rva).collect();
        let col_locs: HashSet<u32> = col_refs.iter().map(|c| c.0).collect();
        let install_targets: HashSet<u32> = decoded.installs.iter().map(|i| i.table).collect();
        let code_refs: HashSet<u32> = decoded
            .xrefs
            .iter()
            .filter(|x| matches!(x.kind, XKind::Lea | XKind::Read | XKind::Imm))
            .map(|x| x.to)
            .collect();
        // An RTTI vtable ends where code takes the address of a later slot: an adjacent table of
        // function pointers, or another vtable without RTTI. (Code also loads single slots, to
        // guard a devirtualized call, so a read is no table start.)
        let addr_taken: HashSet<u32> = decoded
            .xrefs
            .iter()
            .filter(|x| matches!(x.kind, XKind::Lea | XKind::Imm))
            .map(|x| x.to)
            .collect();
        for vt in &mut rt.vtables {
            if let Some(k) = (1..vt.slots.len()).find(|&k| {
                let at = vt.rva + 8 * k as u32;
                install_targets.contains(&at) || addr_taken.contains(&at)
            }) {
                vt.slots.truncate(k);
            }
        }
        let mut stripped: Vec<rtti::Vtable> = Vec::new();
        let mut targets_sorted: Vec<u32> = install_targets.iter().copied().collect();
        targets_sorted.sort_unstable();
        for &t in &targets_sorted {
            if rtti_vt.contains(&t)
                || pe
                    .section_for_rva(t)
                    .is_none_or(|s| s.characteristics & 0x8000_0000 != 0)
            {
                continue;
            }
            let mut slots = Vec::new();
            let mut at = t;
            while slots.len() < 8192 {
                if at != t
                    && (install_targets.contains(&at)
                        || rtti_vt.contains(&at)
                        || col_locs.contains(&at)
                        || code_refs.contains(&at))
                {
                    break;
                }
                let Some(f) = pe.read_u64(at).and_then(|v| pe.ptr_to_rva(v)) else {
                    break;
                };
                if !funcs.contains_key(&f) {
                    break;
                }
                slots.push(f);
                at += 8;
            }
            if slots.is_empty() {
                continue;
            }
            let mut disps: HashMap<i64, usize> = HashMap::new();
            for i in decoded.installs.iter().filter(|i| i.table == t) {
                if i.base != Register::RIP {
                    *disps.entry(i.disp).or_default() += 1;
                }
            }
            let offset = disps
                .into_iter()
                .max_by_key(|&(d, n)| (n, std::cmp::Reverse(d)))
                .map(|(d, _)| d.clamp(0, u32::MAX as i64) as u32)
                .unwrap_or(0);
            stripped.push(rtti::Vtable {
                rva: t,
                col_rva: 0,
                td_rva: 0,
                class: String::new(),
                offset,
                slots,
            });
        }
        let vtable_set: HashSet<u32> = rtti_vt
            .iter()
            .copied()
            .chain(stripped.iter().map(|v| v.rva))
            .collect();
        decoded.installs.retain(|i| vtable_set.contains(&i.table));
        decoded.installs.sort_by_key(|i| (i.table, i.rva));
        decoded.installs.dedup_by_key(|i| (i.table, i.rva));
        decoded.switches.sort_by_key(|s| s.jmp);
        decoded.switches.dedup_by_key(|s| s.jmp);
        // A table ends where the next one starts, and, unless its bound is exact, before the
        // first case that lands in another function: past it, a guessed bound (or none) reads
        // unrelated data. (An exact bound's cases may lie in other functions: post-link
        // optimizers scatter a function's blocks.) A cut table's bound was wrong, so it is no
        // longer `bounded`.
        let mut starts: Vec<u32> = decoded
            .switches
            .iter()
            .flat_map(|s| std::iter::once(s.table).chain(s.index_table))
            .collect();
        starts.sort_unstable();
        starts.dedup();
        let owner = |rva: u32| {
            let i = ranges.partition_point(|r| r.begin <= rva);
            (i > 0 && rva < ranges[i - 1].end).then(|| ranges[i - 1].func)
        };
        for sw in &mut decoded.switches {
            let next = starts[starts.partition_point(|&s| s <= sw.table)..]
                .first()
                .map(|&s| ((s - sw.table) / sw.entry_size as u32) as usize);
            let mut keep = sw.targets.len().min(next.unwrap_or(usize::MAX));
            if !sw.exact
                && let Some(k) = sw.targets[..keep]
                    .iter()
                    .position(|&t| t.and_then(owner).is_some_and(|f| f != sw.func))
            {
                keep = k;
            }
            if keep < sw.targets.len() {
                sw.targets.truncate(keep);
                sw.bounded = false;
            }
        }
        decoded
            .switches
            .retain(|s| s.targets.iter().any(Option::is_some));
        for sw in &decoded.switches {
            let mut seen = HashSet::new();
            for &t in sw.targets.iter().flatten() {
                if seen.insert(t) {
                    decoded.xrefs.push(Xref {
                        from: sw.jmp,
                        to: t,
                        kind: XKind::Case,
                        func: sw.func,
                    });
                }
            }
        }
        st.vtables_stripped = stripped.len();
        st.switches = decoded.switches.len();
        st.instructions = decoded.insns;
        st.functions = funcs.len();
        st.leaf = funcs.values().filter(|f| f.kind == FKind::Leaf).count();
        st.thunks = funcs.values().filter(|f| f.kind == FKind::Thunk).count();
        st.code_xrefs = decoded.xrefs.len();
        st.data_ptrs = ptrs.len();
        st.consts = decoded.consts.len();
        st.ms_decode = t.elapsed().as_secs_f64() * 1e3;

        // 4. Strings: long runs always, short ones only when something points at them; also
        // pointers into the middle of a run (tail-merged literals).
        let t = Instant::now();
        let runs = scan_strings(pe, 1);
        // Rust's `format_args!` templates prefix each literal piece with a length byte and code
        // points at that byte: retarget such references to the text itself.
        let printable = |b: u8| (0x20..0x7f).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r');
        let mut pieces: HashSet<u32> = HashSet::new();
        for x in decoded
            .xrefs
            .iter_mut()
            .filter(|x| matches!(x.kind, XKind::Lea | XKind::Read))
        {
            if pe.is_exec_rva(x.to) {
                continue;
            }
            let Some(b) = pe.slice_at_rva(x.to, 0x82) else {
                continue;
            };
            let n = b[0] as usize;
            if n == 0 || n > 0x7f || b.len() < n + 1 || !b[1..=n].iter().all(|&c| printable(c)) {
                continue;
            }
            if n >= 0x20 && b.get(n + 1).is_some_and(|&c| printable(c)) {
                continue;
            }
            x.to += 1;
            pieces.insert(x.to);
        }
        let referenced: HashSet<u32> = decoded
            .xrefs
            .iter()
            .chain(ptrs.iter())
            .filter(|x| matches!(x.kind, XKind::Lea | XKind::Read | XKind::Ptr | XKind::Imm))
            .map(|x| x.to)
            .collect();
        // A short run that a float load reads (`movss xmm0, [x]` with 0.9f = "fff?") is a
        // constant, not text.
        let float_refs: HashSet<u32> = decoded.float_refs.iter().copied().collect();
        // Nor is text that starts inside a switch table.
        let mut tables: Vec<(u32, u32)> = decoded
            .switches
            .iter()
            .map(|s| {
                (
                    s.table,
                    s.table + s.targets.len() as u32 * s.entry_size as u32,
                )
            })
            .collect();
        tables.sort_unstable();
        let in_table = |rva: u32| {
            let i = tables.partition_point(|t| t.0 <= rva);
            i > 0 && rva < tables[i - 1].1
        };
        // A short run with no terminator is text only as a `format_args!` piece or when UTF-8
        // text runs on to a terminator (`%s%s%s\u{a0}$`): referenced binary data (a GUID's
        // `X?Lp)` before a byte like 0x9a) is not.
        let utf8_tail = |r: &StrRun| {
            pe.read_cstr(r.rva + r.len, 256).is_some_and(|b| {
                std::str::from_utf8(b).is_ok_and(|t| !t.chars().any(char::is_control))
            })
        };
        let text_run = |r: &StrRun| {
            r.nul || r.len >= 8 || pieces.contains(&r.rva) || (!r.utf16 && utf8_tail(r))
        };
        let mut strings: BTreeMap<u32, (bool, u32)> = BTreeMap::new();
        for r in &runs {
            let long_enough = if r.nul { r.len >= 4 } else { r.len >= 8 };
            if (r.len <= 16 && float_refs.contains(&r.rva)) || in_table(r.rva) {
                continue;
            }
            if long_enough || (referenced.contains(&r.rva) && text_run(r)) {
                strings.insert(r.rva, (r.utf16, r.len));
            }
        }
        for &to in &referenced {
            if strings.contains_key(&to) || float_refs.contains(&to) || in_table(to) {
                continue;
            }
            let i = runs.partition_point(|r| r.rva <= to);
            if i == 0 {
                continue;
            }
            let r = &runs[i - 1];
            if !text_run(r) && !pieces.contains(&to) {
                continue;
            }
            let unit = if r.utf16 { 2 } else { 1 };
            let span = r.len * unit;
            if to < r.rva + span && (to - r.rva).is_multiple_of(unit) {
                let len = r.len - (to - r.rva) / unit;
                if len >= 2 {
                    strings.insert(to, (r.utf16, len));
                }
            }
        }
        st.strings = strings.len();
        st.ms_strings = t.elapsed().as_secs_f64() * 1e3;

        // 5. Symbols.
        let (syms, ms_sym) = sym_job.join().expect("symbol thread panicked");
        let syms = syms?;
        st.pdb = syms
            .pdb_path
            .as_ref()
            .filter(|p| p.is_file())
            .map(|p| p.display().to_string());
        st.ms_symbols = ms_sym;

        let mut sym_rows: Vec<(u32, String, &'static str, i64, Option<String>)> = Vec::new();
        for e in syms.entries() {
            let (src, prio) = match e.source {
                SymbolSource::PdbProcedure | SymbolSource::PdbPublic => ("pdb", PRIO_PDB),
                SymbolSource::PeExport => ("export", PRIO_EXPORT),
            };
            let raw = (e.raw_name != e.name).then(|| e.raw_name.clone());
            sym_rows.push((e.rva, e.name.clone(), src, prio, raw));
        }
        for imp in &pe.imports {
            sym_rows.push((
                imp.iat_rva,
                imp.name.clone(),
                "import",
                PRIO_IMPORT,
                Some(format!("{}!{}", imp.dll, imp.name)),
            ));
        }
        for ty in rt.types.values() {
            sym_rows.push((
                ty.td_rva,
                format!("{}::RTTI_Type_Descriptor", ty.name),
                "rtti",
                PRIO_RTTI,
                None,
            ));
        }
        for col in rt.cols.values() {
            sym_rows.push((
                col.rva,
                format!(
                    "{}::RTTI_Complete_Object_Locator",
                    rt.class_name(col.td_rva)
                ),
                "rtti",
                PRIO_RTTI,
                None,
            ));
        }
        for vt in &rt.vtables {
            sym_rows.push((vt.rva, rt.vtable_name(vt), "rtti", PRIO_RTTI, None));
        }
        for vt in &stripped {
            sym_rows.push((
                vt.rva,
                format!("vftable_{:x}", pe.va(vt.rva)),
                "vtable",
                PRIO_VTABLE,
                None,
            ));
        }
        for (f, name) in rt.virtual_function_names() {
            sym_rows.push((f, name, "rtti", PRIO_RTTI, None));
        }
        // Thunks take the name of what they jump to.
        let best: HashMap<u32, String> = {
            let mut m: HashMap<u32, (i64, String)> = HashMap::new();
            for (rva, name, _, prio, _) in &sym_rows {
                let e = m.entry(*rva).or_insert((i64::MAX, String::new()));
                if *prio < e.0 {
                    *e = (*prio, name.clone());
                }
            }
            m.into_iter().map(|(k, (_, n))| (k, n)).collect()
        };
        for (&rva, f) in &funcs {
            let Some(t) = f.thunk_target else { continue };
            let name = if pe.iat_by_rva.contains_key(&t) {
                best.get(&t).cloned()
            } else {
                best.get(&t).map(|n| format!("j_{n}"))
            };
            if let Some(n) = name {
                sym_rows.push((rva, n, "thunk", PRIO_THUNK, None));
            }
        }
        st.symbols = sym_rows.len();
        st.rtti_types = rt.types.len();
        st.vtables = rt.vtables.len();

        // 6. Insert everything in one transaction.
        let t = Instant::now();
        let tx = conn.unchecked_transaction()?;
        {
            let mut s = tx.prepare("INSERT INTO sections VALUES (?1,?2,?3,?4,?5,?6,?7)")?;
            for sec in &pe.sections {
                s.execute(params![
                    sec.name,
                    sec.virtual_address,
                    sec.virtual_size,
                    sec.raw_offset,
                    sec.raw_size,
                    sec.flags,
                    sec.characteristics
                ])?;
            }
            let mut s = tx.prepare("INSERT INTO functions VALUES (?1,?2,?3,?4,?5,?6)")?;
            for (&rva, f) in &funcs {
                let kind = match f.kind {
                    FKind::Pdata => "pdata",
                    FKind::Leaf => "leaf",
                    FKind::Thunk => "thunk",
                };
                s.execute(params![
                    rva,
                    f.end,
                    f.end - rva,
                    kind,
                    f.unwind,
                    f.thunk_target
                ])?;
            }
            let mut s = tx.prepare("INSERT OR IGNORE INTO ranges VALUES (?1,?2,?3)")?;
            for r in &ranges {
                s.execute(params![r.begin, r.end, r.func])?;
            }
            let mut s = tx.prepare("INSERT INTO symbols VALUES (?1,?2,?3,?4,?5)")?;
            for (rva, name, src, prio, raw) in &sym_rows {
                s.execute(params![rva, name, src, prio, raw])?;
            }
            let mut s = tx.prepare("INSERT OR IGNORE INTO imports VALUES (?1,?2,?3,?4)")?;
            for imp in &pe.imports {
                s.execute(params![imp.iat_rva, imp.dll, imp.name, imp.ordinal])?;
            }
            let mut s = tx.prepare("INSERT INTO exports VALUES (?1,?2,?3)")?;
            for e in &pe.exports {
                s.execute(params![e.rva, e.name, e.reexport])?;
            }
            let mut s = tx.prepare("INSERT INTO xrefs VALUES (?1,?2,?3,?4)")?;
            for x in &decoded.xrefs {
                s.execute(params![x.from, x.to, x.kind.as_str(), x.func])?;
            }
            for x in &ptrs {
                s.execute(params![x.from, x.to, x.kind.as_str(), Option::<u32>::None])?;
            }
            let mut s = tx.prepare("INSERT INTO strings VALUES (?1,?2,?3,?4)")?;
            for (&rva, &(utf16, len)) in &strings {
                let text = string_text(
                    pe,
                    &StrRun {
                        rva,
                        utf16,
                        len,
                        nul: true,
                    },
                );
                s.execute(params![
                    rva,
                    if utf16 { "utf16" } else { "ascii" },
                    len,
                    text
                ])?;
            }
            let mut s = tx.prepare("INSERT INTO consts VALUES (?1,?2,?3,?4)")?;
            for c in &decoded.consts {
                s.execute(params![c.value as i64, c.rva, c.func, c.width])?;
            }
            let mut s = tx.prepare("INSERT INTO rtti_types VALUES (?1,?2,?3)")?;
            for ty in rt.types.values() {
                s.execute(params![ty.td_rva, ty.mangled, ty.name])?;
            }
            let mut s = tx.prepare("INSERT INTO rtti_cols VALUES (?1,?2,?3,?4,?5)")?;
            for c in rt.cols.values() {
                s.execute(params![c.rva, c.td_rva, c.chd_rva, c.offset, c.cd_offset])?;
            }
            let mut s =
                tx.prepare("INSERT OR IGNORE INTO rtti_bases VALUES (?1,?2,?3,?4,?5,?6,?7,?8)")?;
            for b in &rt.bases {
                s.execute(params![
                    b.td_rva,
                    b.idx,
                    b.base_td_rva,
                    b.mdisp,
                    b.pdisp,
                    b.vdisp,
                    b.attributes,
                    b.num_contained
                ])?;
            }
            let mut s = tx.prepare("INSERT INTO vtables VALUES (?1,?2,?3,?4,?5,?6,?7)")?;
            let mut ss = tx.prepare("INSERT INTO vtable_slots VALUES (?1,?2,?3)")?;
            for vt in &rt.vtables {
                s.execute(params![
                    vt.rva,
                    vt.col_rva,
                    vt.td_rva,
                    vt.class,
                    vt.offset,
                    vt.slots.len() as i64,
                    "rtti"
                ])?;
                for (i, f) in vt.slots.iter().enumerate() {
                    ss.execute(params![vt.rva, i as i64, f])?;
                }
            }
            for vt in &stripped {
                s.execute(params![
                    vt.rva,
                    Option::<u32>::None,
                    Option::<u32>::None,
                    Option::<String>::None,
                    vt.offset,
                    vt.slots.len() as i64,
                    "stripped"
                ])?;
                for (i, f) in vt.slots.iter().enumerate() {
                    ss.execute(params![vt.rva, i as i64, f])?;
                }
            }
            let mut s = tx.prepare("INSERT INTO vtable_installs VALUES (?1,?2,?3,?4,?5)")?;
            for i in &decoded.installs {
                s.execute(params![i.table, i.rva, i.func, reg_name(i.base), i.disp])?;
            }
            let mut s =
                tx.prepare("INSERT OR IGNORE INTO icalls VALUES (?1,?2,?3,?4,?5,?6,?7,?8)")?;
            for c in &decoded.icalls {
                s.execute(params![
                    c.rva,
                    c.func,
                    if c.jmp { "jmp" } else { "call" },
                    match (c.dispatch, c.mem) {
                        (true, true) => "dispatch_mem",
                        (true, false) => "dispatch_reg",
                        (false, true) => "mem",
                        (false, false) => "reg",
                    },
                    reg_name(c.base),
                    (c.index != Register::None).then(|| reg_name(c.index)),
                    c.mem.then_some(c.scale),
                    c.mem.then_some(c.disp)
                ])?;
            }
            let mut s =
                tx.prepare("INSERT OR IGNORE INTO jump_tables VALUES (?1,?2,?3,?4,?5,?6,?7,?8)")?;
            for sw in &decoded.switches {
                s.execute(params![
                    sw.jmp,
                    sw.func,
                    sw.table,
                    sw.targets.len() as i64,
                    sw.entry_size,
                    sw.base.as_str(),
                    sw.bounded,
                    sw.index_table
                ])?;
            }
        }
        tx.commit()?;
        st.ms_insert = t.elapsed().as_secs_f64() * 1e3;
        Ok(())
    })?;
    Ok(st)
}

/// Lowercase register name (`rcx`, `rip`).
pub(crate) fn reg_name(r: Register) -> String {
    format!("{r:?}").to_ascii_lowercase()
}

fn decoded_merge(into: &mut Decoded, mut d: Decoded) {
    into.insns += d.insns;
    into.xrefs.append(&mut d.xrefs);
    into.consts.append(&mut d.consts);
    into.float_refs.append(&mut d.float_refs);
    into.installs.append(&mut d.installs);
    into.icalls.append(&mut d.icalls);
    into.switches.append(&mut d.switches);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatch_requires_a_live_slot_load() {
        let slot = |bytes: &[u8]| {
            let code: Vec<_> = Decoder::new(64, bytes, DecoderOptions::NONE)
                .into_iter()
                .collect();
            dispatch_load(&code, &mut InstructionInfoFactory::new())
                .map(Instruction::memory_displacement64)
        };
        assert_eq!(slot(&[0x48, 0x8b, 0x40, 0x20]), Some(0x20));
        // Copy the target from RDX. A later EAX write or a call kills it.
        assert_eq!(
            slot(&[0x48, 0x8b, 0x50, 0x20, 0x48, 0x89, 0xd0]),
            Some(0x20)
        );
        assert_eq!(slot(&[0x48, 0x8b, 0x40, 0x20, 0x31, 0xc0]), None);
        assert_eq!(slot(&[0x48, 0x8b, 0x40, 0x20, 0xff, 0xd1]), None);
    }
}
