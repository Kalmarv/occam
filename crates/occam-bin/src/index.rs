//! The auto-indexer: functions (`.pdata`, leaf, thunks), cross-references, strings, immediates,
//! symbols and RTTI, written into the tables defined in [`crate::db`].

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::time::Instant;

use anyhow::Result;
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

use crate::db::{PRIO_EXPORT, PRIO_IMPORT, PRIO_PDB, PRIO_RTTI, PRIO_THUNK};
use crate::pe::PeBinary;
use crate::rtti::{self, Rtti};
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

#[derive(Default)]
struct Decoded {
    xrefs: Vec<Xref>,
    consts: Vec<Const>,
    insns: u64,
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
    while dec.can_decode() {
        dec.decode_out(&mut ins);
        if ins.is_invalid() {
            continue;
        }
        out.insns += 1;
        let rva = (ins.ip() - base) as u32;
        scan_insn(pe, &ins, rva, r, out);
    }
}

fn scan_insn(pe: &PeBinary, ins: &Instruction, rva: u32, r: Range, out: &mut Decoded) {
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
            ) {
                if let Some(t) = pe.ptr_to_rva(ins.near_branch_target()) {
                    if fc == FlowControl::Call {
                        push(out, t, XKind::Call);
                    } else if t < r.begin || t >= r.end {
                        push(out, t, XKind::Jmp);
                    }
                }
            }
        }
        _ => {}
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
            let kind = match fc {
                FlowControl::IndirectCall => XKind::ICall,
                FlowControl::IndirectBranch => XKind::IJmp,
                _ if ins.mnemonic() == Mnemonic::Lea => XKind::Lea,
                _ if op == 0
                    && !matches!(
                        ins.mnemonic(),
                        Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Push | Mnemonic::Bt
                    ) =>
                {
                    XKind::Write
                }
                _ => XKind::Read,
            };
            push(out, t, kind);
            continue;
        }
        let w = imm_width(k);
        if w == 0 {
            continue;
        }
        let v = ins.immediate(op);
        if w >= 4 {
            if let Some(t) = pe.ptr_to_rva(v) {
                if pe.section_for_rva(t).is_some() && (!pe.is_64 || w == 8) {
                    push(out, t, XKind::Imm);
                    continue;
                }
            }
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
    for mut p in parts {
        all.insns += p.insns;
        all.xrefs.append(&mut p.xrefs);
        all.consts.append(&mut p.consts);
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
                if let Some(t) = pe.ptr_to_rva(ins.near_branch_target()) {
                    if t > reach && t < start + len as u32 {
                        reach = t;
                    }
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
                    return None;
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
        b.chunks_exact(2).map(|c| c[0] as char).collect()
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
            if let Some((end, Some(t))) = leaf_bounds(pe, rva, f.end) {
                if end == f.end
                    || pe
                        .slice_at_rva(end, (f.end - end) as usize)
                        .is_some_and(|b| b.iter().all(|&x| x == 0xcc))
                {
                    f.kind = FKind::Thunk;
                    f.thunk_target = Some(t);
                }
            }
        }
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
        }
        let referenced: HashSet<u32> = decoded
            .xrefs
            .iter()
            .chain(ptrs.iter())
            .filter(|x| matches!(x.kind, XKind::Lea | XKind::Read | XKind::Ptr | XKind::Imm))
            .map(|x| x.to)
            .collect();
        let mut strings: BTreeMap<u32, (bool, u32)> = BTreeMap::new();
        for r in &runs {
            let long_enough = if r.nul { r.len >= 4 } else { r.len >= 8 };
            if long_enough || referenced.contains(&r.rva) {
                strings.insert(r.rva, (r.utf16, r.len));
            }
        }
        for &to in &referenced {
            if strings.contains_key(&to) {
                continue;
            }
            let i = runs.partition_point(|r| r.rva <= to);
            if i == 0 {
                continue;
            }
            let r = &runs[i - 1];
            let unit = if r.utf16 { 2 } else { 1 };
            let span = r.len * unit;
            if to < r.rva + span && (to - r.rva) % unit == 0 {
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
            let mut s = tx.prepare("INSERT INTO vtables VALUES (?1,?2,?3,?4,?5,?6)")?;
            let mut ss = tx.prepare("INSERT INTO vtable_slots VALUES (?1,?2,?3)")?;
            for vt in &rt.vtables {
                s.execute(params![
                    vt.rva,
                    vt.col_rva,
                    vt.td_rva,
                    vt.class,
                    vt.offset,
                    vt.slots.len() as i64
                ])?;
                for (i, f) in vt.slots.iter().enumerate() {
                    ss.execute(params![vt.rva, i as i64, f])?;
                }
            }
        }
        tx.commit()?;
        st.ms_insert = t.elapsed().as_secs_f64() * 1e3;
        Ok(())
    })?;
    Ok(st)
}

fn decoded_merge(into: &mut Decoded, mut d: Decoded) {
    into.insns += d.insns;
    into.xrefs.append(&mut d.xrefs);
    into.consts.append(&mut d.consts);
}
