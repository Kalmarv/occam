//! Function-bounded x64/x86 disassembly via `iced-x86`, annotated from the index: names (user
//! overlay > PDB > RTTI > exports/imports), strings, vtables, switch tables and cases, constants
//! read from the image (typed by the instruction: `f32`, `f64`, packed lanes) and user comments.

use std::collections::{BTreeMap, HashMap};

use anyhow::{Result, bail};
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Formatter, Instruction, IntelFormatter, MemorySize,
    OpKind, Register,
};
use serde::{Deserialize, Serialize};

use crate::db::BinDb;
use crate::index::is_float_element;
use crate::pe::PeBinary;
use crate::switch::{self, Base};

/// Instructions shown from an address outside any known function when no count or length is
/// given. Hitting it is reported as [`StopReason::Cap`].
pub const UNBOUNDED_CAP: usize = 256;

#[derive(Clone, Debug, Default)]
pub struct DisasmOptions {
    /// Decode exactly this many bytes from the start, ignoring function bounds.
    pub max_bytes: Option<usize>,
    /// Stop after this many instructions (also inside a function or byte range).
    pub max_instructions: Option<usize>,
    /// With `max_instructions` and no `max_bytes`: keep decoding past the function end.
    pub past_end: bool,
}

/// Why a listing ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    /// Reached the end of the function's contiguous code extent.
    FunctionEnd,
    /// Decoded every byte of the requested length.
    Length,
    /// Reached the requested instruction count.
    Count,
    /// `--around`: the context window after the site is complete.
    Window,
    /// Hit [`UNBOUNDED_CAP`] outside any known function, with no count or length given.
    Cap,
    /// The section's raw bytes ended before the requested range did.
    EndOfData,
}

impl StopReason {
    pub fn as_str(self) -> &'static str {
        match self {
            StopReason::FunctionEnd => "function_end",
            StopReason::Length => "length",
            StopReason::Count => "count",
            StopReason::Window => "window",
            StopReason::Cap => "cap",
            StopReason::EndOfData => "end_of_data",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DisasmInstruction {
    pub rva: u32,
    pub va: u64,
    pub bytes: String,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annotation: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DisasmResult {
    pub path: String,
    pub start_rva: u32,
    pub end_rva: u32,
    /// The range came from the index (function or chunk bounds).
    pub bounded_by_function: bool,
    /// End of the function's contiguous code extent holding the start, when known (also when
    /// the listing stopped before it or ran past it).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function_end_rva: Option<u32>,
    pub stop_reason: StopReason,
    /// The listing stopped before the end of the requested range (function, `--len` bytes) or
    /// at the safety cap: more code follows that is not shown.
    pub truncated: bool,
    pub symbol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// [`disassemble_around`], or [`disassemble`] from inside an instruction: the address asked
    /// for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site_rva: Option<u32>,
    /// The instruction holding the site (its start, unless the site is inside it).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site_insn_rva: Option<u32>,
    pub instructions: Vec<DisasmInstruction>,
}

/// Switch tables of one function: annotations for the jumps and their cases.
#[derive(Default)]
struct Switches {
    /// jmp RVA -> note.
    jumps: HashMap<u32, String>,
    /// case target -> (jmp RVA, entry indices).
    cases: HashMap<u32, Vec<(u32, Vec<u32>)>>,
    /// table RVA -> (entries, jmp RVA).
    tables: HashMap<u32, (u32, u32)>,
}

impl Switches {
    fn load(db: &BinDb, func: Option<u32>) -> Self {
        let mut sw = Switches::default();
        let Some(func) = func else { return sw };
        let Ok(mut st) = db.conn.prepare_cached(
            "SELECT jmp_rva, table_rva, entries, entry_size, base, bounded, index_table_rva FROM jump_tables WHERE func_rva=?1",
        ) else {
            return sw;
        };
        type Row = (u32, u32, u32, u8, String, bool, Option<u32>);
        let rows: Vec<Row> = st
            .query_map([func], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            })
            .map(|it| it.flatten().collect())
            .unwrap_or_default();
        for (jmp, table, n, size, base, bounded, index) in rows {
            let Some(base) = Base::parse(&base) else {
                continue;
            };
            let mut by_target: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
            for k in 0..n {
                if let Some(t) = switch::entry(&db.pe, table, size, base, k) {
                    by_target.entry(t).or_default().push(k);
                }
            }
            sw.jumps.insert(
                jmp,
                format!(
                    "switch: {n} entries{} ({} targets) at {}{}",
                    if bounded { "" } else { " (unbounded)" },
                    by_target.len(),
                    db.data_label(table),
                    index
                        .map(|i| format!(", byte index table {}", db.data_label(i)))
                        .unwrap_or_default()
                ),
            );
            sw.tables.insert(table, (n, jmp));
            for (t, ks) in by_target {
                sw.cases.entry(t).or_default().push((jmp, ks));
            }
        }
        sw
    }
}

/// The Intel syntax every `bin` listing uses: lowercase `0x` hex, `, ` between operands.
pub fn formatter() -> IntelFormatter {
    let mut formatter = IntelFormatter::new();
    formatter.options_mut().set_hex_prefix("0x");
    formatter.options_mut().set_hex_suffix("");
    formatter.options_mut().set_uppercase_hex(false);
    formatter.options_mut().set_branch_leading_zeros(false);
    formatter
        .options_mut()
        .set_space_after_operand_separator(true);
    formatter
}

/// Disassemble from `start_rva`. An address inside an instruction of a known function starts
/// at that instruction instead (`site_rva` is the address asked for, `site_insn_rva` the
/// instruction holding it), so a mid-instruction address never decodes garbage.
pub fn disassemble(db: &BinDb, start_rva: u32, opts: &DisasmOptions) -> Result<DisasmResult> {
    match instruction_containing(db, start_rva) {
        Some(at) if at != start_rva => {
            let mut r = disassemble_at(db, at, opts)?;
            r.site_rva = Some(start_rva);
            r.site_insn_rva = Some(at);
            Ok(r)
        }
        _ => disassemble_at(db, start_rva, opts),
    }
}

/// Starts of the instructions of the code range of a known function holding `rva`, decoded
/// from the range's start, and the index of the one holding `rva`.
fn range_instructions(db: &BinDb, rva: u32) -> Option<(Vec<u32>, usize)> {
    let func = db.function_containing(rva)?.rva;
    let (begin, end) = db
        .function_ranges(func)
        .into_iter()
        .find(|&(b, e)| rva >= b && rva < e)?;
    let pe = &db.pe;
    let bytes = pe.slice_at_rva(begin, (end - begin) as usize)?;
    let bitness = if pe.is_64 { 64 } else { 32 };
    let mut dec = Decoder::with_ip(bitness, bytes, db.va(begin), DecoderOptions::NONE);
    let mut starts = Vec::new();
    let mut ins = Instruction::default();
    while dec.can_decode() {
        dec.decode_out(&mut ins);
        let at = (ins.ip() - pe.image_base) as u32;
        starts.push(at);
        if rva < at + ins.len() as u32 {
            let i = starts.len() - 1;
            return Some((starts, i));
        }
    }
    None
}

fn instruction_containing(db: &BinDb, rva: u32) -> Option<u32> {
    range_instructions(db, rva).map(|(s, i)| s[i])
}

fn disassemble_at(db: &BinDb, start_rva: u32, opts: &DisasmOptions) -> Result<DisasmResult> {
    let pe = &db.pe;
    let func = db.function_containing(start_rva).map(|f| f.rva);
    let function_end = func.and_then(|f| contiguous_end(db, f, start_rva));
    // What the listing covers when nothing cuts it short.
    let (byte_len, extent) = match (opts.max_bytes, function_end) {
        (Some(n), _) => (n, Extent::Length),
        (None, Some(end)) if !opts.past_end => ((end - start_rva) as usize, Extent::Function),
        // x86 instructions are at most 15 bytes.
        (None, _) => (
            opts.max_instructions.unwrap_or(UNBOUNDED_CAP) * 15,
            Extent::Open,
        ),
    };
    let limit = match extent {
        Extent::Open => Some(opts.max_instructions.unwrap_or(UNBOUNDED_CAP)),
        _ => opts.max_instructions,
    };

    // Up to 14 bytes past the range, so the last instruction starting inside it decodes whole.
    let Some(bytes) = pe.slice_at_rva(start_rva, byte_len.saturating_add(14)) else {
        bail!(
            "RVA 0x{start_rva:x} does not map to raw bytes in {}",
            pe.path.display()
        );
    };

    let bitness = if pe.is_64 { 64 } else { 32 };
    let mut decoder = Decoder::with_ip(bitness, bytes, db.va(start_rva), DecoderOptions::NONE);
    let mut formatter = formatter();
    let switches = Switches::load(db, func);

    // User comments on instructions after the start (the start's own comment is the header).
    let in_range = bytes.len().min(byte_len);
    let end_bound = start_rva.saturating_add(bytes.len() as u32);
    let comments: HashMap<u32, String> = db
        .conn
        .prepare_cached(
            "SELECT rva, comment FROM user_symbols WHERE rva>?1 AND rva<?2 AND comment IS NOT NULL",
        )
        .and_then(|mut st| {
            st.query_map([start_rva, end_bound], |r| Ok((r.get(0)?, r.get(1)?)))
                .map(|it| it.flatten().collect())
        })
        .unwrap_or_default();

    let mut instructions = Vec::new();
    let mut text = String::new();
    let mut cur_off = 0usize;

    while cur_off < in_range && decoder.can_decode() && limit.is_none_or(|n| instructions.len() < n)
    {
        let instr = decoder.decode();
        let len = instr.len();
        let instr_va = instr.ip();
        let instr_rva = instr_va.saturating_sub(pe.image_base) as u32;
        let raw_slice = &bytes[cur_off..cur_off.saturating_add(len).min(bytes.len())];
        cur_off = cur_off.saturating_add(len);

        text.clear();
        formatter.format(&instr, &mut text);

        let mut notes = Vec::new();
        if let Some(cases) = switches.cases.get(&instr_rva) {
            for (jmp, ks) in cases {
                notes.push(format!("case {} of switch@0x{jmp:x}", ranges_text(ks)));
            }
        }
        notes.extend(annotate_instruction(db, &instr, func, &switches));
        if let Some(s) = switches.jumps.get(&instr_rva) {
            notes.push(s.clone());
        }
        if let Some(c) = comments.get(&instr_rva) {
            notes.push(format!("// {c}"));
        }

        instructions.push(DisasmInstruction {
            rva: instr_rva,
            va: instr_va,
            bytes: encode_hex_bytes(raw_slice),
            text: text.clone(),
            annotation: (!notes.is_empty()).then(|| notes.join(" ; ")),
        });
    }

    let stop_reason = if cur_off < in_range {
        // The instruction limit ended it with bytes left.
        match (extent, opts.max_instructions) {
            (Extent::Open, None) => StopReason::Cap,
            _ => StopReason::Count,
        }
    } else if bytes.len() < byte_len
        && !(extent == Extent::Open && limit.is_some_and(|n| instructions.len() >= n))
    {
        StopReason::EndOfData
    } else {
        match extent {
            Extent::Function => StopReason::FunctionEnd,
            Extent::Length => StopReason::Length,
            // Count * 15 bytes hold at least `count` instructions.
            Extent::Open if opts.max_instructions.is_some() => StopReason::Count,
            Extent::Open => StopReason::Cap,
        }
    };
    // A count in an open range is the range itself; anything else that stops early cuts it.
    let truncated = match stop_reason {
        StopReason::Cap | StopReason::EndOfData => true,
        StopReason::Count => extent != Extent::Open,
        _ => false,
    };
    let end_rva = start_rva.saturating_add(cur_off as u32);
    let user = db.user_symbol(func.unwrap_or(start_rva));
    Ok(DisasmResult {
        path: pe.path.display().to_string(),
        start_rva,
        end_rva,
        bounded_by_function: extent == Extent::Function,
        function_end_rva: function_end,
        stop_reason,
        truncated,
        symbol: Some(db.label(start_rva)),
        signature: user.as_ref().and_then(|u| u.signature.clone()),
        comment: user.and_then(|u| u.comment),
        site_rva: None,
        site_insn_rva: None,
        instructions,
    })
}

/// What a listing covers when no limit cuts it short.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Extent {
    /// The function's contiguous code extent from the start.
    Function,
    /// `max_bytes` from the start.
    Length,
    /// No known end: up to the instruction count, or [`UNBOUNDED_CAP`].
    Open,
}

/// End of the code of `func` holding `rva`: its range, extended through ranges of the same
/// function that follow without a gap (chained `.pdata` chunks).
fn contiguous_end(db: &BinDb, func: u32, rva: u32) -> Option<u32> {
    let ranges = db.function_ranges(func);
    let (_, mut end) = *ranges.iter().find(|&&(b, e)| rva >= b && rva < e)?;
    while let Some(&(_, e)) = ranges.iter().find(|&&(b, _)| b == end) {
        end = e;
    }
    Some(end)
}

impl DisasmResult {
    /// An `--around` window reaching its instruction count ended where it was asked to.
    fn close_window(&mut self) {
        if self.stop_reason == StopReason::Count {
            self.stop_reason = StopReason::Window;
            self.truncated = false;
        }
    }
}

/// `context` instructions before and after the instruction holding `site`, aligned by decoding
/// its code range from the start (so an address inside an instruction never starts a bogus
/// decode). Outside known code, decoding starts at `site`.
pub fn disassemble_around(db: &BinDb, site: u32, context: usize) -> Result<DisasmResult> {
    let Some((starts, i)) = range_instructions(db, site) else {
        let mut r = disassemble_at(
            db,
            site,
            &DisasmOptions {
                max_instructions: Some(context + 1),
                ..Default::default()
            },
        )?;
        r.close_window();
        r.site_rva = Some(site);
        r.site_insn_rva = Some(site);
        return Ok(r);
    };
    let first = i.saturating_sub(context);
    let mut r = disassemble_at(
        db,
        starts[first],
        &DisasmOptions {
            max_instructions: Some((i - first) + context + 1),
            ..Default::default()
        },
    )?;
    r.close_window();
    r.site_rva = Some(site);
    r.site_insn_rva = Some(starts[i]);
    Ok(r)
}

/// `0-3,7`.
fn ranges_text(ks: &[u32]) -> String {
    let mut parts = Vec::new();
    let mut i = 0;
    while i < ks.len() {
        let mut j = i;
        while j + 1 < ks.len() && ks[j + 1] == ks[j] + 1 {
            j += 1;
        }
        parts.push(if j > i {
            format!("{}-{}", ks[i], ks[j])
        } else {
            ks[i].to_string()
        });
        i = j + 1;
    }
    parts.join(",")
}

fn annotate_instruction(
    db: &BinDb,
    instr: &Instruction,
    func: Option<u32>,
    switches: &Switches,
) -> Vec<String> {
    let pe = &db.pe;
    let mut notes = Vec::new();
    for op in 0..instr.op_count() {
        match instr.op_kind(op) {
            OpKind::NearBranch64 | OpKind::NearBranch32 | OpKind::NearBranch16 => {
                let Some(t) = pe.ptr_to_rva(instr.near_branch_target()) else {
                    continue;
                };
                // Name calls and jumps that leave the function; local jumps are noise.
                let local = func.is_some() && db.function_containing(t).map(|f| f.rva) == func;
                if instr.flow_control() == FlowControl::Call || !local {
                    notes.push(describe_target(db, t, true));
                }
            }
            OpKind::Memory => {
                let target = if instr.is_ip_rel_memory_operand() {
                    Some(instr.ip_rel_memory_address())
                } else if !pe.is_64
                    && instr.memory_base() == Register::None
                    && instr.memory_index() == Register::None
                {
                    Some(instr.memory_displacement64())
                } else {
                    None
                };
                let Some(t) = target.and_then(|v| pe.ptr_to_rva(v)) else {
                    continue;
                };
                if let Some((n, jmp)) = switches.tables.get(&t) {
                    notes.push(format!("switch table ({n} entries, jmp@0x{jmp:x})"));
                    continue;
                }
                let lea = instr.mnemonic() == iced_x86::Mnemonic::Lea;
                match (!lea).then(|| typed_constant(db, instr, t)).flatten() {
                    Some(c) if c.float => notes.push(c.with_name(db, t)),
                    Some(c) => {
                        let d = describe_target(db, t, false);
                        if d.starts_with('"') || d.starts_with("L\"") || d.starts_with("[IAT]") {
                            notes.push(d);
                        } else {
                            notes.push(c.with_name(db, t));
                        }
                    }
                    None => notes.push(describe_target(db, t, false)),
                }
            }
            OpKind::Immediate64 | OpKind::Immediate32 => {
                if let Some(t) = pe.ptr_to_rva(instr.immediate(op))
                    && pe.section_for_rva(t).is_some()
                    && (!pe.is_64 || instr.op_kind(op) == OpKind::Immediate64)
                {
                    notes.push(describe_target(db, t, false));
                }
            }
            _ => {}
        }
    }
    notes
}

/// A constant read from the image, typed by the instruction's memory operand.
struct Typed {
    float: bool,
    /// From a writable section: the value the image starts with.
    initial: bool,
    text: String,
}

impl Typed {
    fn with_name(&self, db: &BinDb, rva: u32) -> String {
        let mut s = self.text.clone();
        if self.initial {
            s.push_str(" (initial)");
        }
        if let Some((n, _)) = db.name_at(rva) {
            s.push_str(&format!(" @ {n}"));
        }
        s
    }
}

fn lane_type(m: MemorySize) -> (&'static str, bool) {
    use iced_x86::MemorySize as M;
    match m {
        M::Float16 => ("f16", true),
        M::Float32 => ("f32", true),
        M::Float64 => ("f64", true),
        M::Int8 => ("i8", false),
        M::Int16 => ("i16", false),
        M::Int32 => ("i32", false),
        M::Int64 => ("i64", false),
        M::UInt8 => ("u8", false),
        M::UInt16 => ("u16", false),
        M::UInt32 => ("u32", false),
        M::UInt64 => ("u64", false),
        _ => ("", false),
    }
}

fn f16_to_f32(h: u16) -> f32 {
    let sign = ((h >> 15) as u32) << 31;
    let exp = ((h >> 10) & 0x1f) as i32;
    let man = (h & 0x3ff) as u32;
    let bits = match exp {
        0 if man == 0 => sign,
        0 => {
            // Subnormal: normalize.
            let mut e = -14;
            let mut m = man;
            while m & 0x400 == 0 {
                m <<= 1;
                e -= 1;
            }
            sign | (((e + 127) as u32) << 23) | ((m & 0x3ff) << 13)
        }
        0x1f => sign | 0x7f80_0000 | (man << 13),
        _ => sign | (((exp - 15 + 127) as u32) << 23) | (man << 13),
    };
    f32::from_bits(bits)
}

/// `0.9`, or `0.000694444 (1/1440)` when the reciprocal is a whole number.
fn float_text(v: f64, shortest: String) -> String {
    if v.is_finite() && v != 0.0 && v.abs() < 1.0 {
        let r = 1.0 / v;
        let n = r.round();
        if n.abs() >= 2.0 && n.abs() < 1e9 && ((r - n) / r).abs() < 1e-6 {
            return format!("{shortest} (1/{n})");
        }
    }
    shortest
}

fn typed_constant(db: &BinDb, instr: &Instruction, rva: u32) -> Option<Typed> {
    let pe = &db.pe;
    let ms = instr.memory_size();
    let size = ms.size();
    if size == 0 || size > 64 {
        return None;
    }
    let sec = pe.section_for_rva(rva)?;
    if PeBinary::is_exec(sec) {
        return None;
    }
    let writable = sec.characteristics & 0x8000_0000 != 0;
    let float = is_float_element(ms);
    if !float && writable {
        return None;
    }
    let bytes = pe.slice_at_rva(rva, size)?;
    if bytes.len() < size {
        return None;
    }
    let elem = ms.element_type();
    let (mut ty, _) = lane_type(elem);
    let mut esz = elem.size();
    if ty.is_empty() {
        // `movdqa`/`vmovdqu` and other untyped vectors read as u32 lanes; skip the rest.
        if size < 16 || !size.is_multiple_of(4) {
            return None;
        }
        ty = "u32";
        esz = 4;
    }
    let lanes: Vec<String> = bytes
        .chunks_exact(esz)
        .map(|c| match ty {
            "f16" => {
                let v = f16_to_f32(u16::from_le_bytes([c[0], c[1]]));
                float_text(v as f64, format!("{v}"))
            }
            "f32" => {
                let v = f32::from_le_bytes(c.try_into().unwrap());
                float_text(v as f64, format!("{v}"))
            }
            "f64" => {
                let v = f64::from_le_bytes(c.try_into().unwrap());
                float_text(v, format!("{v}"))
            }
            _ => {
                let mut u = 0u64;
                for (i, b) in c.iter().enumerate() {
                    u |= (*b as u64) << (8 * i);
                }
                let signed = ty.starts_with('i');
                let bits = esz * 8;
                let sv = if signed && bits < 64 {
                    ((u << (64 - bits)) as i64) >> (64 - bits)
                } else {
                    u as i64
                };
                if signed && sv < 0 {
                    format!("{sv}")
                } else if u < 10 {
                    format!("{u}")
                } else {
                    format!("0x{u:x}")
                }
            }
        })
        .collect();
    let text = if lanes.len() == 1 {
        format!("{ty} {}", lanes[0])
    } else if ty == "u8" && lanes.len() >= 8 {
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        format!("u8x{} {hex}", lanes.len())
    } else {
        format!("{ty}x{} [{}]", lanes.len(), lanes.join(", "))
    };
    Some(Typed {
        float,
        initial: writable,
        text,
    })
}

fn describe_target(db: &BinDb, rva: u32, is_branch: bool) -> String {
    if let Some(imp) = db.pe.iat_by_rva.get(&rva) {
        return format!("[IAT] {imp}");
    }
    if is_branch {
        return db.label(rva);
    }
    db.describe_rva(rva).unwrap_or_else(|| db.label(rva))
}

fn encode_hex_bytes(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 3);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn halves_and_reciprocals() {
        assert_eq!(f16_to_f32(0x3c00), 1.0);
        assert_eq!(f16_to_f32(0xc000), -2.0);
        assert_eq!(f16_to_f32(0x0001), 2f32.powi(-24));
        assert_eq!(
            float_text((1.0f32 / 1440.0) as f64, "x".into()),
            "x (1/1440)"
        );
        assert_eq!(float_text(0.9, "0.9".into()), "0.9");
        assert_eq!(ranges_text(&[0, 1, 2, 5, 7, 8]), "0-2,5,7-8");
    }
}
