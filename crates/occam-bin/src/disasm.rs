//! `.pdata`-bounded x64/x86 disassembly via `iced-x86` with symbol, import, and string annotations.

use anyhow::{Result, bail};
use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter, OpKind, Register};
use serde::{Deserialize, Serialize};

use crate::pe::PeBinary;
use crate::sym::SymbolIndex;

#[derive(Clone, Debug)]
pub struct DisasmOptions {
    /// Override byte length instead of using `.pdata` `RUNTIME_FUNCTION` end.
    pub max_bytes: Option<usize>,
    /// Maximum number of instructions to emit.
    pub max_instructions: usize,
}

impl Default for DisasmOptions {
    fn default() -> Self {
        Self {
            max_bytes: None,
            max_instructions: 512,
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
    pub bounded_by_pdata: bool,
    pub symbol: Option<String>,
    pub instructions: Vec<DisasmInstruction>,
}

pub fn disassemble(
    pe: &PeBinary,
    syms: &SymbolIndex,
    start_rva: u32,
    opts: &DisasmOptions,
) -> Result<DisasmResult> {
    let pdata_fn = pe.find_pdata(start_rva);
    let (decode_rva, byte_len, bounded_by_pdata) = if let Some(max_b) = opts.max_bytes {
        (start_rva, max_b, false)
    } else if let Some(rf) = pdata_fn {
        let begin = if start_rva == rf.begin_rva {
            rf.begin_rva
        } else {
            start_rva
        };
        let len = rf.end_rva.saturating_sub(begin) as usize;
        (begin, len.clamp(1, 64 * 1024), true)
    } else {
        (start_rva, 256, false)
    };

    let Some(bytes) = pe.slice_at_rva(decode_rva, byte_len) else {
        bail!("RVA 0x{decode_rva:x} does not map to raw bytes in {}", pe.path.display());
    };

    let bitness = if pe.is_64 { 64 } else { 32 };
    let start_va = pe.image_base.saturating_add(decode_rva as u64);
    let mut decoder = Decoder::with_ip(bitness, bytes, start_va, DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    formatter.options_mut().set_hex_prefix("0x");
    formatter.options_mut().set_hex_suffix("");
    formatter.options_mut().set_uppercase_hex(false);
    formatter.options_mut().set_space_after_operand_separator(true);

    let mut instructions = Vec::new();
    let mut text = String::new();
    let mut cur_off = 0usize;

    while decoder.can_decode() && instructions.len() < opts.max_instructions {
        let instr = decoder.decode();
        let len = instr.len();
        let instr_va = instr.ip();
        let instr_rva = instr_va.saturating_sub(pe.image_base) as u32;
        let raw_slice = &bytes[cur_off..cur_off.saturating_add(len).min(bytes.len())];
        cur_off = cur_off.saturating_add(len);

        text.clear();
        formatter.format(&instr, &mut text);

        let annotation = annotate_instruction(pe, syms, &instr);

        instructions.push(DisasmInstruction {
            rva: instr_rva,
            va: instr_va,
            bytes: encode_hex_bytes(raw_slice),
            text: text.clone(),
            annotation,
        });
    }

    let end_rva = decode_rva.saturating_add(cur_off as u32);
    let symbol = syms.resolve_rva(decode_rva, false).map(|s| {
        if s.offset == 0 {
            s.name
        } else {
            format!("{}+0x{:x}", s.name, s.offset)
        }
    });

    Ok(DisasmResult {
        path: pe.path.display().to_string(),
        start_rva: decode_rva,
        end_rva,
        bounded_by_pdata,
        symbol,
        instructions,
    })
}

fn annotate_instruction(
    pe: &PeBinary,
    syms: &SymbolIndex,
    instr: &iced_x86::Instruction,
) -> Option<String> {
    let mut notes = Vec::new();

    // 1. Direct near branch/call targets.
    for op in 0..instr.op_count() {
        match instr.op_kind(op) {
            OpKind::NearBranch64 | OpKind::NearBranch32 | OpKind::NearBranch16 => {
                let target_va = instr.near_branch_target();
                if let Some(target_rva) = va_to_rva(pe, target_va) {
                    if let Some(note) = describe_target(pe, syms, target_rva, true) {
                        notes.push(note);
                    }
                }
            }
            OpKind::Memory => {
                if instr.memory_base() == Register::RIP {
                    let target_va = instr.memory_displacement64();
                    if let Some(target_rva) = va_to_rva(pe, target_va) {
                        if let Some(note) = describe_target(pe, syms, target_rva, false) {
                            notes.push(note);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if notes.is_empty() {
        None
    } else {
        Some(notes.join(" ; "))
    }
}

fn describe_target(pe: &PeBinary, syms: &SymbolIndex, rva: u32, is_branch: bool) -> Option<String> {
    if let Some(imp) = pe.iat_by_rva.get(&rva) {
        return Some(format!("[IAT] {imp}"));
    }
    if let Some(s) = syms.resolve_rva(rva, false) {
        if is_branch || s.offset == 0 {
            let label = if s.offset == 0 {
                s.name
            } else {
                format!("{}+0x{:x}", s.name, s.offset)
            };
            return Some(label);
        }
    }
    if !is_branch {
        if let Some(lit) = pe.read_string_at_rva(rva, 64) {
            return Some(lit);
        }
    }
    None
}

fn va_to_rva(pe: &PeBinary, va: u64) -> Option<u32> {
    let rel = va.checked_sub(pe.image_base)?;
    if rel < pe.size_of_image as u64 {
        Some(rel as u32)
    } else {
        None
    }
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
