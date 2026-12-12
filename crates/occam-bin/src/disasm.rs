//! Function-bounded x64/x86 disassembly via `iced-x86`, annotated from the index: names (user
//! overlay > PDB > RTTI > exports/imports), strings, vtables and user comments.

use std::collections::HashMap;

use anyhow::{Result, bail};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Formatter, IntelFormatter, OpKind, Register};
use serde::{Deserialize, Serialize};

use crate::db::BinDb;

#[derive(Clone, Debug)]
pub struct DisasmOptions {
    /// Override byte length instead of using the indexed function end.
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
    /// The range came from the index (function or chunk bounds).
    pub bounded_by_function: bool,
    pub symbol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    pub instructions: Vec<DisasmInstruction>,
}

pub fn disassemble(db: &BinDb, start_rva: u32, opts: &DisasmOptions) -> Result<DisasmResult> {
    let pe = &db.pe;
    let func = db.function_containing(start_rva).map(|f| f.rva);
    let range = db
        .function_ranges(func.unwrap_or(start_rva))
        .into_iter()
        .find(|&(b, e)| start_rva >= b && start_rva < e);
    let (byte_len, bounded) = if let Some(max_b) = opts.max_bytes {
        (max_b, false)
    } else if let Some((_, end)) = range {
        ((end - start_rva).clamp(1, 256 * 1024) as usize, true)
    } else {
        (256, false)
    };

    let Some(bytes) = pe.slice_at_rva(start_rva, byte_len) else {
        bail!(
            "RVA 0x{start_rva:x} does not map to raw bytes in {}",
            pe.path.display()
        );
    };

    let bitness = if pe.is_64 { 64 } else { 32 };
    let mut decoder = Decoder::with_ip(bitness, bytes, db.va(start_rva), DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    formatter.options_mut().set_hex_prefix("0x");
    formatter.options_mut().set_hex_suffix("");
    formatter.options_mut().set_uppercase_hex(false);
    formatter
        .options_mut()
        .set_space_after_operand_separator(true);

    // User comments on instructions after the start (the start's own comment is the header).
    let end_bound = start_rva.saturating_add(byte_len as u32);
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

    while decoder.can_decode() && instructions.len() < opts.max_instructions {
        let instr = decoder.decode();
        let len = instr.len();
        let instr_va = instr.ip();
        let instr_rva = instr_va.saturating_sub(pe.image_base) as u32;
        let raw_slice = &bytes[cur_off..cur_off.saturating_add(len).min(bytes.len())];
        cur_off = cur_off.saturating_add(len);

        text.clear();
        formatter.format(&instr, &mut text);

        let mut annotation = annotate_instruction(db, &instr, func);
        if let Some(c) = comments.get(&instr_rva) {
            annotation = Some(match annotation {
                Some(a) => format!("{a} // {c}"),
                None => format!("// {c}"),
            });
        }

        instructions.push(DisasmInstruction {
            rva: instr_rva,
            va: instr_va,
            bytes: encode_hex_bytes(raw_slice),
            text: text.clone(),
            annotation,
        });
    }

    let end_rva = start_rva.saturating_add(cur_off as u32);
    let user = db.user_symbol(func.unwrap_or(start_rva));
    Ok(DisasmResult {
        path: pe.path.display().to_string(),
        start_rva,
        end_rva,
        bounded_by_function: bounded,
        symbol: Some(db.label(start_rva)),
        signature: user.as_ref().and_then(|u| u.signature.clone()),
        comment: user.and_then(|u| u.comment),
        instructions,
    })
}

fn annotate_instruction(
    db: &BinDb,
    instr: &iced_x86::Instruction,
    func: Option<u32>,
) -> Option<String> {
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
                if let Some(t) = target.and_then(|v| pe.ptr_to_rva(v)) {
                    notes.push(describe_target(db, t, false));
                }
            }
            OpKind::Immediate64 | OpKind::Immediate32 => {
                if let Some(t) = pe.ptr_to_rva(instr.immediate(op)) {
                    if pe.section_for_rva(t).is_some()
                        && (!pe.is_64 || instr.op_kind(op) == OpKind::Immediate64)
                    {
                        notes.push(describe_target(db, t, false));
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
