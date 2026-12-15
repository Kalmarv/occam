//! Switch jump tables: the `jmp` that dispatches through a table of case addresses, decoded
//! from the instructions just before it.
//!
//! Shapes recognized (`B` holds a `lea B, [rip+X]`, `I` is the case index):
//!
//! - MSVC, image-relative: `X` is the image base; `mov R32, [B+I*4+T]`, `add R, B`, `jmp R`
//!   (the load and the add may use two registers that both hold the image base). The table sits
//!   in `.text` after the function by default (`.rdata` with `/jumptablerdata`), and an entry
//!   is 0 for a case value the code handles before the jump.
//! - Table-relative (clang/GCC): `X` is the table; `movsxd R, [B+I*4]`, `add R, B`, `jmp R`.
//! - Absolute: `X` is the image base; `jmp [B+I*8+T]` with VAs in the table.
//! - A single image-relative entry: `mov R32, [rip+T]`, `add R, B`, `jmp R`.
//!
//! The entry count comes from the bounds check (`cmp I, n` then `ja`/`jae`/`jbe`/`jb`), seen
//! through register copies and an MSVC byte index table (`movzx I, byte [B+J+T2]`, count =
//! largest byte + 1), or from `movzx I, r8` (256) or `and I, 2^k-1` (2^k). Without one, entries
//! are read while they land in the jump's code range (`bounded = false`).
//!
//! The instructions before the jump are followed backwards along one path: across a `ret` or
//! `jmp` to the branch that enters the block.

use std::collections::HashMap;

use iced_x86::{Instruction, Mnemonic, OpKind, Register};

use crate::db::BinDb;
use crate::pe::PeBinary;

/// Instructions looked at before each indirect jump.
const HISTORY: usize = 32;
const MAX_ENTRIES: u32 = 4096;
const MAX_UNBOUNDED: u32 = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Base {
    /// Entries are RVAs.
    Image,
    /// Entries are signed offsets from the table.
    Table,
    /// Entries are absolute VAs.
    Absolute,
}

impl Base {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "image" => Some(Base::Image),
            "table" => Some(Base::Table),
            "absolute" => Some(Base::Absolute),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Base::Image => "image",
            Base::Table => "table",
            Base::Absolute => "absolute",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Switch {
    pub jmp: u32,
    pub func: u32,
    pub table: u32,
    pub entry_size: u8,
    pub base: Base,
    /// The entry count comes from a bounds check.
    pub bounded: bool,
    /// The bound is a compare or MSVC's index table, not a guess from a byte register or mask.
    pub exact: bool,
    /// MSVC's byte table mapping case values to entries, if any.
    pub index_table: Option<u32>,
    /// Case targets in entry order (`targets.len()` entries); `None` for a zero entry, a case
    /// value handled before the jump.
    pub targets: Vec<Option<u32>>,
}

fn full(r: Register) -> Register {
    r.full_register()
}

/// The instruction writes `reg` (or a part of it) as its destination.
fn writes(ins: &Instruction, reg: Register) -> bool {
    let reg = full(reg);
    if ins.op_count() > 0
        && ins.op0_kind() == OpKind::Register
        && full(ins.op0_register()) == reg
        && !matches!(
            ins.mnemonic(),
            Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Push | Mnemonic::Bt
        )
    {
        return true;
    }
    if ins.mnemonic() == Mnemonic::Xchg
        && ins.op_count() == 2
        && ins.op1_kind() == OpKind::Register
        && full(ins.op1_register()) == reg
    {
        return true;
    }
    matches!(
        ins.flow_control(),
        iced_x86::FlowControl::Call | iced_x86::FlowControl::IndirectCall
    ) && matches!(
        reg,
        Register::RAX
            | Register::RCX
            | Register::RDX
            | Register::R8
            | Register::R9
            | Register::R10
            | Register::R11
    )
}

/// One path of instructions leading to the jump, newest first.
struct Back<'a>(Vec<&'a Instruction>);

fn falls_through(i: &Instruction) -> bool {
    use iced_x86::FlowControl as F;
    !matches!(
        i.flow_control(),
        F::Return | F::UnconditionalBranch | F::IndirectBranch | F::Exception
    ) && i.mnemonic() != Mnemonic::Int3
}

/// Up to `HISTORY` instructions before `code[j]` on one path into it.
fn path(code: &[Instruction], j: usize) -> Back<'_> {
    let mut out = Vec::with_capacity(HISTORY);
    let mut entries: Option<HashMap<u64, usize>> = None;
    let mut k = j;
    while out.len() < HISTORY && k > 0 {
        let prev = &code[k - 1];
        if falls_through(prev) && prev.next_ip() == code[k].ip() {
            out.push(prev);
            k -= 1;
            continue;
        }
        let map = entries.get_or_insert_with(|| {
            let mut m = HashMap::new();
            for (i, x) in code.iter().enumerate() {
                if matches!(
                    x.flow_control(),
                    iced_x86::FlowControl::ConditionalBranch
                        | iced_x86::FlowControl::UnconditionalBranch
                ) && matches!(x.op0_kind(), OpKind::NearBranch64 | OpKind::NearBranch32)
                {
                    m.entry(x.near_branch_target()).or_insert(i);
                }
            }
            m
        });
        match map.get(&code[k].ip()) {
            Some(&b) if b != k => {
                out.push(&code[b]);
                k = b;
            }
            _ => break,
        }
    }
    Back(out)
}

impl<'a> Back<'a> {
    /// The newest instruction at index `>= from` that writes `reg`.
    fn writer(&self, reg: Register, from: usize) -> Option<(usize, &'a Instruction)> {
        self.0
            .iter()
            .enumerate()
            .skip(from)
            .find(|(_, i)| writes(i, reg))
            .map(|(k, i)| (k, *i))
    }

    /// `lea reg, [rip+X]` as the newest write of `reg` at or after `from`: X's RVA.
    fn lea_rva(&self, pe: &PeBinary, reg: Register, from: usize) -> Option<u32> {
        let (_, i) = self.writer(reg, from)?;
        (i.mnemonic() == Mnemonic::Lea && i.is_ip_rel_memory_operand())
            .then(|| pe.ptr_to_rva(i.ip_rel_memory_address()))
            .flatten()
    }

    /// The case count implied by a bounds check on `idx` older than `from`: `cmp idx, n`
    /// followed by an unsigned jump. Looks through an MSVC byte index table. The flag is false
    /// for a count guessed from a byte register or a mask.
    fn bound(&self, pe: &PeBinary, idx: Register, from: usize) -> Option<(u32, Option<u32>, bool)> {
        let idx = full(idx);
        for k in from..self.0.len() {
            let i = self.0[k];
            if i.mnemonic() == Mnemonic::Cmp
                && i.op0_kind() == OpKind::Register
                && full(i.op0_register()) == idx
                && matches!(
                    i.op1_kind(),
                    OpKind::Immediate8
                        | OpKind::Immediate8to32
                        | OpKind::Immediate8to64
                        | OpKind::Immediate32
                        | OpKind::Immediate32to64
                )
            {
                let n = i.immediate(1);
                let jcc = k.checked_sub(1).map(|j| self.0[j].mnemonic());
                let count = match jcc {
                    Some(Mnemonic::Ja | Mnemonic::Jbe) => n.checked_add(1)?,
                    Some(Mnemonic::Jae | Mnemonic::Jb) => n,
                    _ => return None,
                };
                return (count > 0 && count <= MAX_ENTRIES as u64).then_some((
                    count as u32,
                    None,
                    true,
                ));
            }
            if writes(i, idx) {
                // A byte index: at most 256 entries.
                if i.mnemonic() == Mnemonic::Movzx
                    && i.op1_kind() == OpKind::Register
                    && i.op1_register().size() == 1
                {
                    return Some((256, None, false));
                }
                // A copy (`movsxd rax, ecx`): bound the source instead.
                if matches!(
                    i.mnemonic(),
                    Mnemonic::Mov | Mnemonic::Movsxd | Mnemonic::Movzx
                ) && i.op1_kind() == OpKind::Register
                {
                    return self.bound(pe, i.op1_register(), k + 1);
                }
                // A mask: `and idx, 2^k-1`.
                if i.mnemonic() == Mnemonic::And
                    && i.op_count() == 2
                    && matches!(
                        i.op1_kind(),
                        OpKind::Immediate8to32 | OpKind::Immediate32 | OpKind::Immediate8to64
                    )
                {
                    let m = i.immediate(1).wrapping_add(1);
                    if m.is_power_of_two() && m <= MAX_ENTRIES as u64 {
                        return Some((m as u32, None, false));
                    }
                }
                // `movzx idx32, byte [B+J+T2]`: an MSVC index table.
                if i.mnemonic() == Mnemonic::Movzx
                    && i.op1_kind() == OpKind::Memory
                    && i.memory_size() == iced_x86::MemorySize::UInt8
                    && i.memory_index() != Register::None
                    && i.memory_index_scale() == 1
                    && self.lea_rva(pe, i.memory_base(), k + 1) == Some(0)
                {
                    let t2 = i.memory_displacement64() as u32;
                    let (n2, _, _) = self.bound(pe, i.memory_index(), k + 1)?;
                    let bytes = pe.slice_at_rva(t2, n2 as usize)?;
                    if bytes.len() != n2 as usize {
                        return None;
                    }
                    let count = *bytes.iter().max()? as u32 + 1;
                    return Some((count, Some(t2), true));
                }
                return None;
            }
        }
        None
    }
}

impl BinDb {
    /// Every jump table of `func`: the jump and its distinct case targets. An unbounded
    /// table's entries end before the next address code refers to (the next table).
    pub fn jump_tables_in(&self, func: u32) -> Vec<(u32, Vec<u32>)> {
        type Row = (u32, u32, u32, u8, String, bool);
        let rows: Vec<Row> = self
            .conn
            .prepare_cached(
                "SELECT jmp_rva, table_rva, entries, entry_size, base, bounded FROM jump_tables WHERE func_rva=?1 ORDER BY jmp_rva",
            )
            .and_then(|mut st| {
                st.query_map([func], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
                })
                .map(|it| it.flatten().collect())
            })
            .unwrap_or_default();
        let mut out = Vec::new();
        for (jmp, table, n, size, base, bounded) in rows {
            let Some(base) = Base::parse(&base) else {
                continue;
            };
            let mut n = n;
            if !bounded {
                let end = table.saturating_add(n * size as u32);
                let next: Option<u32> = self
                    .conn
                    .prepare_cached("SELECT min(to_rva) FROM xrefs WHERE to_rva>?1 AND to_rva<?2")
                    .and_then(|mut st| st.query_row([table, end], |r| r.get(0)))
                    .ok()
                    .flatten();
                if let Some(next) = next {
                    n = n.min((next - table) / size as u32);
                }
            }
            let mut targets: Vec<u32> = (0..n)
                .filter_map(|k| entry(&self.pe, table, size, base, k))
                .collect();
            targets.sort_unstable();
            targets.dedup();
            if !targets.is_empty() {
                out.push((jmp, targets));
            }
        }
        out
    }

    /// The case targets, in table order and without zero entries, of the switch jump at `jmp`,
    /// when the index knows its bound (an unbounded table may miss cases).
    pub fn switch_targets(&self, jmp: u32) -> Option<Vec<u32>> {
        let (table, n, size, base): (u32, u32, u8, String) = self
            .conn
            .prepare_cached(
                "SELECT table_rva, entries, entry_size, base FROM jump_tables WHERE jmp_rva=?1 AND bounded",
            )
            .ok()?
            .query_row([jmp], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .ok()?;
        let base = Base::parse(&base)?;
        Some(
            (0..n)
                .filter_map(|k| entry(&self.pe, table, size, base, k))
                .collect(),
        )
    }
}

/// Case target `k` of a table; `None` for a zero entry (see [`is_hole`]) or one outside the
/// image.
pub fn entry(pe: &PeBinary, table: u32, entry_size: u8, base: Base, k: u32) -> Option<u32> {
    let at = table.checked_add(k.checked_mul(entry_size as u32)?)?;
    match base {
        Base::Image => pe.read_u32(at).filter(|&t| t != 0),
        Base::Table => {
            let off = pe.read_u32(at).filter(|&o| o != 0)? as i32 as i64;
            u32::try_from(table as i64 + off).ok()
        }
        Base::Absolute => pe.ptr_to_rva(pe.read_u64(at)?),
    }
}

/// Entry `k` is all zero: MSVC leaves one for a case value the code handles before the jump.
fn is_hole(pe: &PeBinary, table: u32, entry_size: u8, k: u32) -> bool {
    table
        .checked_add(k * entry_size as u32)
        .and_then(|at| pe.slice_at_rva(at, entry_size as usize))
        .is_some_and(|b| b.len() == entry_size as usize && b.iter().all(|&x| x == 0))
}

/// The switch table dispatched by the indirect branch `code[j]`, where `code` is the decoded
/// code range `[begin, end)` holding it.
pub fn detect(
    pe: &PeBinary,
    code: &[Instruction],
    j: usize,
    func: u32,
    range: (u32, u32),
) -> Option<Switch> {
    let jmp = &code[j];
    let back = path(code, j);
    let jmp_rva = pe.ptr_to_rva(jmp.ip())?;
    // The base register is set before the instructions looked at; the table must prove it is
    // the image base.
    let mut inferred = false;
    let (table, entry_size, base, idx, from, single) = match jmp.op0_kind() {
        OpKind::Register if jmp.op0_register().size() == 8 => {
            let r = jmp.op0_register();
            let (ai, add) = back.writer(r, 0)?;
            if add.mnemonic() != Mnemonic::Add
                || add.op1_kind() != OpKind::Register
                || add.op1_register().size() != 8
            {
                return None;
            }
            let b = add.op1_register();
            let (li, ld) = back.writer(r, ai + 1)?;
            if !matches!(ld.mnemonic(), Mnemonic::Mov | Mnemonic::Movsxd)
                || ld.op1_kind() != OpKind::Memory
                || ld.memory_size().size() != 4
            {
                return None;
            }
            if ld.is_ip_rel_memory_operand() {
                // A one-entry table read directly.
                if back.lea_rva(pe, b, ai + 1) != Some(0) {
                    return None;
                }
                let t = pe.ptr_to_rva(ld.ip_rel_memory_address())?;
                (t, 4u8, Base::Image, Register::None, li + 1, true)
            } else {
                // The load may use another register holding the image base.
                let same = full(ld.memory_base()) == full(b);
                if ld.memory_index() == Register::None
                    || ld.memory_index_scale() != 4
                    || (!same && back.lea_rva(pe, ld.memory_base(), li + 1) != Some(0))
                {
                    return None;
                }
                let x = match back.lea_rva(pe, b, ai + 1) {
                    Some(x) => x,
                    None if same && back.writer(b, ai + 1).is_none() => {
                        inferred = true;
                        0
                    }
                    None => return None,
                };
                let disp = ld.memory_displacement64() as i64;
                let (t, base) = if x == 0 {
                    (u32::try_from(disp).ok()?, Base::Image)
                } else if disp == 0 && same {
                    (x, Base::Table)
                } else {
                    return None;
                };
                (t, 4, base, ld.memory_index(), li + 1, false)
            }
        }
        OpKind::Memory
            if jmp.memory_index() != Register::None
                && jmp.memory_index_scale() == 8
                && !jmp.is_ip_rel_memory_operand()
                && jmp.memory_base() != Register::None =>
        {
            if back.lea_rva(pe, jmp.memory_base(), 0) != Some(0) {
                return None;
            }
            let t = u32::try_from(jmp.memory_displacement64() as i64).ok()?;
            (t, 8, Base::Absolute, jmp.memory_index(), 0, false)
        }
        _ => return None,
    };
    let (count, index_table, bounded, exact) = if single {
        (1, None, true, true)
    } else {
        match back.bound(pe, idx, from) {
            Some((n, t2, exact)) => (n, t2, true, exact),
            None => (MAX_UNBOUNDED, None, false, false),
        }
    };
    if inferred && !exact {
        return None;
    }
    let jmp_section = pe.section_for_rva(jmp_rva).map(|s| s.virtual_address);
    let mut targets = Vec::new();
    for k in 0..count {
        match entry(pe, table, entry_size, base, k) {
            Some(t)
                if pe.is_exec_rva(t)
                    && (bounded || (t >= range.0 && t < range.1))
                    && (!inferred
                        || pe.section_for_rva(t).map(|s| s.virtual_address) == jmp_section) =>
            {
                targets.push(Some(t))
            }
            None if bounded && is_hole(pe, table, entry_size, k) => targets.push(None),
            _ if bounded => return None,
            _ => break,
        }
    }
    // Mostly zeros is not a table.
    let cases = targets.iter().flatten().count();
    if cases == 0 || cases <= targets.len() - cases {
        return None;
    }
    Some(Switch {
        jmp: jmp_rva,
        func,
        table,
        entry_size,
        base,
        bounded,
        exact,
        index_table,
        targets,
    })
}
