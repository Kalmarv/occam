//! Field-access patterns across the binary (`occam bin field-scan`): every function that
//! accesses `[reg+disp]` for each of the given displacements through the same base register
//! value, with each access's width and kind, the mask an `and` applies to a loaded value, and
//! whether a loaded value is dereferenced. One displacement lists every access to it; `--reads`
//! or `--writes` keeps only the accesses that read or write it.

use std::collections::HashMap;

use anyhow::Result;
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Formatter, Instruction, InstructionInfoFactory,
    InstructionInfoOptions, Mnemonic, OpAccess, OpKind, Register,
};
use serde::{Deserialize, Serialize};

use crate::cfg::{Cfg, gpr};
use crate::db::BinDb;
use crate::pe::PeBinary;

/// Which accesses count.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessFilter {
    /// Loads, compares and read-modify-writes.
    Reads,
    /// Stores and read-modify-writes.
    Writes,
}

#[derive(Clone, Debug)]
pub struct FieldScanOptions {
    /// `(displacement, width in bytes)`: every one must be accessed through the same base.
    pub disps: Vec<(i64, Option<u32>)>,
    /// Only this base register (`rcx`).
    pub base: Option<Register>,
    /// Only these functions; every function when empty.
    pub funcs: Vec<u32>,
    /// Only accesses reading (or only writing) the field; `None`: every access, `lea` too.
    pub access: Option<AccessFilter>,
    /// Matches to return (all are counted).
    pub limit: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FieldAccess {
    pub rva: u32,
    pub va: u64,
    pub disp: i64,
    pub insn: String,
    /// Bytes accessed.
    pub width: u32,
    /// `read`, `write`, `read_write`, or `address` (`lea`, or a `prefetch`/`nop` that accesses
    /// nothing).
    pub access: String,
    /// The constant an `and` applies to the loaded value before anything else changes it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mask: Option<u64>,
    /// The loaded value is used as an address (dereferenced) before it changes.
    pub deref: bool,
    /// The other register of an indexed access (`rax` in `[rcx+rax+0xb0]`, `rax*8` scaled):
    /// an element of an array in the object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FieldMatch {
    pub func_rva: u32,
    pub func: String,
    /// The base register the accesses share.
    pub base: String,
    pub accesses: Vec<FieldAccess>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FieldScanReport {
    pub disps: Vec<i64>,
    /// The accesses kept: `reads` or `writes`; absent: every one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access: Option<AccessFilter>,
    /// Accesses listed over every match.
    pub accesses: usize,
    pub functions_scanned: usize,
    pub total: usize,
    /// `--limit` cut `matches` short of `total`.
    pub truncated: bool,
    pub matches: Vec<FieldMatch>,
}

impl BinDb {
    pub fn field_scan(&self, opts: &FieldScanOptions) -> Result<FieldScanReport> {
        let _snapshot = self.read_snapshot()?;
        // Every function's code ranges, from one query.
        let mut by_func: HashMap<u32, Vec<(u32, u32)>> = HashMap::new();
        {
            let mut st = self
                .conn
                .prepare("SELECT rva, end_rva, func_rva FROM ranges ORDER BY rva")?;
            let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            for row in rows {
                let (b, e, f): (u32, u32, u32) = row?;
                if opts.funcs.is_empty() || opts.funcs.contains(&f) {
                    by_func.entry(f).or_default().push((b, e));
                }
            }
        }
        let mut funcs: Vec<(u32, Vec<(u32, u32)>)> = by_func.into_iter().collect();
        funcs.sort_by_key(|f| f.0);
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .min(funcs.len().max(1));
        let chunk = funcs.len().div_ceil(threads).max(1);
        let pe = &self.pe;
        let mut found: Vec<(u32, Register, Vec<FieldAccess>)> = std::thread::scope(|s| {
            let handles: Vec<_> = funcs
                .chunks(chunk)
                .map(|part| s.spawn(move || scan_part(pe, part, opts)))
                .collect();
            handles
                .into_iter()
                .flat_map(|h| h.join().expect("field scan thread"))
                .collect()
        });
        found.sort_by_key(|m| (m.0, m.2.first().map(|a| a.rva)));
        let total = found.len();
        let accesses = found.iter().take(opts.limit).map(|m| m.2.len()).sum();
        let matches = found
            .into_iter()
            .take(opts.limit)
            .map(|(f, base, accesses)| FieldMatch {
                func_rva: f,
                func: self.func_label(f),
                base: format!("{base:?}").to_ascii_lowercase(),
                accesses,
            })
            .collect();
        Ok(FieldScanReport {
            disps: opts.disps.iter().map(|d| d.0).collect(),
            access: opts.access,
            accesses,
            functions_scanned: funcs.len(),
            truncated: total > opts.limit,
            total,
            matches,
        })
    }
}

const VOLATILE: [usize; 7] = [0, 1, 2, 8, 9, 10, 11];

fn scan_part(
    pe: &PeBinary,
    funcs: &[(u32, Vec<(u32, u32)>)],
    opts: &FieldScanOptions,
) -> Vec<(u32, Register, Vec<FieldAccess>)> {
    let mut info = InstructionInfoFactory::new();
    let mut fmt = crate::disasm::formatter();
    let mut out = Vec::new();
    let va = |rva: u32| pe.image_base + rva as u64;
    for (f, ranges) in funcs {
        let mut insns: Vec<Instruction> = Vec::new();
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
        if insns.is_empty() {
            continue;
        }
        // Each register's value as where it was set (an instruction, the entry, or a block
        // where paths disagree), followed along the function's branches.
        let cfg = Cfg::build(&insns, va(*f), &mut info);
        let set = |st: &mut [u32; 16], k: usize, ins: &Instruction| {
            let mut writes = cfg.regs[k].1;
            if matches!(
                ins.flow_control(),
                FlowControl::Call | FlowControl::IndirectCall
            ) {
                writes |= VOLATILE.iter().fold(0u16, |m, &r| m | 1 << r);
            }
            for (r, v) in st.iter_mut().enumerate() {
                if writes & (1 << r) != 0 {
                    *v = k as u32;
                }
            }
        };
        // A block's registers on entry: what every predecessor agrees on, else a value the
        // block defines (a phi). Recomputed from the predecessors' current outputs until
        // nothing changes.
        const ENTRY: u32 = u32::MAX - 16;
        let n = cfg.blocks.len();
        let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (b, s) in cfg.succ.iter().enumerate() {
            for &t in s {
                preds[t].push(b);
            }
        }
        let entry: [u32; 16] = std::array::from_fn(|r| ENTRY + r as u32);
        let mut outs: Vec<Option<[u32; 16]>> = vec![None; n];
        let input = |blk: usize, outs: &[Option<[u32; 16]>]| -> [u32; 16] {
            let mut sources: Vec<&[u32; 16]> = preds[blk]
                .iter()
                .filter_map(|&p| outs[p].as_ref())
                .collect();
            if blk == cfg.entry {
                sources.push(&entry);
            }
            std::array::from_fn(|r| match sources.split_first() {
                Some((first, rest)) if rest.iter().all(|s| s[r] == first[r]) => first[r],
                _ => 0x8000_0000 | (blk * 16 + r) as u32,
            })
        };
        for _ in 0..64 {
            let mut changed = false;
            for blk in 0..n {
                let mut st = input(blk, &outs);
                let (lo, hi) = cfg.blocks[blk];
                for (k, ins) in insns.iter().enumerate().take(hi).skip(lo) {
                    set(&mut st, k, ins);
                }
                if outs[blk] != Some(st) {
                    outs[blk] = Some(st);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        let states: Vec<[u32; 16]> = (0..n).map(|blk| input(blk, &outs)).collect();
        // Accesses by (base register, its value), with the index register of an indexed one.
        type Hit = (usize, usize, Option<Register>);
        let mut groups: HashMap<(usize, u32), Vec<Hit>> = HashMap::new();
        for (blk, mut st) in states.into_iter().enumerate() {
            let (lo, hi) = cfg.blocks[blk];
            for (i, ins) in insns.iter().enumerate().take(hi).skip(lo) {
                if (0..ins.op_count()).any(|n| ins.op_kind(n) == OpKind::Memory)
                    && let Some(b) = gpr(ins.memory_base()).filter(|&b| b != 4)
                {
                    let d = ins.memory_displacement64() as i64;
                    let width = ins.memory_size().size() as u32;
                    if let Some(k) = opts
                        .disps
                        .iter()
                        .position(|&(w, wd)| w == d && wd.is_none_or(|wd| wd == width))
                        && opts.access.is_none_or(|want| {
                            let a = access_kind(ins, &mut info);
                            match want {
                                AccessFilter::Reads => matches!(a, "read" | "read_write"),
                                AccessFilter::Writes => matches!(a, "write" | "read_write"),
                            }
                        })
                    {
                        // `[b+x+d]`: either register may hold the object; a scaled index can't.
                        let x = ins.memory_index();
                        let mut objects = vec![(b, (x != Register::None).then_some(x))];
                        if let Some(xn) = gpr(x)
                            && xn != 4
                            && ins.memory_index_scale() == 1
                        {
                            objects.push((xn, Some(ins.memory_base())));
                        }
                        for (r, other) in objects {
                            if opts.base.is_none_or(|o| gpr(o) == Some(r)) {
                                groups.entry((r, st[r])).or_default().push((k, i, other));
                            }
                        }
                    }
                }
                set(&mut st, i, ins);
            }
        }
        let mut keys: Vec<(usize, u32)> = groups.keys().copied().collect();
        keys.sort_unstable();
        for key in keys {
            let hits = &groups[&key];
            if !(0..opts.disps.len()).all(|k| hits.iter().any(|h| h.0 == k)) {
                continue;
            }
            let accesses = hits
                .iter()
                .map(|&(k, i, other)| {
                    let mut a = describe(&insns, i, opts.disps[k].0, &mut info, &mut fmt, pe);
                    a.index = other.map(|o| {
                        let name = format!("{:?}", o.full_register()).to_lowercase();
                        match insns[i].memory_index_scale() {
                            s if s > 1 && o == insns[i].memory_index() => format!("{name}*{s}"),
                            _ => name,
                        }
                    });
                    a
                })
                .collect();
            out.push((*f, gpr_register(key.0), accesses));
        }
    }
    out
}

/// A 64-bit general register by name (`rcx`, `r12`).
pub fn parse_gpr64(name: &str) -> Option<Register> {
    (0..16)
        .map(gpr_register)
        .find(|r| format!("{r:?}").eq_ignore_ascii_case(name))
}

fn gpr_register(n: usize) -> Register {
    const R: [Register; 16] = [
        Register::RAX,
        Register::RCX,
        Register::RDX,
        Register::RBX,
        Register::RSP,
        Register::RBP,
        Register::RSI,
        Register::RDI,
        Register::R8,
        Register::R9,
        Register::R10,
        Register::R11,
        Register::R12,
        Register::R13,
        Register::R14,
        Register::R15,
    ];
    R[n]
}

/// How an instruction uses its memory operand: `read`, `write`, `read_write`, or `address`
/// (`lea`, `prefetch`, `nop [..]`).
fn access_kind(ins: &Instruction, info: &mut InstructionInfoFactory) -> &'static str {
    if ins.mnemonic() == Mnemonic::Lea {
        return "address";
    }
    let n = (0..ins.op_count())
        .find(|&n| ins.op_kind(n) == OpKind::Memory)
        .unwrap_or(0);
    let a = info
        .info_options(
            ins,
            InstructionInfoOptions::NO_REGISTER_USAGE | InstructionInfoOptions::NO_MEMORY_USAGE,
        )
        .op_access(n);
    match a {
        OpAccess::Read | OpAccess::CondRead => "read",
        OpAccess::Write | OpAccess::CondWrite => "write",
        // `prefetch`, `nop [..]`: an address, no access.
        OpAccess::NoMemAccess => "address",
        _ => "read_write",
    }
}

fn describe(
    insns: &[Instruction],
    i: usize,
    disp: i64,
    info: &mut InstructionInfoFactory,
    fmt: &mut iced_x86::IntelFormatter,
    pe: &PeBinary,
) -> FieldAccess {
    let ins = &insns[i];
    let mut text = String::new();
    fmt.format(ins, &mut text);
    let n = (0..ins.op_count())
        .find(|&n| ins.op_kind(n) == OpKind::Memory)
        .unwrap_or(0);
    let access = access_kind(ins, info);
    // A load into a register: what happens to it next.
    let (mut mask, mut deref) = (None, false);
    let loads = access == "read"
        && n == 1
        && ins.op0_kind() == OpKind::Register
        && matches!(
            ins.mnemonic(),
            Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd
        );
    if loads && let Some(r) = gpr(ins.op0_register()) {
        for next in insns.iter().skip(i + 1).take(12) {
            let mem = (0..next.op_count()).any(|k| next.op_kind(k) == OpKind::Memory);
            if mem
                && next.mnemonic() != Mnemonic::Lea
                && (gpr(next.memory_base()) == Some(r) || gpr(next.memory_index()) == Some(r))
            {
                deref = true;
                break;
            }
            if next.mnemonic() == Mnemonic::And
                && next.op0_kind() == OpKind::Register
                && gpr(next.op0_register()) == Some(r)
                && mask.is_none()
                && matches!(
                    next.op1_kind(),
                    OpKind::Immediate8
                        | OpKind::Immediate16
                        | OpKind::Immediate32
                        | OpKind::Immediate8to16
                        | OpKind::Immediate8to32
                        | OpKind::Immediate8to64
                        | OpKind::Immediate32to64
                )
            {
                mask = Some(
                    next.immediate(1) & ((1u128 << (next.op0_register().size() * 8)) - 1) as u64,
                );
                continue;
            }
            let written = info
                .info_options(next, InstructionInfoOptions::NO_MEMORY_USAGE)
                .used_registers()
                .iter()
                .any(|u| {
                    gpr(u.register()) == Some(r)
                        && matches!(u.access(), OpAccess::Write | OpAccess::CondWrite)
                });
            if written || next.flow_control() != FlowControl::Next {
                break;
            }
        }
    }
    let rva = (ins.ip() - pe.image_base) as u32;
    FieldAccess {
        rva,
        va: ins.ip(),
        disp,
        insn: text,
        width: ins.memory_size().size() as u32,
        access: access.into(),
        mask,
        deref,
        index: None,
    }
}
