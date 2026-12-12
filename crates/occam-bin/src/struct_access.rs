//! Struct-layout recovery: follow a pointer register through a function (and the callees it is
//! passed to) and record every `[base+off]` access with width, int/float, load/store, compared or
//! stored constants, nested pointer loads and virtual calls.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use anyhow::{Result, bail};
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Formatter, Instruction, InstructionInfoFactory,
    IntelFormatter, Mnemonic, OpAccess, OpKind, Register,
};
use serde::{Deserialize, Serialize};

use crate::db::BinDb;

#[derive(Clone, Debug)]
pub struct StructAccessOptions {
    /// Register holding the struct pointer on entry (`rcx` = `this`/first argument).
    pub reg: String,
    /// How many call levels to follow when the pointer is passed as an argument.
    pub depth: u32,
    /// How many levels of loaded pointer fields to follow (`[[rcx+0x40]+0x10]`).
    pub deref: u32,
    /// Maximum individual accesses to return (the per-field summary is always complete).
    pub max_accesses: usize,
    pub max_functions: usize,
}

impl Default for StructAccessOptions {
    fn default() -> Self {
        Self {
            reg: "rcx".into(),
            depth: 1,
            deref: 1,
            max_accesses: 200,
            max_functions: 64,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Access {
    pub rva: u32,
    pub func: String,
    /// `+0x10` on the root pointer, `[+0x40]+0x10` through a loaded pointer field.
    pub field: String,
    pub offset: i64,
    pub width: u32,
    /// load | store | rmw | addr | vcall
    pub access: String,
    /// int | float | vec
    pub ty: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vcall_slot: Option<u32>,
    pub insn: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FieldSummary {
    pub field: String,
    pub offset: i64,
    pub widths: Vec<u32>,
    pub access: Vec<String>,
    pub ty: Vec<String>,
    pub count: u32,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<i64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub vcall_slots: Vec<u32>,
    pub first_rva: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StructAccess {
    pub root: String,
    pub reg: String,
    pub functions: Vec<String>,
    pub fields: Vec<FieldSummary>,
    pub accesses: Vec<Access>,
    pub total_accesses: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Alias {
    /// Offsets of pointer fields loaded on the way here (empty = the root pointer).
    path: Vec<i64>,
    bias: i64,
}

fn path_label(path: &[i64]) -> String {
    path.iter()
        .map(|o| format!("[{}]", signed_hex(*o)))
        .collect()
}

fn signed_hex(v: i64) -> String {
    if v < 0 {
        format!("-0x{:x}", -v)
    } else {
        format!("+0x{v:x}")
    }
}

pub fn parse_gpr(name: &str) -> Result<Register> {
    Ok(match name.to_ascii_lowercase().as_str() {
        "rax" => Register::RAX,
        "rbx" => Register::RBX,
        "rcx" => Register::RCX,
        "rdx" => Register::RDX,
        "rsi" => Register::RSI,
        "rdi" => Register::RDI,
        "rbp" => Register::RBP,
        "rsp" => Register::RSP,
        "r8" => Register::R8,
        "r9" => Register::R9,
        "r10" => Register::R10,
        "r11" => Register::R11,
        "r12" => Register::R12,
        "r13" => Register::R13,
        "r14" => Register::R14,
        "r15" => Register::R15,
        other => bail!("unknown 64-bit register '{other}'"),
    })
}

const VOLATILE: [Register; 7] = [
    Register::RAX,
    Register::RCX,
    Register::RDX,
    Register::R8,
    Register::R9,
    Register::R10,
    Register::R11,
];
const ARG_REGS: [Register; 4] = [Register::RCX, Register::RDX, Register::R8, Register::R9];

fn mem_type(ins: &Instruction) -> &'static str {
    let name = format!("{:?}", ins.memory_size());
    if name.starts_with("Packed") || name.starts_with("Broadcast") {
        "vec"
    } else if name.contains("Float") {
        "float"
    } else {
        "int"
    }
}

struct Walker<'a> {
    db: &'a BinDb,
    opts: &'a StructAccessOptions,
    factory: InstructionInfoFactory,
    fmt: IntelFormatter,
    visited: HashSet<(u32, Register, Alias)>,
    functions: Vec<String>,
    accesses: Vec<Access>,
}

impl BinDb {
    pub fn struct_access(&self, func: u32, opts: &StructAccessOptions) -> Result<StructAccess> {
        let reg = parse_gpr(&opts.reg)?;
        if !self.pe.is_64 {
            bail!("struct-access supports x64 binaries only");
        }
        let entry = self
            .function_containing(func)
            .map(|f| f.rva)
            .unwrap_or(func);
        let mut fmt = IntelFormatter::new();
        fmt.options_mut().set_hex_prefix("0x");
        fmt.options_mut().set_hex_suffix("");
        fmt.options_mut().set_space_after_operand_separator(true);
        let mut w = Walker {
            db: self,
            opts,
            factory: InstructionInfoFactory::new(),
            fmt,
            visited: HashSet::new(),
            functions: Vec::new(),
            accesses: Vec::new(),
        };
        w.walk(
            entry,
            reg,
            Alias {
                path: Vec::new(),
                bias: 0,
            },
            0,
        );

        let mut fields: BTreeMap<
            (Vec<i64>, i64),
            (
                BTreeSet<u32>,
                BTreeSet<String>,
                BTreeSet<String>,
                u32,
                BTreeSet<i64>,
                BTreeSet<u32>,
                u32,
            ),
        > = BTreeMap::new();
        for a in &w.accesses {
            let path = parse_path(&a.field);
            let e = fields.entry((path, a.offset)).or_insert_with(|| {
                (
                    BTreeSet::new(),
                    BTreeSet::new(),
                    BTreeSet::new(),
                    0,
                    BTreeSet::new(),
                    BTreeSet::new(),
                    a.rva,
                )
            });
            if a.access != "vcall" && a.access != "addr" {
                e.0.insert(a.width);
            }
            e.1.insert(a.access.clone());
            e.2.insert(a.ty.clone());
            e.3 += 1;
            if let Some(v) = a.value {
                if e.4.len() < 8 {
                    e.4.insert(v);
                }
            }
            if let Some(s) = a.vcall_slot {
                e.5.insert(s);
            }
            e.6 = e.6.min(a.rva);
        }
        let fields = fields
            .into_iter()
            .map(
                |((path, off), (wd, ac, ty, n, vals, slots, first))| FieldSummary {
                    field: format!("{}{}", path_label(&path), signed_hex(off)),
                    offset: off,
                    widths: wd.into_iter().collect(),
                    access: ac.into_iter().collect(),
                    ty: ty.into_iter().collect(),
                    count: n,
                    values: vals.into_iter().collect(),
                    vcall_slots: slots.into_iter().collect(),
                    first_rva: first,
                },
            )
            .collect();
        let total = w.accesses.len();
        let mut accesses = w.accesses;
        accesses.truncate(opts.max_accesses);
        Ok(StructAccess {
            root: self.func_label(entry),
            reg: opts.reg.to_ascii_lowercase(),
            functions: w.functions,
            fields,
            accesses,
            total_accesses: total,
        })
    }
}

/// Inverse of the `[+0x40][+0x8]` prefix in a field label.
fn parse_path(field: &str) -> Vec<i64> {
    let mut out = Vec::new();
    let mut rest = field;
    while let Some(r) = rest.strip_prefix('[') {
        let Some(end) = r.find(']') else { break };
        let t = &r[..end];
        let v = if let Some(h) = t.strip_prefix("+0x") {
            i64::from_str_radix(h, 16).unwrap_or(0)
        } else if let Some(h) = t.strip_prefix("-0x") {
            -i64::from_str_radix(h, 16).unwrap_or(0)
        } else {
            0
        };
        out.push(v);
        rest = &r[end + 1..];
    }
    out
}

impl Walker<'_> {
    fn walk(&mut self, func: u32, reg: Register, alias: Alias, level: u32) {
        if self.functions.len() >= self.opts.max_functions
            || !self.visited.insert((func, reg, alias.clone()))
        {
            return;
        }
        let fname = self.db.func_label(func);
        if !self.functions.contains(&fname) {
            self.functions.push(fname.clone());
        }
        let mut ranges = self.db.function_ranges(func);
        if ranges.is_empty() {
            ranges.push((func, func + 0x400));
        }
        let mut calls: Vec<(u32, Register, Alias)> = Vec::new();
        for (begin, end) in ranges {
            let mut aliases: HashMap<Register, Alias> = HashMap::new();
            // Spilled copies in stack slots (`mov [rsp+0x20], rcx` ... `mov rax, [rsp+0x20]`).
            let mut slots: HashMap<(Register, i64), Alias> = HashMap::new();
            if begin == func {
                aliases.insert(reg, alias.clone());
            } else {
                continue;
            }
            let Some(bytes) = self.db.pe.slice_at_rva(begin, (end - begin) as usize) else {
                continue;
            };
            let base = self.db.pe.image_base;
            let mut dec = Decoder::with_ip(64, bytes, base + begin as u64, DecoderOptions::NONE);
            let mut ins = Instruction::default();
            while dec.can_decode() {
                dec.decode_out(&mut ins);
                if ins.is_invalid() {
                    continue;
                }
                let rva = (ins.ip() - base) as u32;
                self.step(
                    &ins,
                    rva,
                    &fname,
                    &mut aliases,
                    &mut slots,
                    &mut calls,
                    level,
                );
            }
        }
        if level < self.opts.depth {
            for (target, r, a) in calls {
                self.walk(target, r, a, level + 1);
            }
        }
    }

    fn record(
        &mut self,
        ins: &Instruction,
        rva: u32,
        fname: &str,
        a: &Alias,
        off: i64,
        access: &str,
        value: Option<i64>,
        vcall_slot: Option<u32>,
    ) {
        let mut text = String::new();
        self.fmt.format(ins, &mut text);
        let (field_path, ty, width) = if access == "vcall" {
            (a.path[..a.path.len() - 1].to_vec(), "int", 8)
        } else {
            (
                a.path.clone(),
                mem_type(ins),
                ins.memory_size().size() as u32,
            )
        };
        self.accesses.push(Access {
            rva,
            func: format!(
                "{fname}+0x{:x}",
                rva.saturating_sub(
                    self.db
                        .function_containing(rva)
                        .map(|f| f.rva)
                        .unwrap_or(rva)
                )
            ),
            field: format!(
                "{}{}",
                path_label(&field_path),
                signed_hex(if access == "vcall" { 0 } else { off })
            ),
            offset: if access == "vcall" { 0 } else { off },
            width,
            access: access.to_string(),
            ty: ty.to_string(),
            value,
            vcall_slot,
            insn: text,
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn step(
        &mut self,
        ins: &Instruction,
        rva: u32,
        fname: &str,
        aliases: &mut HashMap<Register, Alias>,
        slots: &mut HashMap<(Register, i64), Alias>,
        calls: &mut Vec<(u32, Register, Alias)>,
        level: u32,
    ) {
        let fc = ins.flow_control();
        // 1. Memory operand through a tracked register.
        let mut loaded: Option<(Register, Alias)> = None;
        let mem_base = ins.memory_base().full_register();
        let has_mem = (0..ins.op_count()).any(|i| ins.op_kind(i) == OpKind::Memory);
        if has_mem
            && ins.memory_index() == Register::None
            && matches!(mem_base, Register::RSP | Register::RBP)
            && !aliases.contains_key(&mem_base)
        {
            let key = (mem_base, ins.memory_displacement64() as i64);
            let is_mov = ins.mnemonic() == Mnemonic::Mov && ins.op_count() == 2;
            if is_mov && ins.op0_kind() == OpKind::Memory && ins.op1_kind() == OpKind::Register {
                match aliases
                    .get(&ins.op1_register())
                    .filter(|_| ins.op1_register().size() == 8)
                {
                    Some(a) => {
                        slots.insert(key, a.clone());
                    }
                    None => {
                        slots.remove(&key);
                    }
                }
            } else if ins.op_count() > 0 && ins.op0_kind() == OpKind::Memory {
                slots.remove(&key);
            } else if is_mov && ins.op0_kind() == OpKind::Register && ins.op0_register().size() == 8
            {
                if let Some(a) = slots.get(&key) {
                    loaded = Some((ins.op0_register(), a.clone()));
                }
            }
        } else if has_mem && ins.memory_index() == Register::None {
            if let Some(a) = aliases.get(&mem_base).cloned() {
                let off = a.bias + ins.memory_displacement64() as i64;
                let imm = (0..ins.op_count()).find_map(|i| match ins.op_kind(i) {
                    OpKind::Immediate8
                    | OpKind::Immediate16
                    | OpKind::Immediate32
                    | OpKind::Immediate64
                    | OpKind::Immediate8to16
                    | OpKind::Immediate8to32
                    | OpKind::Immediate8to64
                    | OpKind::Immediate32to64 => Some(ins.immediate(i) as i64),
                    _ => None,
                });
                if fc == FlowControl::IndirectCall
                    && !a.path.is_empty()
                    && *a.path.last().unwrap() == 0
                {
                    // call [vptr+slot*8] where vptr = [obj+0]
                    let slot = (off / 8) as u32;
                    let parent = Alias {
                        path: a.path.clone(),
                        bias: 0,
                    };
                    self.record(ins, rva, fname, &parent, off, "vcall", None, Some(slot));
                } else if ins.mnemonic() == Mnemonic::Lea {
                    self.record(ins, rva, fname, &a, off, "addr", None, None);
                    loaded = Some((
                        ins.op0_register().full_register(),
                        Alias {
                            path: a.path.clone(),
                            bias: off,
                        },
                    ));
                } else {
                    let info = self.factory.info(ins);
                    let acc = info
                        .used_memory()
                        .first()
                        .map(|m| m.access())
                        .unwrap_or(OpAccess::Read);
                    let kind = match acc {
                        OpAccess::Write | OpAccess::CondWrite => "store",
                        OpAccess::ReadWrite | OpAccess::ReadCondWrite => "rmw",
                        _ => "load",
                    };
                    self.record(ins, rva, fname, &a, off, kind, imm, None);
                    if kind == "load"
                        && ins.mnemonic() == Mnemonic::Mov
                        && ins.op0_kind() == OpKind::Register
                        && ins.op0_register().size() == 8
                        && (a.path.len() as u32) < self.opts.deref
                    {
                        let mut p = a.path.clone();
                        p.push(off);
                        loaded = Some((ins.op0_register(), Alias { path: p, bias: 0 }));
                    }
                }
            }
        }
        // 2. Register copies and kills.
        if fc == FlowControl::Call || fc == FlowControl::IndirectCall {
            if fc == FlowControl::Call && level < self.opts.depth {
                if let Some(t) = self.db.pe.ptr_to_rva(ins.near_branch_target()) {
                    let t = self.db.thunk_final(t);
                    if self.db.function_at(t).is_some() {
                        for r in ARG_REGS {
                            if let Some(a) = aliases.get(&r) {
                                if a.bias == 0 {
                                    calls.push((t, r, a.clone()));
                                }
                            }
                        }
                    }
                }
            }
            for r in VOLATILE {
                aliases.remove(&r);
            }
            return;
        }
        let copy = if ins.mnemonic() == Mnemonic::Mov
            && ins.op_count() == 2
            && ins.op0_kind() == OpKind::Register
            && ins.op1_kind() == OpKind::Register
            && ins.op0_register().size() == 8
        {
            aliases
                .get(&ins.op1_register())
                .cloned()
                .map(|a| (ins.op0_register(), a))
        } else {
            None
        };
        let info = self.factory.info(ins);
        for u in info.used_registers() {
            if matches!(
                u.access(),
                OpAccess::Write
                    | OpAccess::ReadWrite
                    | OpAccess::CondWrite
                    | OpAccess::ReadCondWrite
            ) {
                aliases.remove(&u.register().full_register());
            }
        }
        if let Some((r, a)) = copy.or(loaded) {
            aliases.insert(r.full_register(), a);
        }
    }
}
