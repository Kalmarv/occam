//! Struct-layout recovery: follow a pointer register through a function's control flow (and
//! the callees it is passed to) and record every `[base+off]` access with width, int/float, load/store, compared or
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
    pub va: u64,
    /// `name+0xoff` of the instruction.
    pub func: String,
    /// Enclosing function name and RVA.
    pub func_name: String,
    pub func_rva: u32,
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

/// A place where the tracked pointer leaves the analysis, so accesses through it there are not
/// in the report.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Escape {
    pub rva: u32,
    pub va: u64,
    pub func: String,
    /// `call_not_followed` (depth limit or non-function target), `indirect_call`, `tail_jump`
    /// (including a thunk into an import or a non-function),
    /// `stored` (pointer written to non-stack memory), `indexed_access` (`[ptr+idx*s+d]`),
    /// `function_limit` (the walk stopped at `max_functions`), `deref_limit` (a pointer loaded
    /// past `--deref` levels is dereferenced), `mid_function_entry` / `chunk_not_walked` (a
    /// branch with the pointer live goes to code before the walk's start, or to another chunk),
    /// `indirect_jump` (a switch jump ends the function's code while the pointer is live).
    pub kind: String,
    /// Register holding the pointer, and the tracked field path (`+0x0`, `[+0x40]+0x8`).
    pub reg: String,
    pub field: String,
    pub insn: String,
    /// Where a call or jump goes, when it names a function or import slot.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_rva: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StructAccess {
    pub root: String,
    pub root_rva: u32,
    pub reg: String,
    pub depth: u32,
    pub deref: u32,
    pub functions: Vec<String>,
    pub fields: Vec<FieldSummary>,
    pub accesses: Vec<Access>,
    pub total_accesses: usize,
    pub escapes: Vec<Escape>,
    /// No escapes: every access through the pointer in the walked functions is listed in
    /// `fields` (and in `accesses` when `accesses.len() == total_accesses`).
    pub complete: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Alias {
    /// Offsets of pointer fields loaded on the way here (empty = the root pointer).
    path: Vec<i64>,
    bias: i64,
}

impl Alias {
    /// The root pointer, `bias` bytes into the object (a secondary-base `this`).
    pub(crate) fn root(bias: i64) -> Self {
        Self {
            path: Vec::new(),
            bias,
        }
    }
}

fn path_label(path: &[i64]) -> String {
    path.iter()
        .map(|o| format!("[{}]", signed_hex(*o)))
        .collect()
}

fn alias_label(a: &Alias) -> String {
    format!("{}{}", path_label(&a.path), signed_hex(a.bias))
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

fn is_cmov(m: Mnemonic) -> bool {
    use Mnemonic::*;
    matches!(
        m,
        Cmovo
            | Cmovno
            | Cmovb
            | Cmovae
            | Cmove
            | Cmovne
            | Cmovbe
            | Cmova
            | Cmovs
            | Cmovns
            | Cmovp
            | Cmovnp
            | Cmovl
            | Cmovge
            | Cmovle
            | Cmovg
    )
}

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

/// Pointer copies in registers, and spilled copies in stack slots
/// (`mov [rsp+0x20], rcx` ... `mov rax, [rsp+0x20]`).
type State = (HashMap<Register, Alias>, HashMap<(Register, i64), Alias>);

pub(crate) struct Walker<'a> {
    db: &'a BinDb,
    opts: &'a StructAccessOptions,
    /// Layout of a global: `mov r64, [rip+global]` loads the root pointer.
    global: Option<u64>,
    factory: InstructionInfoFactory,
    fmt: IntelFormatter,
    visited: HashSet<(u32, Option<Register>, Alias)>,
    pub(crate) functions: Vec<String>,
    pub(crate) accesses: Vec<Access>,
    pub(crate) escapes: Vec<Escape>,
    /// A block revisited with a larger state reports each access and escape once.
    seen: HashSet<(u32, String, String, String)>,
}

impl<'a> Walker<'a> {
    pub(crate) fn new(db: &'a BinDb, opts: &'a StructAccessOptions, global: Option<u64>) -> Self {
        let mut fmt = IntelFormatter::new();
        fmt.options_mut().set_hex_prefix("0x");
        fmt.options_mut().set_hex_suffix("");
        fmt.options_mut().set_space_after_operand_separator(true);
        Self {
            db,
            opts,
            global,
            factory: InstructionInfoFactory::new(),
            fmt,
            visited: HashSet::new(),
            functions: Vec::new(),
            accesses: Vec::new(),
            escapes: Vec::new(),
            seen: HashSet::new(),
        }
    }
}

impl BinDb {
    pub fn struct_access(&self, func: u32, opts: &StructAccessOptions) -> Result<StructAccess> {
        let reg = parse_gpr(&opts.reg)?;
        if !self.pe.is_64 {
            bail!("struct-access supports x64 binaries only");
        }
        // An exact entry wins over an enclosing range; an address inside a function is walked
        // from that address.
        let entry = self
            .function_at(func)
            .or_else(|| self.function_containing(func))
            .map(|f| f.rva)
            .unwrap_or(func);
        let mut w = Walker::new(self, opts, None);
        w.walk_from(entry, func, Some(reg), Alias::root(0), 0);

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
            root: if func == entry {
                self.func_label(entry)
            } else {
                self.label(func)
            },
            root_rva: func,
            reg: opts.reg.to_ascii_lowercase(),
            depth: opts.depth,
            deref: opts.deref,
            functions: w.functions,
            fields,
            accesses,
            total_accesses: total,
            complete: w.escapes.is_empty(),
            escapes: w.escapes,
        })
    }
}

/// Inverse of the `[+0x40][+0x8]` prefix in a field label.
pub(crate) fn parse_path(field: &str) -> Vec<i64> {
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
    /// Walk `func` with the pointer in `reg` on entry (`None`: only from loads of the global).
    pub(crate) fn walk(&mut self, func: u32, reg: Option<Register>, alias: Alias, level: u32) {
        self.walk_from(func, func, reg, alias, level);
    }

    /// [`walk`](Self::walk) with the pointer in `reg` at `start` inside `func` (the linear scan
    /// starts there).
    pub(crate) fn walk_from(
        &mut self,
        func: u32,
        start: u32,
        reg: Option<Register>,
        alias: Alias,
        level: u32,
    ) {
        if self.visited.contains(&(start, reg, alias.clone())) {
            return;
        }
        let fname = self.db.func_label(func);
        let reg_name = reg.map_or(String::new(), |r| format!("{r:?}").to_ascii_lowercase());
        if self.functions.len() >= self.opts.max_functions && !self.functions.contains(&fname) {
            self.escapes.push(Escape {
                rva: func,
                va: self.db.pe.image_base + func as u64,
                func: fname,
                kind: "function_limit".into(),
                reg: reg_name,
                field: alias_label(&alias),
                insn: String::new(),
                target: None,
                target_rva: None,
            });
            return;
        }
        self.visited.insert((start, reg, alias.clone()));
        if !self.functions.contains(&fname) {
            self.functions.push(fname.clone());
        }
        let row = self.db.function_at(func);
        // A thunk passes the pointer on unchanged: follow it to a function, or the pointer
        // escapes (import, non-function target, thunk chain too long).
        if let Some(f) = &row
            && f.kind == "thunk"
            && start == func
        {
            let Some(reg) = reg else { return };
            let fin = self.db.thunk_final(func);
            if fin != func && self.db.function_at(fin).is_some_and(|t| t.kind != "thunk") {
                self.walk(fin, Some(reg), alias, level);
                return;
            }
            let bytes = self.db.pe.slice_at_rva(func, 16).unwrap_or(&[]);
            let mut dec = Decoder::with_ip(
                64,
                bytes,
                self.db.pe.image_base + func as u64,
                DecoderOptions::NONE,
            );
            let ins = dec.decode();
            self.escape(&ins, func, &fname, "tail_jump", reg, &alias);
            return;
        }
        let mut ranges = self.db.function_ranges(func);
        if ranges.is_empty() {
            // Without ranges, trust the function row's extent; an address that is no function
            // gets a bounded linear window.
            ranges.push(match &row {
                Some(f) => (func, f.end_rva.max(func + 1)),
                None => (func, func + 0x400),
            });
        }
        let mut calls: Vec<(u32, Register, Alias)> = Vec::new();
        let all_ranges = ranges.clone();
        for (begin, end) in ranges {
            let mut entry: State = Default::default();
            let scan = match reg {
                Some(r) if begin <= start && start < end => {
                    entry.0.insert(r, alias.clone());
                    start
                }
                Some(_) => continue,
                // Global roots appear wherever the global is loaded, in any chunk.
                None => begin,
            };
            let Some(bytes) = self.db.pe.slice_at_rva(scan, (end - scan) as usize) else {
                continue;
            };
            let base = self.db.pe.image_base;
            let mut dec = Decoder::with_ip(64, bytes, base + scan as u64, DecoderOptions::NONE);
            let insns: Vec<Instruction> =
                std::iter::from_fn(|| dec.can_decode().then(|| dec.decode()))
                    .filter(|i| !i.is_invalid())
                    .collect();
            if insns.is_empty() {
                continue;
            }
            let index: HashMap<u32, usize> = insns
                .iter()
                .enumerate()
                .map(|(i, x)| ((x.ip() - base) as u32, i))
                .collect();
            let target_of = |x: &Instruction| -> Option<usize> {
                matches!(
                    x.flow_control(),
                    FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
                )
                .then(|| self.db.pe.ptr_to_rva(x.near_branch_target()))
                .flatten()
                .and_then(|t| index.get(&t).copied())
            };
            // `jmp reg` / `jmp [table+idx*s]`: a switch whose cases may be any block.
            let switch = |x: &Instruction| {
                x.flow_control() == FlowControl::IndirectBranch
                    && !(x.op0_kind() == OpKind::Memory && x.memory_index() == Register::None)
            };
            let mut leader = vec![false; insns.len()];
            leader[0] = true;
            for (i, x) in insns.iter().enumerate() {
                if let Some(j) = target_of(x) {
                    leader[j] = true;
                }
                if !matches!(x.flow_control(), FlowControl::Next | FlowControl::Call)
                    && i + 1 < insns.len()
                {
                    leader[i + 1] = true;
                }
            }
            let leaders: Vec<usize> = (0..insns.len()).filter(|&i| leader[i]).collect();
            // The pointer state at each block start is the union over the edges into it, so a
            // register killed on one path (`xor eax, eax; ret`) stays live on another. Every
            // block runs at least once (global loads may appear in any of them).
            let mut state_in: HashMap<usize, State> = HashMap::new();
            state_in.insert(0, entry);
            let mut work: BTreeSet<usize> = leaders.iter().copied().collect();
            while let Some(b) = work.pop_first() {
                let (mut aliases, mut slots) = state_in.get(&b).cloned().unwrap_or_default();
                let mut i = b;
                loop {
                    let ins = &insns[i];
                    let rva = (ins.ip() - base) as u32;
                    // The scan covers [scan, end): a branch elsewhere in the function while
                    // the pointer is live reaches code this walk does not see with it.
                    if (!aliases.is_empty() || !slots.is_empty())
                        && matches!(
                            ins.flow_control(),
                            FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
                        )
                        && let Some(t) = self.db.pe.ptr_to_rva(ins.near_branch_target())
                        && all_ranges.iter().any(|&(b, e)| t >= b && t < e)
                        && !(t >= scan && t < end)
                    {
                        let kind = if t >= begin && t < scan {
                            "mid_function_entry"
                        } else {
                            "chunk_not_walked"
                        };
                        let mut live: Vec<(Register, Alias)> =
                            aliases.iter().map(|(r, a)| (*r, a.clone())).collect();
                        if live.is_empty() {
                            live.extend(slots.iter().map(|((r, _), a)| (*r, a.clone())).take(1));
                        }
                        live.sort_by_key(|(r, _)| *r as u32);
                        for (r, a) in live {
                            self.escape(ins, rva, &fname, kind, r, &a);
                        }
                    }
                    self.step(
                        ins,
                        rva,
                        &fname,
                        &all_ranges,
                        &mut aliases,
                        &mut slots,
                        &mut calls,
                        level,
                    );
                    let fc = ins.flow_control();
                    let mut succs: Vec<usize> = target_of(ins).into_iter().collect();
                    if switch(ins) {
                        if i + 1 == insns.len() {
                            // Nothing of the function follows: the cases are code this walk
                            // does not see.
                            let mut live: Vec<(Register, Alias)> =
                                aliases.iter().map(|(r, a)| (*r, a.clone())).collect();
                            live.extend(slots.iter().map(|((r, _), a)| (*r, a.clone())).take(1));
                            live.sort_by_key(|(r, _)| *r as u32);
                            for (r, a) in live {
                                self.escape(ins, rva, &fname, "indirect_jump", r, &a);
                            }
                        }
                        succs.extend(leaders.iter().copied());
                    }
                    let falls = !matches!(
                        fc,
                        FlowControl::Return
                            | FlowControl::UnconditionalBranch
                            | FlowControl::IndirectBranch
                            | FlowControl::Interrupt
                    );
                    if falls && i + 1 < insns.len() {
                        if !leader[i + 1] {
                            i += 1;
                            continue;
                        }
                        succs.push(i + 1);
                    }
                    for t in succs {
                        let st = state_in.entry(t).or_default();
                        let mut grew = false;
                        for (r, a) in &aliases {
                            if !st.0.contains_key(r) {
                                st.0.insert(*r, a.clone());
                                grew = true;
                            }
                        }
                        for (k, a) in &slots {
                            if !st.1.contains_key(k) {
                                st.1.insert(*k, a.clone());
                                grew = true;
                            }
                        }
                        if grew {
                            work.insert(t);
                        }
                    }
                    break;
                }
            }
        }
        if level < self.opts.depth {
            let mut seen_calls = HashSet::new();
            calls.retain(|c| seen_calls.insert(c.clone()));
            for (target, r, a) in calls {
                self.walk(target, Some(r), a, level + 1);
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
        let field = format!(
            "{}{}",
            path_label(&field_path),
            signed_hex(if access == "vcall" { 0 } else { off })
        );
        if !self
            .seen
            .insert((rva, field.clone(), access.to_string(), String::new()))
        {
            return;
        }
        let func_rva = self
            .db
            .function_containing(rva)
            .map(|f| f.rva)
            .unwrap_or(rva);
        self.accesses.push(Access {
            rva,
            va: self.db.pe.image_base + rva as u64,
            func: format!("{fname}+0x{:x}", rva.saturating_sub(func_rva)),
            func_name: fname.to_string(),
            func_rva,
            field,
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
    fn escape(
        &mut self,
        ins: &Instruction,
        rva: u32,
        fname: &str,
        kind: &str,
        reg: Register,
        a: &Alias,
    ) {
        let reg_name = format!("{reg:?}").to_ascii_lowercase();
        if !self
            .seen
            .insert((rva, alias_label(a), kind.to_string(), reg_name.clone()))
        {
            return;
        }
        let mut text = String::new();
        self.fmt.format(ins, &mut text);
        let func_rva = self
            .db
            .function_containing(rva)
            .map(|f| f.rva)
            .unwrap_or(rva);
        let target_rva = match ins.op0_kind() {
            OpKind::NearBranch64 | OpKind::NearBranch32 => self
                .db
                .pe
                .ptr_to_rva(ins.near_branch_target())
                .map(|t| self.db.thunk_final(t)),
            OpKind::Memory if ins.is_ip_rel_memory_operand() => {
                self.db.pe.ptr_to_rva(ins.ip_rel_memory_address())
            }
            _ => None,
        }
        .filter(|_| ins.flow_control() != FlowControl::Next);
        self.escapes.push(Escape {
            rva,
            va: self.db.pe.image_base + rva as u64,
            func: format!("{fname}+0x{:x}", rva.saturating_sub(func_rva)),
            kind: kind.to_string(),
            reg: reg_name,
            field: alias_label(a),
            insn: text,
            target: target_rva.map(|t| self.db.label(t)),
            target_rva,
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn step(
        &mut self,
        ins: &Instruction,
        rva: u32,
        fname: &str,
        ranges: &[(u32, u32)],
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
        let spill_slot = has_mem
            && ins.memory_index() == Register::None
            && matches!(mem_base, Register::RSP | Register::RBP)
            && !aliases.contains_key(&mem_base);
        // The pointer written anywhere but a spill slot (`mov [rsp+0x20], rcx`) leaves the walk.
        let writes_mem = has_mem
            && self.factory.info(ins).used_memory().iter().any(|m| {
                matches!(
                    m.access(),
                    OpAccess::Write
                        | OpAccess::ReadWrite
                        | OpAccess::CondWrite
                        | OpAccess::ReadCondWrite
                )
            });
        let stores_ptr = (writes_mem && !spill_slot) || ins.mnemonic() == Mnemonic::Push;
        if stores_ptr {
            for i in 0..ins.op_count() {
                if ins.op_kind(i) == OpKind::Register && ins.op_register(i).size() == 8 {
                    let r = ins.op_register(i);
                    if let Some(a) = aliases.get(&r).cloned() {
                        self.escape(ins, rva, fname, "stored", r, &a);
                    }
                }
            }
        }
        // `[ptr+idx*s+d]`: the offset is not a constant.
        if has_mem && ins.memory_index() != Register::None {
            for r in [mem_base, ins.memory_index().full_register()] {
                if let Some(a) = aliases.get(&r).cloned() {
                    self.escape(ins, rva, fname, "indexed_access", r, &a);
                }
            }
        }
        let m = ins.mnemonic();
        // The register operand of `xchg reg, [mem]` / `xchg [mem], reg`.
        let xchg_reg = (m == Mnemonic::Xchg)
            .then(|| (0..2).find(|&i| ins.op_kind(i) == OpKind::Register))
            .flatten()
            .map(|i| ins.op_register(i))
            .filter(|_| has_mem);
        if spill_slot {
            let key = (mem_base, ins.memory_displacement64() as i64);
            let is_mov = ins.mnemonic() == Mnemonic::Mov && ins.op_count() == 2;
            if let Some(r) = xchg_reg {
                // The slot and the register trade values.
                let from_slot = slots.remove(&key);
                if let Some(a) = aliases.get(&r).filter(|_| r.size() == 8) {
                    slots.insert(key, a.clone());
                }
                if let Some(a) = from_slot.filter(|_| r.size() == 8) {
                    loaded = Some((r, a));
                }
            } else if is_mov
                && ins.op0_kind() == OpKind::Memory
                && ins.op1_kind() == OpKind::Register
            {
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
            } else if (is_mov || is_cmov(m))
                && ins.op0_kind() == OpKind::Register
                && ins.op0_register().size() == 8
            {
                if let Some(a) = slots.get(&key) {
                    loaded = Some((ins.op0_register(), a.clone()));
                }
            }
        } else if let Some(g) = self.global
            && mem_base == Register::RIP
            && ins.mnemonic() == Mnemonic::Mov
            && ins.op_count() == 2
            && ins.op0_kind() == OpKind::Register
            && ins.op0_register().size() == 8
            && ins.ip_rel_memory_address() == g
        {
            loaded = Some((ins.op0_register(), Alias::root(0)));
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
                } else if (a.path.len() as u32) > self.opts.deref {
                    // A pointer loaded one level past `--deref`: its fields are not reported,
                    // so using it as an address leaves the walk.
                    if ins.mnemonic() == Mnemonic::Lea {
                        loaded = Some((
                            ins.op0_register().full_register(),
                            Alias {
                                path: a.path.clone(),
                                bias: off,
                            },
                        ));
                    } else {
                        self.escape(ins, rva, fname, "deref_limit", mem_base, &a);
                    }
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
                    let dest = match xchg_reg {
                        Some(r) => Some(r),
                        None if kind == "load"
                            && (m == Mnemonic::Mov || is_cmov(m))
                            && ins.op0_kind() == OpKind::Register =>
                        {
                            Some(ins.op0_register())
                        }
                        None => None,
                    };
                    if let Some(r) = dest
                        && r.size() == 8
                        && (a.path.len() as u32) <= self.opts.deref
                    {
                        let mut p = a.path.clone();
                        p.push(off);
                        loaded = Some((r, Alias { path: p, bias: 0 }));
                    }
                }
            }
        }
        // 2. Register copies and kills.
        let direct_target = || {
            self.db
                .pe
                .ptr_to_rva(ins.near_branch_target())
                .map(|t| self.db.thunk_final(t))
                .filter(|t| self.db.function_at(*t).is_some())
        };
        if fc == FlowControl::UnconditionalBranch || fc == FlowControl::IndirectBranch {
            // A tail jump hands the pointer to another function without a call.
            let leaves = if fc == FlowControl::UnconditionalBranch {
                let t = self.db.pe.ptr_to_rva(ins.near_branch_target());
                t.is_some_and(|t| !ranges.iter().any(|&(b, e)| t >= b && t < e))
            } else {
                // `jmp [rip+slot]` (import) and `jmp [reg+disp]` (a pointer or virtual tail
                // call) leave; `jmp reg` and `jmp [table+idx*s]` dispatch a switch in place.
                ins.op0_kind() == OpKind::Memory && ins.memory_index() == Register::None
            };
            if leaves {
                for r in ARG_REGS {
                    if let Some(a) = aliases.get(&r).cloned() {
                        self.escape(ins, rva, fname, "tail_jump", r, &a);
                    }
                }
            }
        }
        if fc == FlowControl::Call || fc == FlowControl::IndirectCall {
            let target = if fc == FlowControl::Call {
                direct_target()
            } else {
                None
            };
            for r in ARG_REGS {
                let Some(a) = aliases.get(&r).cloned() else {
                    continue;
                };
                match target {
                    Some(t) if level < self.opts.depth && a.bias == 0 => calls.push((t, r, a)),
                    _ if fc == FlowControl::IndirectCall => {
                        self.escape(ins, rva, fname, "indirect_call", r, &a)
                    }
                    _ => self.escape(ins, rva, fname, "call_not_followed", r, &a),
                }
            }
            for r in VOLATILE {
                aliases.remove(&r);
            }
            return;
        }
        let reg_reg = ins.op_count() == 2
            && ins.op0_kind() == OpKind::Register
            && ins.op1_kind() == OpKind::Register
            && ins.op0_register().size() == 8;
        if m == Mnemonic::Xchg && reg_reg {
            let (r0, r1) = (ins.op0_register(), ins.op1_register());
            let (a0, a1) = (aliases.remove(&r0), aliases.remove(&r1));
            if let Some(a) = a1 {
                aliases.insert(r0, a);
            }
            if let Some(a) = a0 {
                aliases.insert(r1, a);
            }
            return;
        }
        let copy = if (m == Mnemonic::Mov || is_cmov(m)) && reg_reg {
            aliases
                .get(&ins.op1_register())
                .cloned()
                .map(|a| (ins.op0_register(), a))
        } else {
            None
        };
        // A 64-bit `cmov` may leave its destination as it was (a 32-bit one always zeroes the
        // upper half).
        let kept = (is_cmov(m)
            && ins.op0_kind() == OpKind::Register
            && ins.op0_register().size() == 8)
            .then(|| aliases.get(&ins.op0_register()).cloned())
            .flatten();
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
        match (copy.or(loaded), kept) {
            (Some((r, a)), kept) => {
                // The register holds one of two tracked pointers; the walk follows one.
                if let Some(old) = kept.filter(|old| *old != a) {
                    self.escape(ins, rva, fname, "cmov_merge", r, &old);
                }
                aliases.insert(r.full_register(), a);
            }
            (None, Some(old)) => {
                aliases.insert(ins.op0_register(), old);
            }
            (None, None) => {}
        }
    }
}
