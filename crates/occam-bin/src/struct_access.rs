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
    /// `indirect_jump` (a switch jump ends the function's code while the pointer is live),
    /// `stack_argument` (a call can receive the pointer on the stack: a fifth or later
    /// argument, or a local whose address is passed).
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
#[derive(Clone, Default)]
struct State {
    regs: HashMap<Register, Alias>,
    /// Spilled copies by offset from RSP at the function's entry.
    slots: HashMap<i64, Alias>,
    /// Slots given a pointer since the last call: at the next call, those at `[rsp+0x20]` and
    /// above are its stack arguments (a local spilled earlier is not).
    fresh: HashSet<i64>,
    /// RSP, and RBP while it is a frame pointer, as offsets from RSP at the entry.
    sp: Option<i64>,
    fp: Option<i64>,
}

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

        // Per field: widths, access kinds, types, count, constants, vcall slots, first site.
        type Field = (
            BTreeSet<u32>,
            BTreeSet<String>,
            BTreeSet<String>,
            u32,
            BTreeSet<i64>,
            BTreeSet<u32>,
            u32,
        );
        let mut fields: BTreeMap<(Vec<i64>, i64), Field> = BTreeMap::new();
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
            if let Some(v) = a.value
                && e.4.len() < 8 {
                    e.4.insert(v);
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
                    entry.regs.insert(r, alias.clone());
                    start
                }
                Some(_) => continue,
                // Global roots appear wherever the global is loaded, in any chunk.
                None => begin,
            };
            // RSP is known from the function's entry; a walk from inside starts without it.
            entry.sp = (scan == func).then_some(0);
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
            // `jmp reg` / `jmp [table+idx*s]`: a switch whose cases may be any instruction.
            let db = self.db;
            let switch = |x: &Instruction| {
                x.flow_control() == FlowControl::IndirectBranch
                    && !(x.op0_kind() == OpKind::Memory && x.memory_index() == Register::None)
                    && !rex_w_jmp(db, x, (x.ip() - base) as u32)
            };
            let has_switch = insns.iter().any(switch);
            let mut leader = vec![has_switch; insns.len()];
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
                let mut st = state_in.get(&b).cloned().unwrap_or_default();
                let mut i = b;
                loop {
                    let ins = &insns[i];
                    let rva = (ins.ip() - base) as u32;
                    // The scan covers [scan, end): a branch elsewhere in the function while
                    // the pointer is live reaches code this walk does not see with it.
                    if (!st.regs.is_empty() || !st.slots.is_empty())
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
                            st.regs.iter().map(|(r, a)| (*r, a.clone())).collect();
                        if live.is_empty() {
                            live.extend(
                                st.slots
                                    .values()
                                    .map(|a| (Register::RSP, a.clone()))
                                    .take(1),
                            );
                        }
                        live.sort_by_key(|(r, _)| *r as u32);
                        for (r, a) in live {
                            self.escape(ins, rva, &fname, kind, r, &a);
                        }
                    }
                    self.step(ins, rva, &fname, &all_ranges, &mut st, &mut calls, level);
                    let fc = ins.flow_control();
                    let mut succs: Vec<usize> = target_of(ins).into_iter().collect();
                    if switch(ins) {
                        if i + 1 == insns.len() {
                            // Nothing of the function follows: the cases are code this walk
                            // does not see.
                            let mut live: Vec<(Register, Alias)> =
                                st.regs.iter().map(|(r, a)| (*r, a.clone())).collect();
                            live.extend(
                                st.slots
                                    .values()
                                    .map(|a| (Register::RSP, a.clone()))
                                    .take(1),
                            );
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
                        let Some(to) = state_in.get_mut(&t) else {
                            state_in.insert(t, st.clone());
                            work.insert(t);
                            continue;
                        };
                        // The union of the states on the edges in; a register or slot that holds
                        // different pointers on two edges keeps one and reports the other.
                        let mut grew = false;
                        let mut merged = Vec::new();
                        for (r, a) in &st.regs {
                            match to.regs.get(r) {
                                None => {
                                    to.regs.insert(*r, a.clone());
                                    grew = true;
                                }
                                Some(b) if b != a => merged.push((*r, a.clone())),
                                Some(_) => {}
                            }
                        }
                        for (k, a) in &st.slots {
                            match to.slots.get(k) {
                                None => {
                                    to.slots.insert(*k, a.clone());
                                    grew = true;
                                }
                                Some(b) if b != a => merged.push((Register::RSP, a.clone())),
                                Some(_) => {}
                            }
                        }
                        for k in &st.fresh {
                            grew |= to.fresh.insert(*k);
                        }
                        let lost_sp = to.sp.is_some() && to.sp != st.sp;
                        if lost_sp {
                            to.sp = None;
                            grew = true;
                        }
                        if to.fp.is_some() && to.fp != st.fp {
                            to.fp = None;
                            grew = true;
                        }
                        let unknown = lost_sp.then(|| to.clone());
                        if grew {
                            work.insert(t);
                        }
                        for (r, a) in merged {
                            self.escape(ins, rva, &fname, "alias_merge", r, &a);
                        }
                        if let Some(to) = unknown {
                            self.stack_unknown(ins, rva, &fname, &to);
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

    /// Record one access at `off` from `a`: its kind (`load`, `store`, `vcall`, ...), a constant
    /// it stores or compares, and the vtable slot of a virtual call.
    fn record(
        &mut self,
        ins: &Instruction,
        rva: u32,
        fname: &str,
        a: &Alias,
        off: i64,
        (access, value, vcall_slot): (&str, Option<i64>, Option<u32>),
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
        st: &mut State,
        calls: &mut Vec<(u32, Register, Alias)>,
        level: u32,
    ) {
        use Mnemonic as M;
        let fc = ins.flow_control();
        let m = ins.mnemonic();
        let info = self.factory.info(ins).clone();
        let written = |r: Register| {
            info.used_registers().iter().any(|u| {
                u.register().full_register() == r
                    && matches!(
                        u.access(),
                        OpAccess::Write
                            | OpAccess::ReadWrite
                            | OpAccess::CondWrite
                            | OpAccess::ReadCondWrite
                    )
            })
        };
        let r0 =
            (ins.op_count() > 0 && ins.op0_kind() == OpKind::Register).then(|| ins.op0_register());
        let imm1 = (ins.op_count() == 2)
            .then(|| match ins.op1_kind() {
                OpKind::Immediate8
                | OpKind::Immediate16
                | OpKind::Immediate32
                | OpKind::Immediate64
                | OpKind::Immediate8to16
                | OpKind::Immediate8to32
                | OpKind::Immediate8to64
                | OpKind::Immediate32to64 => Some(ins.immediate(1) as i64),
                _ => None,
            })
            .flatten();
        // 1. Memory operand through a tracked register.
        let mut loaded: Option<(Register, Alias)> = None;
        let mem_base = ins.memory_base().full_register();
        let mem_index = ins.memory_index().full_register();
        let has_mem = (0..ins.op_count()).any(|i| ins.op_kind(i) == OpKind::Memory);
        // A stack slot, by its offset from RSP at the function's entry: `[rsp+d]` while RSP is
        // known, or `[rbp+d]` while RBP is a frame pointer.
        let slot = if has_mem && mem_index == Register::None && !st.regs.contains_key(&mem_base) {
            let d = ins.memory_displacement64() as i64;
            match mem_base {
                Register::RSP => st.sp.map(|s| s + d),
                Register::RBP => st.fp.map(|f| f + d),
                _ => None,
            }
        } else {
            None
        };
        let writes_mem = has_mem
            && info.used_memory().iter().any(|m| {
                matches!(
                    m.access(),
                    OpAccess::Write
                        | OpAccess::ReadWrite
                        | OpAccess::CondWrite
                        | OpAccess::ReadCondWrite
                )
            });
        // `push`/`pop` of a register: the slot at the new (old) RSP.
        if m == M::Push {
            let pushed = r0
                .filter(|r| r.size() == 8)
                .and_then(|r| st.regs.get(&r))
                .cloned();
            match st.sp {
                Some(sp) => match pushed {
                    Some(a) => {
                        st.slots.insert(sp - 8, a);
                    }
                    None => {
                        st.slots.remove(&(sp - 8));
                    }
                },
                None => {
                    if let (Some(r), Some(a)) = (r0, pushed) {
                        self.escape(ins, rva, fname, "stored", r, &a);
                    }
                }
            }
        } else if m == M::Pop
            && let Some(r) = r0.filter(|r| r.size() == 8)
            && let Some(a) = st.sp.and_then(|sp| st.slots.get(&sp)).cloned()
        {
            loaded = Some((r, a));
        }
        // The pointer written anywhere but a stack slot leaves the walk.
        if writes_mem && slot.is_none() {
            for i in 0..ins.op_count() {
                if ins.op_kind(i) == OpKind::Register && ins.op_register(i).size() == 8 {
                    let r = ins.op_register(i);
                    if let Some(a) = st.regs.get(&r).cloned() {
                        self.escape(ins, rva, fname, "stored", r, &a);
                    }
                }
            }
        }
        // `[ptr+idx*s+d]`: the offset is not a constant.
        if has_mem && mem_index != Register::None {
            for r in [mem_base, mem_index] {
                if let Some(a) = st.regs.get(&r).cloned() {
                    self.escape(ins, rva, fname, "indexed_access", r, &a);
                }
            }
        }
        // The register operand of `xchg reg, [mem]` / `xchg [mem], reg`.
        let xchg_reg = (m == M::Xchg && has_mem)
            .then(|| (0..2).find(|&i| ins.op_kind(i) == OpKind::Register))
            .flatten()
            .map(|i| ins.op_register(i));
        if let Some(key) = slot {
            let is_mov = m == M::Mov && ins.op_count() == 2;
            if let Some(r) = xchg_reg {
                // The slot and the register trade values.
                let from_slot = st.slots.remove(&key);
                if let Some(a) = st.regs.get(&r).filter(|_| r.size() == 8) {
                    st.slots.insert(key, a.clone());
                    st.fresh.insert(key);
                }
                if let Some(a) = from_slot.filter(|_| r.size() == 8) {
                    loaded = Some((r, a));
                }
            } else if is_mov
                && ins.op0_kind() == OpKind::Memory
                && ins.op1_kind() == OpKind::Register
            {
                match st
                    .regs
                    .get(&ins.op1_register())
                    .filter(|_| ins.op1_register().size() == 8)
                {
                    Some(a) => {
                        st.slots.insert(key, a.clone());
                        st.fresh.insert(key);
                    }
                    None => {
                        st.slots.remove(&key);
                    }
                }
            } else if writes_mem {
                st.slots.remove(&key);
            } else if (is_mov || is_cmov(m))
                && r0.is_some_and(|r| r.size() == 8)
                && let Some(a) = st.slots.get(&key)
            {
                loaded = Some((ins.op0_register(), a.clone()));
            }
        } else if let Some(g) = self.global
            && mem_base == Register::RIP
            && (m == M::Mov || is_cmov(m))
            && r0.is_some_and(|r| r.size() == 8)
            && ins.ip_rel_memory_address() == g
        {
            loaded = Some((ins.op0_register(), Alias::root(0)));
        } else if has_mem && mem_index == Register::None
            && let Some(a) = st.regs.get(&mem_base).cloned() {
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
                    self.record(ins, rva, fname, &parent, off, ("vcall", None, Some(slot)));
                } else if (a.path.len() as u32) > self.opts.deref {
                    // A pointer loaded one level past `--deref`: its fields are not reported,
                    // so using it as an address leaves the walk.
                    if m == M::Lea {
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
                } else if m == M::Lea {
                    self.record(ins, rva, fname, &a, off, ("addr", None, None));
                    loaded = Some((
                        ins.op0_register().full_register(),
                        Alias {
                            path: a.path.clone(),
                            bias: off,
                        },
                    ));
                } else {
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
                    self.record(ins, rva, fname, &a, off, (kind, imm, None));
                    let dest = match xchg_reg {
                        Some(r) => Some(r),
                        None if kind == "load" && (m == M::Mov || is_cmov(m)) => r0,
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
        // 2. Control leaving the function.
        let direct_target = || {
            self.db
                .pe
                .ptr_to_rva(ins.near_branch_target())
                .map(|t| self.db.thunk_final(t))
                .filter(|t| self.db.function_at(*t).is_some())
        };
        if matches!(
            fc,
            FlowControl::UnconditionalBranch
                | FlowControl::ConditionalBranch
                | FlowControl::IndirectBranch
        ) {
            // A tail jump hands the pointer to another function without a call.
            let leaves = if fc == FlowControl::IndirectBranch {
                // `jmp [rip+slot]` (import), `jmp [reg+disp]` (a pointer or virtual tail call)
                // and `rex.w jmp reg` (the x64 epilogue's tail call) leave; `jmp reg` and
                // `jmp [table+idx*s]` dispatch a switch in place.
                (ins.op0_kind() == OpKind::Memory && mem_index == Register::None)
                    || rex_w_jmp(self.db, ins, rva)
            } else {
                let t = self.db.pe.ptr_to_rva(ins.near_branch_target());
                t.is_some_and(|t| !ranges.iter().any(|&(b, e)| t >= b && t < e))
            };
            if leaves {
                for r in ARG_REGS {
                    if let Some(a) = st.regs.get(&r).cloned() {
                        self.escape(ins, rva, fname, "tail_jump", r, &a);
                    }
                }
            }
        }
        if fc == FlowControl::Return && level > 0 {
            // A callee hands the pointer back to a caller that does not follow it.
            if let Some(a) = st.regs.get(&Register::RAX).cloned() {
                self.escape(ins, rva, fname, "returned", Register::RAX, &a);
            }
        }
        if fc == FlowControl::Call || fc == FlowControl::IndirectCall {
            let target = if fc == FlowControl::Call {
                direct_target()
            } else {
                None
            };
            for r in ARG_REGS {
                let Some(a) = st.regs.get(&r).cloned() else {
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
            // Stack arguments sit above the callee's 0x20-byte home space, inside this function's
            // frame (below its return address); the walk does not follow them into the callee.
            if let Some(sp) = st.sp {
                let mut args: Vec<(i64, Alias)> = st
                    .fresh
                    .iter()
                    .filter(|&&k| k >= sp + 0x20 && k < 0)
                    .filter_map(|k| st.slots.get(k).map(|a| (*k, a.clone())))
                    .collect();
                args.sort_by_key(|(k, _)| *k);
                for (_, a) in args {
                    self.escape(ins, rva, fname, "stack_argument", Register::RSP, &a);
                }
            }
            st.fresh.clear();
            for r in VOLATILE {
                st.regs.remove(&r);
            }
            return;
        }
        // 3. Register copies, pointer arithmetic and every other use of the pointer.
        let reg_reg = ins.op_count() == 2
            && ins.op0_kind() == OpKind::Register
            && ins.op1_kind() == OpKind::Register;
        if m == M::Xchg && reg_reg && ins.op0_register().size() == 8 {
            let (r0, r1) = (ins.op0_register(), ins.op1_register());
            let (a0, a1) = (st.regs.remove(&r0), st.regs.remove(&r1));
            if let Some(a) = a1 {
                st.regs.insert(r0, a);
            }
            if let Some(a) = a0 {
                st.regs.insert(r1, a);
            }
            return;
        }
        // `add`/`sub r64, imm` moves the pointer within the object.
        let moved = matches!(m, M::Add | M::Sub)
            && r0.is_some_and(|r| r.size() == 8 && st.regs.contains_key(&r))
            && imm1.is_some();
        if moved {
            let a = st.regs.get_mut(&ins.op0_register()).unwrap();
            let k = imm1.unwrap();
            a.bias += if m == M::Add { k } else { -k };
        }
        let copy = if (m == M::Mov || is_cmov(m)) && reg_reg && ins.op0_register().size() == 8 {
            st.regs
                .get(&ins.op1_register())
                .cloned()
                .map(|a| (ins.op0_register(), a))
        } else {
            None
        };
        // A 64-bit `cmov` may leave its destination as it was (a 32-bit one always zeroes the
        // upper half).
        let kept = (is_cmov(m) && r0.is_some_and(|r| r.size() == 8))
            .then(|| st.regs.get(&ins.op0_register()).cloned())
            .flatten();
        // `xor r, r` and kin: the result does not depend on the register.
        let zeroing = reg_reg
            && ins.op0_register() == ins.op1_register()
            && matches!(
                m,
                M::Xor | M::Sub | M::Sbb | M::Pxor | M::Xorps | M::Xorpd | M::Psubb
            );
        // Instructions whose reads of the pointer the walk models: copies, addresses, compares,
        // stores (reported above) and stack pushes.
        let modeled = moved
            || zeroing
            || matches!(m, M::Lea | M::Cmp | M::Test | M::Push | M::Pop | M::Xchg)
            || m == M::Mov
            || is_cmov(m)
            || (writes_mem && !has_mem_string(ins));
        if !modeled {
            let kind = if has_mem_string(ins) {
                "string_op"
            } else {
                "untracked_op"
            };
            let mut seen = Vec::new();
            // A 32-bit or narrower read is not the pointer (compilers do not truncate one).
            for u in info
                .used_registers()
                .iter()
                .filter(|u| u.register().size() == 8)
            {
                let r = u.register().full_register();
                if matches!(
                    u.access(),
                    OpAccess::Read
                        | OpAccess::ReadWrite
                        | OpAccess::CondRead
                        | OpAccess::ReadCondWrite
                ) && (r != mem_base && r != mem_index || has_mem_string(ins))
                    && !seen.contains(&r)
                    && let Some(a) = st.regs.get(&r).cloned()
                {
                    seen.push(r);
                    self.escape(ins, rva, fname, kind, r, &a);
                }
            }
        }
        for u in info.used_registers() {
            if matches!(
                u.access(),
                OpAccess::Write
                    | OpAccess::ReadWrite
                    | OpAccess::CondWrite
                    | OpAccess::ReadCondWrite
            ) {
                let r = u.register().full_register();
                if !(moved && Some(r) == r0) {
                    st.regs.remove(&r);
                }
            }
        }
        match (copy.or(loaded), kept) {
            (Some((r, a)), kept) => {
                // The register holds one of two tracked pointers; the walk follows one.
                if let Some(old) = kept.filter(|old| *old != a) {
                    self.escape(ins, rva, fname, "alias_merge", r, &old);
                }
                st.regs.insert(r.full_register(), a);
            }
            (None, Some(old)) => {
                st.regs.insert(ins.op0_register(), old);
            }
            (None, None) => {}
        }
        // 4. The stack and frame pointers.
        let base_disp = |base: Register| {
            (ins.memory_base() == base && mem_index == Register::None)
                .then(|| ins.memory_displacement64() as i64)
        };
        let sp = if ins.stack_pointer_increment() != 0 && m != M::Leave {
            st.sp.map(|s| s + ins.stack_pointer_increment() as i64)
        } else if m == M::Leave {
            st.fp.map(|f| f + 8)
        } else if r0 == Some(Register::RSP)
            && matches!(m, M::Add | M::Sub)
            && let Some(k) = imm1
        {
            st.sp.map(|s| if m == M::Add { s + k } else { s - k })
        } else if r0 == Some(Register::RSP) && m == M::Lea {
            match (base_disp(Register::RSP), base_disp(Register::RBP)) {
                (Some(d), _) => st.sp.map(|s| s + d),
                (_, Some(d)) => st.fp.map(|f| f + d),
                _ => None,
            }
        } else if r0 == Some(Register::RSP)
            && m == M::Mov
            && reg_reg
            && ins.op1_register() == Register::RBP
        {
            st.fp
        } else if written(Register::RSP) {
            None
        } else {
            st.sp
        };
        let fp = if r0 == Some(Register::RBP)
            && m == M::Mov
            && reg_reg
            && ins.op1_register() == Register::RSP
        {
            st.sp
        } else if r0 == Some(Register::RBP) && m == M::Lea {
            base_disp(Register::RSP).and_then(|d| st.sp.map(|s| s + d))
        } else if m == M::Leave || written(Register::RBP) {
            None
        } else {
            st.fp
        };
        if sp.is_none() && st.sp.is_some() {
            self.stack_unknown(ins, rva, fname, st);
        }
        st.sp = sp;
        st.fp = fp;
    }

    /// RSP changed by an amount the walk does not know: spilled copies may be reloaded
    /// through addresses it cannot match.
    fn stack_unknown(&mut self, ins: &Instruction, rva: u32, fname: &str, st: &State) {
        let mut spilled: Vec<Alias> = st.slots.values().cloned().collect();
        spilled.sort_by_key(alias_label);
        spilled.dedup();
        for a in spilled {
            self.escape(ins, rva, fname, "stack_unknown", Register::RSP, &a);
        }
    }
}

/// `rex.w jmp reg`: Windows x64 epilogues use it for an indirect tail call.
fn rex_w_jmp(db: &BinDb, ins: &Instruction, rva: u32) -> bool {
    ins.op0_kind() == OpKind::Register
        && ins.len() >= 3
        && db
            .pe
            .slice_at_rva(rva, ins.len())
            .is_some_and(|b| b[ins.len() - 3] & 0xf8 == 0x48)
}

/// `movs`, `stos`, `lods`, `scas`, `cmps`, `ins`, `outs`: memory through RSI/RDI.
fn has_mem_string(ins: &Instruction) -> bool {
    (0..ins.op_count()).any(|i| {
        matches!(
            ins.op_kind(i),
            OpKind::MemorySegSI
                | OpKind::MemorySegESI
                | OpKind::MemorySegRSI
                | OpKind::MemorySegDI
                | OpKind::MemorySegEDI
                | OpKind::MemorySegRDI
                | OpKind::MemoryESDI
                | OpKind::MemoryESEDI
                | OpKind::MemoryESRDI
        )
    })
}
