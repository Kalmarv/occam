//! What removing functions leaves unset (`occam bin impact`): the globals that only the cut
//! functions write (or take the address of), or that only they set to a value code outside
//! waits for, and how code outside reads them: inside a loop, inside a loop that waits
//! (`Sleep`, `WaitFor...`, `pause`), loaded and dereferenced as a pointer, called through, or
//! compared with a constant.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use anyhow::Result;
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Formatter, Instruction, InstructionInfoFactory,
    IntelFormatter, Mnemonic, OpAccess, OpKind,
};
use serde::{Deserialize, Serialize};

use crate::db::BinDb;
use crate::deps::writable;
use crate::query::EdgeOptions;

#[derive(Clone, Debug)]
pub struct ImpactOptions {
    /// Cut only the given functions, not also the functions only they call.
    pub exact: bool,
    /// Cut everything the given functions reach to this depth (direct calls, vtables they
    /// install, function addresses they take), shared or not.
    pub reach: Option<u32>,
    /// Stop adding functions to the cut past this many.
    pub max_functions: usize,
}

impl Default for ImpactOptions {
    fn default() -> Self {
        Self {
            exact: false,
            reach: None,
            max_functions: 20_000,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImpactFunction {
    pub rva: u32,
    pub va: u64,
    pub name: String,
    /// Named on the command line.
    pub given: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImpactRead {
    pub rva: u32,
    pub va: u64,
    pub func_rva: u32,
    /// The site as `function+0xoff`.
    pub at: String,
    pub insn: String,
    /// - `wait_loop`: its innermost loop also sleeps, waits or spins; `loop`: it does not.
    /// - `pointer`: loaded and dereferenced; `call`: called through.
    /// - `compare`: compared with `compared`; `needs_cut_value`: that value is one only the
    ///   cut writes.
    /// - `null_checked`: loaded and tested against zero before any other use.
    /// - `null_pointer`: dereferenced or called, while without the cut it stays zero.
    pub flags: Vec<String>,
    /// What the loop waits with (`Sleep`, `pause`, ...).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub waits: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compared: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImpactGlobal {
    pub rva: u32,
    pub va: u64,
    pub name: String,
    /// Its first 8 bytes in the file, or `None` for zero-initialized memory (`.bss`): what
    /// readers see before anything writes it.
    pub initial: Option<u64>,
    /// Nothing outside the cut writes it or takes its address.
    pub exclusive: bool,
    /// The cut's writes (`write F+0x.. = 0x1`, `write F+0x..` for a non-constant, `address
    /// F+0x..`), up to 8.
    pub writes: Vec<String>,
    /// Constants the cut writes that nothing outside writes and the file does not start with.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub only_cut_values: Vec<u64>,
    /// Reads outside the cut, the riskiest first (cut at `--reads`).
    pub reads: Vec<ImpactRead>,
    pub total_reads: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImpactReport {
    /// The given functions, then the functions added to the cut.
    pub cut: Vec<ImpactFunction>,
    /// How the cut grew: `exact`, `exclusive` (functions only the cut calls) or `reach`.
    pub mode: String,
    /// The cut stopped growing at `max_functions`.
    pub truncated: bool,
    /// Globals the cut leaves unset that code outside it reads, riskiest first.
    pub globals: Vec<ImpactGlobal>,
    /// Globals the cut writes that code outside it also writes, with no value only the cut
    /// sets that an outside read compares with.
    pub shared: usize,
    /// Globals the cut leaves unset that nothing outside it reads.
    pub unread: usize,
}

/// Names of calls that wait, sleep or yield.
fn is_wait_name(n: &str) -> bool {
    let l = n.to_ascii_lowercase();
    [
        "sleep",
        "waitfor",
        "waitonaddress",
        "delayexecution",
        "yield",
        "switchtothread",
    ]
    .iter()
    .any(|w| l.contains(w))
}

/// How risky a read is, for ordering.
fn rank(r: &ImpactRead) -> u8 {
    let has = |f: &str| r.flags.iter().any(|x| x == f);
    if has("null_pointer") {
        return 7;
    }
    let base = if has("wait_loop") {
        4
    } else if has("pointer") || has("call") {
        3
    } else if has("loop") {
        2
    } else {
        1
    };
    base + if has("needs_cut_value") { 4 } else { 0 }
}

/// A function's decoded instructions and its loops (`(head, back-edge)` spans).
struct Body {
    insns: Vec<Instruction>,
    loops: Vec<(u64, u64)>,
}

fn mask(v: u64, bytes: usize) -> u64 {
    if bytes >= 8 {
        v
    } else {
        v & ((1u64 << (bytes * 8)) - 1)
    }
}

/// What a write site stores: a constant and the store's width in bytes, or `None`.
fn stored_constant(ins: &Instruction) -> Option<(u64, usize)> {
    if ins.mnemonic() != Mnemonic::Mov || ins.op_count() != 2 || ins.op0_kind() != OpKind::Memory {
        return None;
    }
    if !matches!(
        ins.op1_kind(),
        OpKind::Immediate8
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate8to32
            | OpKind::Immediate32to64
    ) {
        return None;
    }
    let width = ins.memory_size().size();
    Some((mask(ins.immediate(1), width), width))
}

impl BinDb {
    pub fn impact(&self, given: &[u32], opts: &ImpactOptions) -> Result<ImpactReport> {
        let pe = &self.pe;
        let mut cut: Vec<u32> = Vec::new();
        let mut in_cut: HashSet<u32> = HashSet::new();
        for &g in given {
            let f = self.function_containing(g).map(|f| f.rva).unwrap_or(g);
            if in_cut.insert(f) {
                cut.push(f);
            }
        }
        let n_given = cut.len();
        let (mode, truncated) = match (opts.exact, opts.reach) {
            (true, _) => ("exact", false),
            (false, Some(depth)) => (
                "reach",
                self.grow_reach(&mut cut, &mut in_cut, depth, opts.max_functions)?,
            ),
            (false, None) => (
                "exclusive",
                self.grow_exclusive(&mut cut, &mut in_cut, opts.max_functions)?,
            ),
        };

        // What the cut writes or takes the address of, by global: the site, and the constant
        // a write stores.
        type CutWrite = (String, Option<(u64, usize)>);
        let mut cut_writes: BTreeMap<u32, Vec<CutWrite>> = BTreeMap::new();
        {
            let mut st = self.conn.prepare_cached(
                "SELECT from_rva, to_rva, kind FROM xrefs WHERE from_func=?1 AND kind IN ('write','lea','imm')",
            )?;
            for &f in &cut {
                let rows: Vec<(u32, u32, String)> = st
                    .query_map([f], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                    .collect::<rusqlite::Result<_>>()?;
                for (from, to, kind) in rows {
                    if !writable(pe, to) {
                        continue;
                    }
                    let label = self.site_label(f, from);
                    let (text, value) = if kind == "write" {
                        let v = self.insn_at(from).as_ref().and_then(stored_constant);
                        match v {
                            Some((x, _)) => (format!("write {label} = 0x{x:x}"), v),
                            None => (format!("write {label}"), None),
                        }
                    } else {
                        (format!("address {label}"), None)
                    };
                    cut_writes.entry(to).or_default().push((text, value));
                }
            }
        }

        let mut refs = self
            .conn
            .prepare_cached("SELECT from_rva, from_func, kind FROM xrefs WHERE to_rva=?1")?;
        let mut bodies: HashMap<u32, Body> = HashMap::new();
        let mut info = InstructionInfoFactory::new();
        let mut fmt = IntelFormatter::new();
        fmt.options_mut().set_hex_prefix("0x");
        fmt.options_mut().set_hex_suffix("");
        fmt.options_mut().set_space_after_operand_separator(true);
        let mut rep = ImpactReport {
            cut: cut
                .iter()
                .enumerate()
                .map(|(i, &f)| ImpactFunction {
                    rva: f,
                    va: self.va(f),
                    name: self.func_label(f),
                    given: i < n_given,
                })
                .collect(),
            mode: mode.into(),
            truncated,
            globals: Vec::new(),
            shared: 0,
            unread: 0,
        };
        for (g, writes) in cut_writes {
            let rows: Vec<(u32, Option<u32>, String)> = refs
                .query_map([g], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<rusqlite::Result<_>>()?;
            let outside = |from: &Option<u32>| !from.is_some_and(|f| in_cut.contains(&f));
            // Outside writers: the constants they store, and whether any stores something else
            // (or could, through a taken address).
            let mut outside_values: HashSet<u64> = HashSet::new();
            let mut outside_writes = false;
            let mut outside_unknown = false;
            for (site, from, kind) in &rows {
                if !outside(from) {
                    continue;
                }
                match kind.as_str() {
                    "write" => {
                        outside_writes = true;
                        match self.insn_at(*site).as_ref().and_then(stored_constant) {
                            Some((v, _)) => {
                                outside_values.insert(v);
                            }
                            None => outside_unknown = true,
                        }
                    }
                    "lea" | "imm" | "ptr" => {
                        outside_writes = true;
                        outside_unknown = true;
                    }
                    _ => {}
                }
            }
            let initial = pe
                .slice_at_rva(g, 8)
                .filter(|b| b.len() == 8)
                .map(|b| u64::from_le_bytes(b.try_into().unwrap()));
            let only_cut_values: Vec<u64> = if outside_unknown {
                Vec::new()
            } else {
                let mut v: BTreeSet<u64> = BTreeSet::new();
                for (_, value) in &writes {
                    // Not what the file already holds at the store's width.
                    if let Some((x, width)) = *value
                        && !outside_values.contains(&x)
                        && x != mask(initial.unwrap_or(0), width)
                    {
                        v.insert(x);
                    }
                }
                v.into_iter().collect()
            };
            let mut reads: Vec<ImpactRead> = Vec::new();
            for (site, from, kind) in &rows {
                let Some(f) = from.filter(|_| kind == "read" && outside(from)) else {
                    continue;
                };
                let body = bodies.entry(f).or_insert_with(|| self.body(f));
                let mut r = self.judge(body, f, *site, &mut info, &mut fmt);
                if r.compared.is_some_and(|c| only_cut_values.contains(&c)) {
                    r.flags.push("needs_cut_value".into());
                }
                if !outside_writes
                    && initial.unwrap_or(0) == 0
                    && r.flags.iter().any(|f| f == "pointer" || f == "call")
                {
                    r.flags.push("null_pointer".into());
                }
                reads.push(r);
            }
            let needed = reads
                .iter()
                .any(|r| r.flags.iter().any(|f| f == "needs_cut_value"));
            if outside_writes && !needed {
                rep.shared += 1;
                continue;
            }
            if reads.is_empty() {
                rep.unread += 1;
                continue;
            }
            reads.sort_by_key(|r| (std::cmp::Reverse(rank(r)), r.rva));
            let total_reads = reads.len();
            rep.globals.push(ImpactGlobal {
                rva: g,
                va: self.va(g),
                name: self.data_label(g),
                initial,
                exclusive: !outside_writes,
                writes: writes.into_iter().take(8).map(|w| w.0).collect(),
                only_cut_values,
                reads,
                total_reads,
            });
        }
        rep.globals.sort_by_key(|g| {
            (
                std::cmp::Reverse(g.reads.first().map(rank).unwrap_or(0)),
                std::cmp::Reverse(g.total_reads),
                g.rva,
            )
        });
        Ok(rep)
    }

    /// Add everything the cut reaches to `depth` (calls, vtables it installs, function
    /// addresses it takes), breadth-first. Returns whether `max` stopped it.
    fn grow_reach(
        &self,
        cut: &mut Vec<u32>,
        in_cut: &mut HashSet<u32>,
        depth: u32,
        max: usize,
    ) -> Result<bool> {
        let eo = EdgeOptions {
            vtables: true,
            data_refs: true,
            ..Default::default()
        };
        let mut queue: VecDeque<(u32, u32)> = cut.iter().map(|&f| (f, 0)).collect();
        while let Some((f, d)) = queue.pop_front() {
            if d >= depth {
                continue;
            }
            for (t, _, _) in self.edges_out(f, false, &eo)? {
                if in_cut.contains(&t) || self.function_at(t).is_none() {
                    continue;
                }
                if cut.len() >= max {
                    return Ok(true);
                }
                in_cut.insert(t);
                cut.push(t);
                queue.push_back((t, d + 1));
            }
        }
        Ok(false)
    }

    /// Add every function whose callers are all in the cut and that nothing else references
    /// (no data pointer, address take or vtable slot), until nothing changes. Returns whether
    /// `max` stopped it.
    fn grow_exclusive(
        &self,
        cut: &mut Vec<u32>,
        in_cut: &mut HashSet<u32>,
        max: usize,
    ) -> Result<bool> {
        let mut callees = self.conn.prepare_cached(
            "SELECT DISTINCT to_rva FROM xrefs WHERE from_func=?1 AND kind IN ('call','jmp')",
        )?;
        let mut refs = self
            .conn
            .prepare_cached("SELECT from_func, kind FROM xrefs WHERE to_rva=?1")?;
        let mut slots = self
            .conn
            .prepare_cached("SELECT 1 FROM vtable_slots WHERE func_rva=?1 LIMIT 1")?;
        let mut candidates: Vec<u32> = Vec::new();
        let mut next = 0;
        loop {
            for &f in &cut[next..] {
                let to: Vec<u32> = callees
                    .query_map([f], |r| r.get(0))?
                    .collect::<rusqlite::Result<_>>()?;
                candidates.extend(to.into_iter().filter(|t| !in_cut.contains(t)));
            }
            next = cut.len();
            candidates.sort_unstable();
            candidates.dedup();
            let mut added = false;
            for &c in &candidates {
                if in_cut.contains(&c) || self.function_at(c).is_none() {
                    continue;
                }
                let rows: Vec<(Option<u32>, String)> = refs
                    .query_map([c], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<_>>()?;
                let only_cut = rows.iter().all(|(from, kind)| {
                    matches!(kind.as_str(), "call" | "jmp")
                        && from.is_some_and(|f| in_cut.contains(&f))
                });
                if !only_cut || slots.exists([c])? {
                    continue;
                }
                if cut.len() >= max {
                    return Ok(true);
                }
                in_cut.insert(c);
                cut.push(c);
                added = true;
            }
            candidates.retain(|c| !in_cut.contains(c));
            if !added {
                return Ok(false);
            }
        }
    }

    fn insn_at(&self, rva: u32) -> Option<Instruction> {
        let bytes = self.pe.slice_at_rva(rva, 15)?;
        let ins = Decoder::with_ip(64, bytes, self.va(rva), DecoderOptions::NONE).decode();
        (!ins.is_invalid()).then_some(ins)
    }

    fn body(&self, f: u32) -> Body {
        let mut ranges = self.function_ranges(f);
        if ranges.is_empty()
            && let Some(row) = self.function_at(f)
        {
            ranges.push((row.rva, row.end_rva));
        }
        let mut insns = Vec::new();
        for (b, e) in &ranges {
            let Some(bytes) = self.pe.slice_at_rva(*b, (e - b) as usize) else {
                continue;
            };
            let mut dec = Decoder::with_ip(64, bytes, self.va(*b), DecoderOptions::NONE);
            while dec.can_decode() {
                let ins = dec.decode();
                if !ins.is_invalid() {
                    insns.push(ins);
                }
            }
        }
        insns.sort_by_key(|i| i.ip());
        let inside = |va: u64| {
            ranges
                .iter()
                .any(|(b, e)| va >= self.va(*b) && va < self.va(*e))
        };
        let loops = insns
            .iter()
            .filter(|i| {
                matches!(
                    i.flow_control(),
                    FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
                ) && matches!(i.op0_kind(), OpKind::NearBranch64 | OpKind::NearBranch32)
                    && i.near_branch_target() <= i.ip()
                    && inside(i.near_branch_target())
            })
            .map(|i| (i.near_branch_target(), i.ip()))
            .collect();
        Body { insns, loops }
    }

    /// The name a call instruction reaches (import, or function through thunks).
    fn call_name(&self, ins: &Instruction) -> Option<String> {
        if ins.is_ip_rel_memory_operand() {
            let slot = self.pe.ptr_to_rva(ins.ip_rel_memory_address())?;
            return self.pe.iat_by_rva.get(&slot).map(|s| s.to_string());
        }
        if !matches!(ins.op0_kind(), OpKind::NearBranch64 | OpKind::NearBranch32) {
            return None;
        }
        let t = self.thunk_final(self.pe.ptr_to_rva(ins.near_branch_target())?);
        Some(match self.pe.iat_by_rva.get(&t) {
            Some(imp) => imp.to_string(),
            None => self.func_label(t),
        })
    }

    fn judge(
        &self,
        body: &Body,
        f: u32,
        site: u32,
        info: &mut InstructionInfoFactory,
        fmt: &mut IntelFormatter,
    ) -> ImpactRead {
        let va = self.va(site);
        let mut r = ImpactRead {
            rva: site,
            va,
            func_rva: f,
            at: self.site_label(f, site),
            insn: String::new(),
            flags: Vec::new(),
            waits: Vec::new(),
            compared: None,
        };
        let at = body.insns.partition_point(|i| i.ip() < va);
        let Some(ins) = body.insns.get(at).filter(|i| i.ip() == va) else {
            return r;
        };
        fmt.format(ins, &mut r.insn);
        // The innermost loop around the read, and what it waits with.
        if let Some(&(h, b)) = body
            .loops
            .iter()
            .filter(|&&(h, b)| h <= va && va <= b)
            .min_by_key(|&&(h, b)| b - h)
        {
            for i in body.insns.iter().filter(|i| h <= i.ip() && i.ip() <= b) {
                let w = if i.mnemonic() == Mnemonic::Pause {
                    Some("pause".to_string())
                } else if matches!(
                    i.flow_control(),
                    FlowControl::Call | FlowControl::IndirectCall
                ) {
                    self.call_name(i).filter(|n| is_wait_name(n))
                } else {
                    None
                };
                if let Some(w) = w {
                    let w = w.rsplit('!').next().unwrap_or(&w).to_string();
                    if !r.waits.contains(&w) {
                        r.waits.push(w);
                    }
                }
            }
            r.flags.push(
                if r.waits.is_empty() {
                    "loop"
                } else {
                    "wait_loop"
                }
                .into(),
            );
        }
        // `cmp`/`test` against an immediate: the constant at the compared operand's width.
        let compared = |i: &Instruction| -> Option<u64> {
            if !matches!(i.mnemonic(), Mnemonic::Cmp | Mnemonic::Test) {
                return None;
            }
            let n = (0..i.op_count()).find(|&n| {
                matches!(
                    i.op_kind(n),
                    OpKind::Immediate8
                        | OpKind::Immediate16
                        | OpKind::Immediate32
                        | OpKind::Immediate8to32
                        | OpKind::Immediate8to64
                        | OpKind::Immediate32to64
                )
            })?;
            let width = if i.op0_kind() == OpKind::Memory {
                i.memory_size().size()
            } else {
                i.op0_register().size()
            };
            Some(mask(i.immediate(n), width))
        };
        if matches!(
            ins.flow_control(),
            FlowControl::IndirectCall | FlowControl::IndirectBranch
        ) {
            r.flags.push("call".into());
        } else if let Some(c) = compared(ins) {
            r.flags.push("compare".into());
            r.compared = Some(c);
        } else if ins.mnemonic() == Mnemonic::Mov && ins.op0_kind() == OpKind::Register {
            // A load into a register: follow the register a few instructions.
            let reg = ins.op0_register().full_register();
            for next in body.insns[at + 1..].iter().take(12) {
                let same = |n: u32| {
                    next.op_kind(n) == OpKind::Register
                        && next.op_register(n).full_register() == reg
                };
                let zero_test = (next.mnemonic() == Mnemonic::Test && same(0) && same(1))
                    || (next.mnemonic() == Mnemonic::Cmp && same(0) && compared(next) == Some(0));
                if zero_test {
                    r.flags.push("null_checked".into());
                    break;
                }
                let mem = (0..next.op_count()).any(|i| next.op_kind(i) == OpKind::Memory);
                let addr = next.memory_base().full_register() == reg
                    || next.memory_index().full_register() == reg;
                if mem && addr && next.mnemonic() != Mnemonic::Lea {
                    r.flags.push("pointer".into());
                    break;
                }
                if matches!(
                    next.flow_control(),
                    FlowControl::IndirectCall | FlowControl::IndirectBranch
                ) && next.op0_kind() == OpKind::Register
                    && next.op0_register().full_register() == reg
                {
                    r.flags.push("call".into());
                    break;
                }
                let (read, write) =
                    info.info(next)
                        .used_registers()
                        .iter()
                        .fold((false, false), |(rd, wr), u| {
                            if u.register().full_register() != reg {
                                return (rd, wr);
                            }
                            match u.access() {
                                OpAccess::Read
                                | OpAccess::CondRead
                                | OpAccess::ReadWrite
                                | OpAccess::ReadCondWrite => (true, wr),
                                OpAccess::Write | OpAccess::CondWrite => (rd, true),
                                _ => (rd, wr),
                            }
                        });
                if read
                    && next.op0_kind() == OpKind::Register
                    && next.op0_register().full_register() == reg
                    && let Some(c) = compared(next)
                {
                    r.flags.push("compare".into());
                    r.compared = Some(c);
                }
                if (write && !read) || next.flow_control() != FlowControl::Next {
                    break;
                }
            }
        }
        r
    }
}
