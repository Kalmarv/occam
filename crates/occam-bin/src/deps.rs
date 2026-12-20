//! Transitive dependency footprint of a function (`occam bin deps`): everything its direct
//! call closure touches that would stop it from running in isolation: thread-local storage
//! (`gs:`/`fs:`), imports, indirect calls and jumps, writable globals, system calls and
//! allocators; plus the string literals it references, which often name the subsystem.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use anyhow::Result;
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Formatter, Instruction, InstructionInfoFactory,
    InstructionInfoOptions, Mnemonic, OpAccess, OpKind, Register,
};
use serde::{Deserialize, Serialize};

use crate::db::BinDb;
use crate::pe::PeBinary;

#[derive(Clone, Debug)]
pub struct DepsOptions {
    /// Call levels below the root.
    pub depth: u32,
    /// Stop after walking this many functions (0: unlimited).
    pub max_functions: usize,
    /// Treat calls to these functions as allocator calls (and do not walk into them), besides
    /// those declared with the `allocator` role.
    pub allocators: Vec<u32>,
    /// Do not walk into these functions (they stay listed as `stopped`).
    pub stop: Vec<u32>,
    /// List these functions and the calls to them, but do not walk into them (taint sinks).
    pub leaves: Vec<u32>,
}

impl Default for DepsOptions {
    fn default() -> Self {
        Self {
            depth: 16,
            max_functions: 4096,
            allocators: Vec::new(),
            stop: Vec::new(),
            leaves: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DepsFunction {
    pub rva: u32,
    pub va: u64,
    pub name: String,
    pub depth: u32,
    /// The function that first called it (absent for the root).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caller: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub rva: u32,
    pub va: u64,
    pub func_rva: u32,
    /// The site as `function+0xoff`.
    pub at: String,
    pub insn: String,
    pub detail: String,
    /// Call chain from the root to the function holding the site.
    pub path: Vec<String>,
    /// For an import: the DLL and the imported name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dll: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl Finding {
    fn import(mut self, imp: &str) -> Self {
        let (dll, name) = imp.split_once('!').unwrap_or(("", imp));
        self.dll = Some(dll.to_string());
        self.name = Some(name.to_string());
        self
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GlobalUse {
    pub rva: u32,
    pub va: u64,
    pub name: String,
    pub reads: usize,
    pub writes: usize,
    /// Up to 8 sites.
    pub sites: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StringUse {
    pub rva: u32,
    pub va: u64,
    /// The literal, quoted as C (`L"..."` for UTF-16) and cut to 120 characters.
    pub text: String,
    pub uses: usize,
    /// Depth of the shallowest function that references it.
    pub depth: u32,
    /// Up to 8 sites as `function+0xoff`.
    pub sites: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DepsReport {
    pub root: String,
    pub root_rva: u32,
    pub depth: u32,
    pub functions: Vec<DepsFunction>,
    /// `gs:`/`fs:` accesses (TEB, TLS array, PEB).
    pub tls: Vec<Finding>,
    /// Calls, jumps and pointer loads through import slots (and import thunks).
    pub imports: Vec<Finding>,
    /// `call reg`, `call [reg+d]`, `jmp [reg+d]` and calls through writable globals. Switch
    /// jumps with a decoded table are not listed.
    pub indirect: Vec<Finding>,
    /// Writable globals read or written by address.
    pub globals: Vec<GlobalUse>,
    /// `syscall`, `int`, `sysenter`.
    pub syscalls: Vec<Finding>,
    /// Calls to allocators: `--allocator` functions, and functions or imports whose name is an
    /// allocator (`malloc`, `operator new`, `HeapAlloc`, ...).
    pub allocators: Vec<Finding>,
    /// Calls not walked: `--stop` functions, beyond `--depth`, or past `--max-functions`.
    pub stopped: Vec<Finding>,
    /// Indexed string literals referenced by address, shallowest first.
    pub strings: Vec<StringUse>,
    /// The walk stopped at `max_functions`.
    pub closure_truncated: bool,
    /// Nothing in any category but `globals` reads: the closure reads only constants and
    /// read-only data, and writes only memory it is given.
    pub self_contained: bool,
}

fn is_allocator_name(n: &str) -> bool {
    let n = n.trim_start_matches("j_").trim_start_matches("__imp_");
    let l = n.to_ascii_lowercase();
    l.contains("operator new")
        || l.contains("operator delete")
        || matches!(
            l.trim_start_matches('_'),
            "malloc"
                | "calloc"
                | "realloc"
                | "free"
                | "aligned_malloc"
                | "aligned_free"
                | "aligned_realloc"
                | "heapalloc"
                | "heapfree"
                | "heaprealloc"
                | "virtualalloc"
                | "virtualfree"
                | "rtlallocateheap"
                | "rtlfreeheap"
                | "localalloc"
                | "globalalloc"
                | "cotaskmemalloc"
                | "msize"
        )
}

pub(crate) fn writable(pe: &PeBinary, rva: u32) -> bool {
    pe.section_for_rva(rva).is_some_and(|s| {
        s.characteristics & 0x8000_0000 != 0 && s.characteristics & 0x2000_0000 == 0
    })
}

impl BinDb {
    pub fn deps(&self, root: u32, opts: &DepsOptions) -> Result<DepsReport> {
        Ok(self.deps_walk(root, opts)?.0)
    }

    /// [`BinDb::deps`], plus every direct call edge `(caller, callee)` between functions of the
    /// closure (not only the first call that found each one).
    pub(crate) fn deps_walk(
        &self,
        root: u32,
        opts: &DepsOptions,
    ) -> Result<(DepsReport, Vec<(u32, u32)>)> {
        let _snapshot = self.read_snapshot()?;
        let pe = &self.pe;
        let root = self
            .function_containing(root)
            .map(|f| f.rva)
            .unwrap_or(root);
        let switches: HashSet<u32> = {
            let mut st = self
                .conn
                .prepare_cached("SELECT jmp_rva FROM jump_tables")?;
            st.query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?
        };
        let alloc: HashSet<u32> = opts
            .allocators
            .iter()
            .copied()
            .chain(self.with_role("allocator")?)
            .map(|a| self.thunk_final(a))
            .collect();
        let stop: HashSet<u32> = opts.stop.iter().copied().collect();
        let leaves: HashSet<u32> = opts.leaves.iter().map(|&l| self.thunk_final(l)).collect();
        let mut funcs: Vec<DepsFunction> = Vec::new();
        let mut index: HashMap<u32, usize> = HashMap::new();
        let mut edges: Vec<(u32, u32)> = Vec::new();
        let mut queue = VecDeque::new();
        let mut rep = DepsReport {
            root: self.func_label(root),
            root_rva: root,
            depth: opts.depth,
            functions: Vec::new(),
            tls: Vec::new(),
            imports: Vec::new(),
            indirect: Vec::new(),
            globals: Vec::new(),
            syscalls: Vec::new(),
            allocators: Vec::new(),
            stopped: Vec::new(),
            strings: Vec::new(),
            closure_truncated: false,
            self_contained: false,
        };
        let mut globals: BTreeMap<u32, GlobalUse> = BTreeMap::new();
        let mut strings: HashMap<u32, usize> = HashMap::new();
        index.insert(root, 0);
        funcs.push(DepsFunction {
            rva: root,
            va: self.va(root),
            name: self.func_label(root),
            depth: 0,
            caller: None,
        });
        queue.push_back(root);
        let mut fmt = crate::disasm::formatter();
        let mut info = InstructionInfoFactory::new();
        while let Some(f) = queue.pop_front() {
            let fi = index[&f];
            let depth = funcs[fi].depth;
            let path = {
                let mut p = Vec::new();
                let mut cur = Some(fi);
                while let Some(i) = cur {
                    p.push(funcs[i].name.clone());
                    cur = funcs[i].caller.map(|c| index[&c]);
                }
                p.reverse();
                p
            };
            let mut ranges = self.function_ranges(f);
            if ranges.is_empty()
                && let Some(row) = self.function_at(f)
            {
                ranges.push((row.rva, row.end_rva));
            }
            for (b, e) in ranges {
                let Some(bytes) = pe.slice_at_rva(b, (e - b) as usize) else {
                    continue;
                };
                let mut dec = Decoder::with_ip(64, bytes, self.va(b), DecoderOptions::NONE);
                let mut ins = Instruction::default();
                while dec.can_decode() {
                    dec.decode_out(&mut ins);
                    if ins.is_invalid() {
                        continue;
                    }
                    let rva = (ins.ip() - pe.image_base) as u32;
                    let mut text = String::new();
                    let finding =
                        |detail: String, text: &mut String, fmt: &mut iced_x86::IntelFormatter| {
                            if text.is_empty() {
                                fmt.format(&ins, text);
                            }
                            Finding {
                                rva,
                                va: ins.ip(),
                                func_rva: f,
                                at: format!("{}+0x{:x}", funcs[fi].name, rva - f),
                                insn: text.clone(),
                                detail,
                                path: path.clone(),
                                dll: None,
                                name: None,
                            }
                        };
                    // Thread and process environment through a segment register.
                    let seg = (0..ins.op_count()).any(|i| ins.op_kind(i) == OpKind::Memory)
                        && matches!(ins.memory_segment(), Register::GS | Register::FS);
                    if seg {
                        let d = ins.memory_displacement64();
                        let what = match (ins.memory_segment(), d) {
                            (Register::GS, 0x58) => "TLS array (gs:[0x58])".to_string(),
                            (Register::GS, 0x30) => "TEB self pointer (gs:[0x30])".to_string(),
                            (Register::GS, 0x60) => "PEB (gs:[0x60])".to_string(),
                            (s, d) => format!("{s:?}:[0x{d:x}]").to_ascii_lowercase(),
                        };
                        rep.tls.push(finding(what, &mut text, &mut fmt));
                    }
                    if matches!(
                        ins.mnemonic(),
                        Mnemonic::Syscall
                            | Mnemonic::Sysenter
                            | Mnemonic::Int
                            | Mnemonic::Int1
                            | Mnemonic::Into
                    ) {
                        rep.syscalls.push(finding(
                            format!("{:?}", ins.mnemonic()).to_ascii_lowercase(),
                            &mut text,
                            &mut fmt,
                        ));
                    }
                    let fc = ins.flow_control();
                    // RIP-relative operands: strings, import slots and writable globals.
                    if ins.is_ip_rel_memory_operand()
                        && let Some(t) = pe.ptr_to_rva(ins.ip_rel_memory_address())
                    {
                        // String literals, for naming what the closure does.
                        if !pe.iat_by_rva.contains_key(&t) {
                            // A Rust `format_args!` piece is referenced at its length byte.
                            let t = match pe.slice_at_rva(t, 1) {
                                Some(&[n])
                                    if (1..0x80).contains(&n)
                                        && !strings.contains_key(&t)
                                        && self.indexed_string_at(t, 1).is_none() =>
                                {
                                    t + 1
                                }
                                _ => t,
                            };
                            let at = || format!("{}+0x{:x}", funcs[fi].name, rva - f);
                            if let Some(&i) = strings.get(&t) {
                                let s = &mut rep.strings[i];
                                s.uses += 1;
                                if s.sites.len() < 8 {
                                    s.sites.push(at());
                                }
                            } else if let Some(text) = self.indexed_string_at(t, 120) {
                                strings.insert(t, rep.strings.len());
                                rep.strings.push(StringUse {
                                    rva: t,
                                    va: self.va(t),
                                    text,
                                    uses: 1,
                                    depth,
                                    sites: vec![at()],
                                });
                            }
                        }
                        if let Some(imp) = pe.iat_by_rva.get(&t) {
                            let how = match fc {
                                FlowControl::IndirectCall => "call",
                                FlowControl::IndirectBranch => "tail jump",
                                _ => "pointer load",
                            };
                            let name = imp.to_string();
                            let x =
                                finding(format!("{how} {name}"), &mut text, &mut fmt).import(imp);
                            if is_allocator_name(name.rsplit('!').next().unwrap_or(&name)) {
                                rep.allocators.push(x);
                            } else {
                                rep.imports.push(x);
                            }
                        } else if writable(pe, t) {
                            if matches!(fc, FlowControl::IndirectCall | FlowControl::IndirectBranch)
                            {
                                rep.indirect.push(finding(
                                    format!("through the pointer in {}", self.data_label(t)),
                                    &mut text,
                                    &mut fmt,
                                ));
                            }
                            // What the instruction does to the memory operand (`div [g]` and
                            // `cmp [g], 0` only read it).
                            let opts = InstructionInfoOptions::NO_REGISTER_USAGE
                                | InstructionInfoOptions::NO_MEMORY_USAGE;
                            let write = (0..ins.op_count())
                                .find(|&i| ins.op_kind(i) == OpKind::Memory)
                                .is_some_and(|op| {
                                    matches!(
                                        info.info_options(&ins, opts).op_access(op),
                                        OpAccess::Write
                                            | OpAccess::CondWrite
                                            | OpAccess::ReadWrite
                                            | OpAccess::ReadCondWrite
                                    )
                                });
                            let g = globals.entry(t).or_insert_with(|| GlobalUse {
                                rva: t,
                                va: self.va(t),
                                name: self.data_label(t),
                                reads: 0,
                                writes: 0,
                                sites: Vec::new(),
                            });
                            if write {
                                g.writes += 1;
                            } else {
                                g.reads += 1;
                            }
                            if g.sites.len() < 8 {
                                g.sites.push(format!(
                                    "{} {}+0x{:x}",
                                    if write { "write" } else { "read" },
                                    funcs[fi].name,
                                    rva - f
                                ));
                            }
                        }
                    }
                    match fc {
                        FlowControl::IndirectCall | FlowControl::IndirectBranch
                            if !ins.is_ip_rel_memory_operand() =>
                        {
                            if fc == FlowControl::IndirectBranch && switches.contains(&rva) {
                                continue;
                            }
                            let what = if fc == FlowControl::IndirectCall {
                                "indirect call"
                            } else {
                                "indirect jump"
                            };
                            rep.indirect.push(finding(what.into(), &mut text, &mut fmt));
                        }
                        FlowControl::Call
                        | FlowControl::UnconditionalBranch
                        | FlowControl::ConditionalBranch => {
                            if !matches!(
                                ins.op0_kind(),
                                OpKind::NearBranch64 | OpKind::NearBranch32
                            ) {
                                continue;
                            }
                            let Some(t) = pe.ptr_to_rva(ins.near_branch_target()) else {
                                continue;
                            };
                            // A jump inside the function is control flow, not a call.
                            if fc != FlowControl::Call
                                && self.function_containing(t).map(|x| x.rva) == Some(f)
                            {
                                continue;
                            }
                            let target = self.thunk_final(t);
                            if let Some(imp) = pe.iat_by_rva.get(&target) {
                                let name = imp.to_string();
                                let d = format!("call {name} (through a thunk)");
                                let x = finding(d, &mut text, &mut fmt).import(imp);
                                if is_allocator_name(name.rsplit('!').next().unwrap_or(&name)) {
                                    rep.allocators.push(x);
                                } else {
                                    rep.imports.push(x);
                                }
                                continue;
                            }
                            if self.function_at(target).is_none() {
                                continue;
                            }
                            let name = self.func_label(target);
                            if leaves.contains(&target) && !stop.contains(&target) {
                                edges.push((f, target));
                                if let std::collections::hash_map::Entry::Vacant(e) =
                                    index.entry(target)
                                {
                                    e.insert(funcs.len());
                                    funcs.push(DepsFunction {
                                        rva: target,
                                        va: self.va(target),
                                        name,
                                        depth: depth + 1,
                                        caller: Some(f),
                                    });
                                }
                                continue;
                            }
                            if alloc.contains(&target) || is_allocator_name(&name) {
                                rep.allocators.push(finding(
                                    format!("call {name}"),
                                    &mut text,
                                    &mut fmt,
                                ));
                                continue;
                            }
                            if index.contains_key(&target) {
                                edges.push((f, target));
                                continue;
                            }
                            let why = if stop.contains(&target) {
                                Some("--stop")
                            } else if depth + 1 > opts.depth {
                                Some("beyond --depth")
                            } else if funcs.len() >= crate::walk_cap(opts.max_functions) {
                                rep.closure_truncated = true;
                                Some("past --max-functions")
                            } else {
                                None
                            };
                            if let Some(why) = why {
                                rep.stopped.push(finding(
                                    format!("{name} not walked ({why})"),
                                    &mut text,
                                    &mut fmt,
                                ));
                                continue;
                            }
                            edges.push((f, target));
                            index.insert(target, funcs.len());
                            funcs.push(DepsFunction {
                                rva: target,
                                va: self.va(target),
                                name,
                                depth: depth + 1,
                                caller: Some(f),
                            });
                            queue.push_back(target);
                        }
                        _ => {}
                    }
                }
            }
        }
        rep.globals = globals.into_values().collect();
        rep.self_contained = rep.tls.is_empty()
            && rep.imports.is_empty()
            && rep.indirect.is_empty()
            && rep.syscalls.is_empty()
            && rep.allocators.is_empty()
            && rep.stopped.is_empty()
            && rep.globals.iter().all(|g| g.writes == 0)
            && !rep.closure_truncated;
        rep.functions = funcs;
        Ok((rep, edges))
    }
}

impl DepsReport {
    /// Keep only import findings (in `imports` and `allocators`) whose DLL contains one of
    /// `dll` (all when empty) and none of `exclude_dll`, case-insensitively. `self_contained`
    /// still describes the whole closure.
    pub fn filter_dlls(&mut self, dll: &[String], exclude_dll: &[String]) {
        let lower =
            |v: &[String]| -> Vec<String> { v.iter().map(|d| d.to_ascii_lowercase()).collect() };
        let (inc, exc) = (lower(dll), lower(exclude_dll));
        let keep = |f: &Finding| {
            let Some(d) = &f.dll else { return true };
            let d = d.to_ascii_lowercase();
            (inc.is_empty() || inc.iter().any(|i| d.contains(i.as_str())))
                && !exc.iter().any(|e| d.contains(e.as_str()))
        };
        self.imports.retain(keep);
        self.allocators.retain(keep);
    }
}
