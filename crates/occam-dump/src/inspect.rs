//! Minidump (`.dmp`) parser, validator, and symbolized stack/module/handle inspector.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use minidump::{
    Minidump, MinidumpContext, MinidumpContextValidity, MinidumpException,
    MinidumpHandleDataStream, MinidumpMemoryList, MinidumpModuleList, MinidumpRawContext,
    MinidumpSystemInfo, MinidumpThreadList, Module,
};
use occam_bin::{PeBinary, SymbolIndex};
use serde::{Deserialize, Serialize};

use crate::exception_code_name;

#[derive(Clone, Debug, Default)]
pub struct InspectOptions {
    /// Additional directories to search for `.pdb` or PE binaries when symbolizing.
    pub sym_paths: Vec<PathBuf>,
    /// Maximum frames per thread stack.
    pub max_frames: usize,
    /// Resolve `file:line` via PDB line programs (slower on huge PDBs).
    pub with_lines: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DumpRegisters {
    pub rip: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub eflags: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExceptionSummary {
    pub thread_id: u32,
    pub code: u32,
    pub code_hex: String,
    pub code_name: String,
    pub address: u64,
    pub address_hex: String,
    pub address_symbol: Option<String>,
    pub access_kind: Option<String>,
    pub fault_va: Option<u64>,
    pub registers: Option<DumpRegisters>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DumpModule {
    pub name: String,
    pub path: String,
    pub base: u64,
    pub size: u64,
    pub end: u64,
    pub pdb_file: Option<String>,
    pub pdb_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DumpStackFrame {
    pub address: u64,
    pub module: Option<String>,
    pub rva: Option<u32>,
    pub symbol: Option<String>,
    pub offset: Option<u32>,
    pub file: Option<String>,
    pub line: Option<u32>,
    pub formatted: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DumpThread {
    pub tid: u32,
    pub suspend_count: u32,
    pub priority: u32,
    pub teb: u64,
    pub is_crashing_thread: bool,
    pub registers: Option<DumpRegisters>,
    pub stack_start: Option<u64>,
    pub stack_size: Option<u64>,
    pub frames: Vec<DumpStackFrame>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DumpHandle {
    pub handle: u64,
    pub type_name: String,
    pub object_name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DumpReport {
    pub path: String,
    pub file_bytes: u64,
    pub os: Option<String>,
    pub cpu: Option<String>,
    pub exception: Option<ExceptionSummary>,
    pub thread_count: usize,
    pub module_count: usize,
    pub handle_count: usize,
    pub memory_range_count: usize,
    pub modules: Vec<DumpModule>,
    pub threads: Vec<DumpThread>,
    pub handles: Vec<DumpHandle>,
}

/// Cached per-module PE + PDB resolver for fast minidump symbolization.
pub struct ModuleSymbolCache {
    sym_paths: Vec<PathBuf>,
    loaded: HashMap<String, Option<SymbolIndex>>,
}

impl ModuleSymbolCache {
    pub fn new(sym_paths: Vec<PathBuf>) -> Self {
        Self {
            sym_paths,
            loaded: HashMap::new(),
        }
    }

    pub fn resolve(
        &mut self,
        mod_path: &str,
        mod_name: &str,
        pdb_file: Option<&str>,
        rva: u32,
        with_lines: bool,
    ) -> Option<occam_bin::ResolvedSymbol> {
        let key = mod_path.to_ascii_lowercase();
        if !self.loaded.contains_key(&key) {
            let index = self.try_load_module(mod_path, mod_name, pdb_file);
            self.loaded.insert(key.clone(), index);
        }
        self.loaded
            .get(&key)
            .and_then(|opt| opt.as_ref())
            .and_then(|idx| idx.resolve_rva(rva, with_lines))
    }

    fn try_load_module(
        &self,
        mod_path: &str,
        mod_name: &str,
        pdb_file: Option<&str>,
    ) -> Option<SymbolIndex> {
        let pe_path = self.find_file(mod_path, mod_name);
        let pdb_path = pdb_file.and_then(|p| {
            let fname = Path::new(p)
                .file_name()
                .map(|f| f.to_string_lossy().into_owned())
                .unwrap_or_else(|| p.to_string());
            self.find_file(p, &fname)
        });

        if let Some(pe_p) = pe_path
            && let Ok(pe) = PeBinary::load(&pe_p)
            && let Ok(idx) = SymbolIndex::load(&pe, pdb_path.as_deref())
        {
            return Some(idx);
        }
        if let Some(pdb_p) = pdb_path
            && let Ok(idx) = SymbolIndex::load_pdb_only(&pdb_p)
        {
            return Some(idx);
        }
        None
    }

    fn find_file(&self, full_path: &str, file_name: &str) -> Option<PathBuf> {
        let direct = PathBuf::from(full_path);
        if direct.is_file() {
            return Some(direct);
        }
        for dir in &self.sym_paths {
            let cand = dir.join(file_name);
            if cand.is_file() {
                return Some(cand);
            }
        }
        None
    }
}

/// Structurally validate a diagnostic minidump before promoting `.part` -> `.dmp`.
pub fn validate_diagnostic_mdmp(path: impl AsRef<Path>) -> Result<serde_json::Value> {
    let path = path.as_ref();
    let meta =
        std::fs::metadata(path).with_context(|| format!("failed to stat {}", path.display()))?;
    let dump = Minidump::read_path(path)
        .with_context(|| format!("invalid minidump {}", path.display()))?;

    let threads = dump
        .get_stream::<MinidumpThreadList<'_>>()
        .context("missing ThreadList stream")?;
    let modules = dump
        .get_stream::<MinidumpModuleList>()
        .context("missing ModuleList stream")?;
    let mem = dump
        .get_stream::<MinidumpMemoryList<'_>>()
        .context("missing MemoryList stream")?;
    let handles = dump
        .get_stream::<MinidumpHandleDataStream>()
        .context("missing HandleData stream")?;

    if threads.threads.is_empty() || modules.by_addr().count() == 0 {
        bail!(
            "empty ThreadList ({}) or ModuleList ({})",
            threads.threads.len(),
            modules.by_addr().count()
        );
    }

    Ok(serde_json::json!({
        "bytes": meta.len(),
        "thread_count": threads.threads.len(),
        "module_count": modules.by_addr().count(),
        "memory_ranges": mem.iter().count(),
        "handle_count": handles.handles.len(),
    }))
}

pub fn inspect_minidump(path: impl AsRef<Path>, opts: &InspectOptions) -> Result<DumpReport> {
    let path = path.as_ref();
    let file_bytes = std::fs::metadata(path)
        .with_context(|| format!("failed to stat minidump {}", path.display()))?
        .len();
    let dump = Minidump::read_path(path)
        .with_context(|| format!("failed to parse minidump {}", path.display()))?;

    let sys_info = dump.get_stream::<MinidumpSystemInfo>().ok();
    let os = sys_info.as_ref().map(|s| format!("{:?}", s.os));
    let cpu = sys_info.as_ref().map(|s| format!("{:?}", s.cpu));

    let mut modules = Vec::new();
    if let Ok(ml) = dump.get_stream::<MinidumpModuleList>() {
        for m in ml.by_addr() {
            let full = m.code_file().into_owned();
            let name = Path::new(&full)
                .file_name()
                .map(|f| f.to_string_lossy().into_owned())
                .unwrap_or_else(|| full.clone());
            let base = m.base_address();
            let size = m.size();
            modules.push(DumpModule {
                name,
                path: full,
                base,
                size,
                end: base.saturating_add(size),
                pdb_file: m.debug_file().map(|s| s.into_owned()),
                pdb_id: m.debug_identifier().map(|id| id.to_string()),
            });
        }
    }

    let mut sym_cache = ModuleSymbolCache::new(opts.sym_paths.clone());
    let max_frames = if opts.max_frames == 0 {
        64
    } else {
        opts.max_frames
    };

    let memory_list = dump.get_memory();
    let memory_range_count = memory_list
        .as_ref()
        .map(|m| m.by_addr().count())
        .unwrap_or(0);

    // Parse exception stream if present.
    let exc_stream = dump.get_stream::<MinidumpException>().ok();
    let crashing_tid = exc_stream.as_ref().map(|e| e.thread_id);
    let exception = exc_stream.as_ref().map(|exc| {
        let code = exc.raw.exception_record.exception_code;
        let addr = exc.raw.exception_record.exception_address;
        let exc_ctx = sys_info
            .as_ref()
            .and_then(|si| exc.context(si, None))
            .and_then(|c| extract_registers(&c));
        let (access_kind, fault_va) = if (code == 0xC000_0005 || code == 0xC000_0006)
            && exc.raw.exception_record.number_parameters >= 2
        {
            let kind = match exc.raw.exception_record.exception_information[0] {
                0 => "read",
                1 => "write",
                8 => "execute",
                _ => "other",
            };
            (
                Some(kind.to_string()),
                Some(exc.raw.exception_record.exception_information[1]),
            )
        } else {
            (None, None)
        };
        let addr_frame = symbolize_addr(addr, &modules, &mut sym_cache, opts.with_lines);
        ExceptionSummary {
            thread_id: exc.thread_id,
            code,
            code_hex: format!("0x{code:08x}"),
            code_name: exception_code_name(code).to_string(),
            address: addr,
            address_hex: format!("0x{addr:016x}"),
            address_symbol: Some(addr_frame.formatted),
            access_kind,
            fault_va,
            registers: exc_ctx,
        }
    });

    // Parse threads + unwind/scan stacks.
    let mut threads = Vec::new();
    if let Ok(tl) = dump.get_stream::<MinidumpThreadList<'_>>() {
        for t in &tl.threads {
            let tid = t.raw.thread_id;
            let is_crashing = crashing_tid == Some(tid);
            let ctx_opt = sys_info.as_ref().and_then(|si| {
                if is_crashing {
                    exc_stream
                        .as_ref()
                        .and_then(|e| e.context(si, None))
                        .or_else(|| t.context(si, None))
                } else {
                    t.context(si, None)
                }
            });
            let regs = ctx_opt.as_deref().and_then(extract_registers);
            let stack_mem = memory_list.as_ref().and_then(|ml| t.stack_memory(ml));
            let stack_start = stack_mem.as_ref().map(|m| m.base_address());
            let stack_size = stack_mem.as_ref().map(|m| m.size());

            let mut frames = Vec::new();
            if let Some(ref r) = regs {
                if r.rip != 0 {
                    frames.push(symbolize_addr(
                        r.rip,
                        &modules,
                        &mut sym_cache,
                        opts.with_lines,
                    ));
                }
                if let Some(sm) = stack_mem.as_ref() {
                    let bytes = sm.bytes();
                    let start_off = r
                        .rsp
                        .saturating_sub(sm.base_address())
                        .min(bytes.len() as u64) as usize
                        & !7usize;
                    let scan_end = bytes.len().min(start_off.saturating_add(64 * 1024));
                    let mut off = start_off;
                    while off + 8 <= scan_end && frames.len() < max_frames {
                        let candidate = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
                        if find_module(&modules, candidate).is_some() {
                            // Deduplicate immediately repeated addresses.
                            if frames.last().map(|f| f.address) != Some(candidate) {
                                frames.push(symbolize_addr(
                                    candidate,
                                    &modules,
                                    &mut sym_cache,
                                    opts.with_lines,
                                ));
                            }
                        }
                        off += 8;
                    }
                }
            }

            threads.push(DumpThread {
                tid,
                suspend_count: t.raw.suspend_count,
                priority: t.raw.priority,
                teb: t.raw.teb,
                is_crashing_thread: is_crashing,
                registers: regs,
                stack_start,
                stack_size,
                frames,
            });
        }
    }

    // Parse handles.
    let mut handles = Vec::new();
    if let Ok(hd) = dump.get_stream::<MinidumpHandleDataStream>() {
        for h in &hd.handles {
            handles.push(DumpHandle {
                handle: h.raw.handle().copied().unwrap_or(0),
                type_name: h.type_name.clone().unwrap_or_default(),
                object_name: h.object_name.clone().unwrap_or_default(),
            });
        }
    }

    Ok(DumpReport {
        path: path.display().to_string(),
        file_bytes,
        os,
        cpu,
        exception,
        thread_count: threads.len(),
        module_count: modules.len(),
        handle_count: handles.len(),
        memory_range_count,
        modules,
        threads,
        handles,
    })
}

fn extract_registers(ctx: &MinidumpContext) -> Option<DumpRegisters> {
    let MinidumpRawContext::Amd64(c) = &ctx.raw else {
        return None;
    };
    let _ = matches!(ctx.valid, MinidumpContextValidity::All);
    Some(DumpRegisters {
        rip: c.rip,
        rsp: c.rsp,
        rbp: c.rbp,
        rax: c.rax,
        rbx: c.rbx,
        rcx: c.rcx,
        rdx: c.rdx,
        rsi: c.rsi,
        rdi: c.rdi,
        r8: c.r8,
        r9: c.r9,
        r10: c.r10,
        r11: c.r11,
        r12: c.r12,
        r13: c.r13,
        r14: c.r14,
        r15: c.r15,
        eflags: c.eflags,
    })
}

fn find_module(modules: &[DumpModule], addr: u64) -> Option<&DumpModule> {
    let idx = modules.partition_point(|m| m.base <= addr);
    if idx == 0 {
        return None;
    }
    let m = &modules[idx - 1];
    if addr >= m.base && addr < m.end {
        Some(m)
    } else {
        None
    }
}

pub(crate) fn symbolize_addr(
    addr: u64,
    modules: &[DumpModule],
    cache: &mut ModuleSymbolCache,
    with_lines: bool,
) -> DumpStackFrame {
    if let Some(m) = find_module(modules, addr) {
        let rva = (addr - m.base) as u32;
        if let Some(sym) = cache.resolve(&m.path, &m.name, m.pdb_file.as_deref(), rva, with_lines) {
            let loc = match (&sym.file, sym.line) {
                (Some(f), Some(l)) => format!(" ({f}:{l})"),
                _ => String::new(),
            };
            let formatted = if sym.offset == 0 {
                format!("{}!{}{loc}", m.name, sym.name)
            } else {
                format!("{}!{}+0x{:x}{loc}", m.name, sym.name, sym.offset)
            };
            return DumpStackFrame {
                address: addr,
                module: Some(m.name.clone()),
                rva: Some(rva),
                symbol: Some(sym.name),
                offset: Some(sym.offset),
                file: sym.file,
                line: sym.line,
                formatted,
            };
        }
        return DumpStackFrame {
            address: addr,
            module: Some(m.name.clone()),
            rva: Some(rva),
            symbol: None,
            offset: None,
            file: None,
            line: None,
            formatted: format!("{}+0x{rva:x}", m.name),
        };
    }
    DumpStackFrame {
        address: addr,
        module: None,
        rva: None,
        symbol: None,
        offset: None,
        file: None,
        line: None,
        formatted: format!("0x{addr:016x}"),
    }
}
