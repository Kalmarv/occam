//! Windows live capture: out-of-process `MiniDumpWriteDump(0x00021004)`, live `~*k` thread stacks,
//! and second-chance exception catcher (passes all first-chance exceptions back to target).

use std::ffi::{OsStr, c_void};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};
use std::time::Instant;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{
    CloseHandle, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED, HANDLE, INVALID_HANDLE_VALUE,
};
use windows::Win32::Storage::FileSystem::{
    CREATE_ALWAYS, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    FILE_SHARE_READ, FlushFileBuffers, GetDiskFreeSpaceExW,
};
use windows::Win32::System::Diagnostics::Debug::{
    CONTEXT, CONTEXT_FULL_AMD64, CREATE_PROCESS_DEBUG_EVENT, ContinueDebugEvent, DEBUG_EVENT,
    DebugActiveProcess, DebugActiveProcessStop, DebugSetProcessKillOnExit, EXCEPTION_DEBUG_EVENT,
    EXIT_PROCESS_DEBUG_EVENT, GetThreadContext, MINIDUMP_EXCEPTION_INFORMATION, MINIDUMP_TYPE,
    MiniDumpWriteDump, ReadProcessMemory, WaitForDebugEventEx,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, TH32CS_SNAPMODULE,
    TH32CS_SNAPMODULE32, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::Threading::{
    CreateProcessW, DEBUG_ONLY_THIS_PROCESS, GetExitCodeProcess, GetProcessTimes, OpenProcess,
    OpenThread, PROCESS_DUP_HANDLE, PROCESS_INFORMATION, PROCESS_QUERY_INFORMATION,
    PROCESS_VM_READ, ResumeThread, STARTUPINFOW, SuspendThread, THREAD_GET_CONTEXT,
    THREAD_QUERY_INFORMATION, THREAD_SUSPEND_RESUME,
};
use windows::core::{PCWSTR, PWSTR};

use crate::exception_code_name;
use crate::inspect::{
    DumpModule, DumpRegisters, DumpStackFrame, ModuleSymbolCache, symbolize_addr,
    validate_diagnostic_mdmp,
};

/// Bounded-scope diagnostic minidump flags:
/// `MiniDumpNormal (0x0)` | `MiniDumpWithHandleData (0x4)` | `MiniDumpWithThreadInfo (0x1000)`
/// | `MiniDumpIgnoreInaccessibleMemory (0x20000)`.
pub const DIAG_MINIDUMP_TYPE: u32 = 0x0002_1004;

const STILL_ACTIVE: u32 = 259;

#[derive(Clone, Debug)]
pub struct SnapshotOptions {
    pub pid: u32,
    pub output: PathBuf,
    pub min_free_bytes: u64,
    pub minidump_type: u32,
    pub expected_creation_time_100ns: Option<u64>,
}

impl SnapshotOptions {
    pub fn new(pid: u32, output: PathBuf) -> Self {
        Self {
            pid,
            output,
            min_free_bytes: 512 * 1024 * 1024,
            minidump_type: DIAG_MINIDUMP_TYPE,
            expected_creation_time_100ns: None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnapshotReceipt {
    pub pid: u32,
    pub output_path: String,
    pub debugger_attached: bool,
    pub minidump_type_hex: String,
    pub creation_time_100ns: Option<u64>,
    pub elapsed_ms: f64,
    pub bytes_written: u64,
    pub complete: bool,
    pub status: String,
    pub mdmp_summary: Option<serde_json::Value>,
}

/// Out-of-process bounded diagnostic minidump capture (zero debugger attach, atomic `.part` -> `.dmp`).
pub fn snapshot_process(opts: &SnapshotOptions) -> Result<SnapshotReceipt> {
    // 1. Check volume free space before creating any file.
    let abs_out = if opts.output.is_absolute() {
        opts.output.clone()
    } else {
        std::env::current_dir()?.join(&opts.output)
    };
    if let Some(parent) = abs_out.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let free = query_volume_free_bytes(&abs_out)?;
    if free < opts.min_free_bytes {
        bail!(
            "insufficient free space ({free} B < {} B) for {}",
            opts.min_free_bytes,
            abs_out.display()
        );
    }

    // 2. Open target with least-privilege rights (never DebugActiveProcess).
    let hproc = unsafe {
        OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_DUP_HANDLE,
            false,
            opts.pid,
        )
    }
    .with_context(|| format!("OpenProcess(pid={}) failed", opts.pid))?;
    let _proc_guard = HandleGuard(hproc);

    let ct = query_creation_time_100ns(hproc);
    if let Some(expected) = opts.expected_creation_time_100ns
        && ct != Some(expected)
    {
        bail!(
            "PID {} creation time mismatch: expected {}, observed {:?}",
            opts.pid,
            expected,
            ct
        );
    }
    let mut exit_code = 0u32;
    if unsafe { GetExitCodeProcess(hproc, &mut exit_code).is_ok() } && exit_code != STILL_ACTIVE {
        bail!(
            "target PID {} already exited (code=0x{exit_code:x})",
            opts.pid
        );
    }

    let part_path = PathBuf::from(format!("{}.part", abs_out.display()));
    let part_wide = to_wide(&part_path);
    let hfile = unsafe {
        CreateFileW(
            PCWSTR(part_wide.as_ptr()),
            (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
            FILE_SHARE_READ,
            None,
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .with_context(|| format!("CreateFileW({}) failed", part_path.display()))?;
    if hfile == INVALID_HANDLE_VALUE {
        bail!("CreateFileW returned INVALID_HANDLE_VALUE");
    }

    let t0 = Instant::now();
    let dump_res = unsafe {
        MiniDumpWriteDump(
            hproc,
            opts.pid,
            hfile,
            MINIDUMP_TYPE(opts.minidump_type as i32),
            None,
            None,
            None,
        )
    };
    let flush_res = if dump_res.is_ok() {
        unsafe { FlushFileBuffers(hfile) }
    } else {
        Ok(())
    };
    unsafe {
        let _ = CloseHandle(hfile);
    }
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    dump_res.with_context(|| format!("MiniDumpWriteDump(pid={}) failed", opts.pid))?;
    flush_res.context("FlushFileBuffers failed")?;

    let summary = validate_diagnostic_mdmp(&part_path)
        .context("written .part file failed structural MDMP validation")?;
    let bytes_written = std::fs::metadata(&part_path)?.len();
    std::fs::rename(&part_path, &abs_out).with_context(|| {
        format!(
            "failed to promote {} -> {}",
            part_path.display(),
            abs_out.display()
        )
    })?;

    Ok(SnapshotReceipt {
        pid: opts.pid,
        output_path: abs_out.display().to_string(),
        debugger_attached: false,
        minidump_type_hex: format!("0x{:08x}", opts.minidump_type),
        creation_time_100ns: ct,
        elapsed_ms: (elapsed_ms * 1000.0).round() / 1000.0,
        bytes_written,
        complete: true,
        status: "complete".to_string(),
        mdmp_summary: Some(summary),
    })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LiveThreadStack {
    pub tid: u32,
    pub rip: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub frames: Vec<DumpStackFrame>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LiveStackReport {
    pub pid: u32,
    pub module_count: usize,
    pub thread_count: usize,
    pub modules: Vec<DumpModule>,
    pub threads: Vec<LiveThreadStack>,
}

/// A PE image mapped into the target without the loader (manual mapping, function tables from
/// `RtlAddFunctionTable`): absent from the module list, so the stack walker needs its file for
/// `.pdata` and where it is mapped.
#[derive(Clone, Debug)]
pub struct ExtraImage {
    pub path: PathBuf,
    pub base: u64,
}

/// Capture live `~*k` symbolized stacks for all threads of `pid` without attaching a debugger.
/// `extra` images are unwound with their own `.pdata` and named like loaded modules.
pub fn capture_live_stacks(
    pid: u32,
    sym_paths: Vec<PathBuf>,
    max_frames: usize,
    with_lines: bool,
    extra: &[ExtraImage],
) -> Result<LiveStackReport> {
    let hproc = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid) }
        .with_context(|| format!("OpenProcess(pid={pid}) failed"))?;
    let _proc_guard = HandleGuard(hproc);

    let tables = ExtraTables::install(extra)?;
    let mut modules = enumerate_process_modules(pid)?;
    tables.add_modules(&mut modules);
    let tids = enumerate_process_threads(pid)?;
    let dbghelp = DbgHelpWalker::load()?;
    let mut sym_cache = ModuleSymbolCache::new(sym_paths);
    let max_f = if max_frames == 0 { 64 } else { max_frames };

    let mut threads = Vec::with_capacity(tids.len());
    for tid in tids {
        if let Ok(stack) = capture_single_thread_stack(
            hproc,
            tid,
            &modules,
            &dbghelp,
            &mut sym_cache,
            max_f,
            with_lines,
        ) {
            threads.push(stack);
        }
    }

    Ok(LiveStackReport {
        pid,
        module_count: modules.len(),
        thread_count: threads.len(),
        modules,
        threads,
    })
}

#[derive(Clone, Debug)]
pub struct CatchOptions {
    pub command: Vec<String>,
    pub pid: Option<u32>,
    pub dump_out: Option<PathBuf>,
    pub sym_paths: Vec<PathBuf>,
    pub max_frames: usize,
    pub with_lines: bool,
    /// Images mapped without the loader, unwound as in [`capture_live_stacks`].
    pub extra: Vec<ExtraImage>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CatchReport {
    pub pid: u32,
    pub caught_crash: bool,
    pub exit_code: Option<u32>,
    pub first_chance_exceptions_passed: u64,
    pub exception_code: Option<u32>,
    pub exception_code_hex: Option<String>,
    pub exception_name: Option<String>,
    pub exception_address: Option<u64>,
    pub faulting_tid: Option<u32>,
    pub access_kind: Option<String>,
    pub fault_va: Option<u64>,
    pub registers: Option<DumpRegisters>,
    pub faulting_stack: Vec<DumpStackFrame>,
    pub dump_path: Option<String>,
}

/// Launch a command (or attach to `--pid`) under a minimal second-chance crash catcher.
/// Every first-chance exception is passed straight back to the target (`DBG_EXCEPTION_NOT_HANDLED`).
pub fn catch_crash(opts: &CatchOptions) -> Result<CatchReport> {
    let tables = ExtraTables::install(&opts.extra)?;
    let (pid, hproc_owned, _hthread_owned) = if let Some(pid) = opts.pid {
        unsafe { DebugActiveProcess(pid) }
            .with_context(|| format!("DebugActiveProcess(pid={pid}) failed"))?;
        let _ = unsafe { DebugSetProcessKillOnExit(false) };
        let h = unsafe {
            OpenProcess(
                PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_DUP_HANDLE,
                false,
                pid,
            )
        }
        .with_context(|| format!("OpenProcess(pid={pid}) failed"))?;
        (pid, Some(HandleGuard(h)), None)
    } else {
        if opts.command.is_empty() {
            bail!("either --pid or a target command is required");
        }
        let cmdline = build_command_line(&opts.command);
        let mut cmd_wide = to_wide_str(&cmdline);
        let si = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            ..Default::default()
        };
        let mut pi = PROCESS_INFORMATION::default();
        unsafe {
            CreateProcessW(
                PCWSTR::null(),
                Some(PWSTR(cmd_wide.as_mut_ptr())),
                None,
                None,
                false,
                DEBUG_ONLY_THIS_PROCESS,
                None,
                PCWSTR::null(),
                &si,
                &mut pi,
            )
        }
        .with_context(|| format!("CreateProcessW({cmdline}) failed"))?;
        let _ = unsafe { DebugSetProcessKillOnExit(true) };
        (
            pi.dwProcessId,
            Some(HandleGuard(pi.hProcess)),
            Some(HandleGuard(pi.hThread)),
        )
    };

    let mut report = CatchReport {
        pid,
        caught_crash: false,
        exit_code: None,
        first_chance_exceptions_passed: 0,
        exception_code: None,
        exception_code_hex: None,
        exception_name: None,
        exception_address: None,
        faulting_tid: None,
        access_kind: None,
        fault_va: None,
        registers: None,
        faulting_stack: Vec::new(),
        dump_path: None,
    };

    let hproc = hproc_owned.as_ref().unwrap().0;
    let dbghelp = DbgHelpWalker::load().ok();
    let max_f = if opts.max_frames == 0 {
        64
    } else {
        opts.max_frames
    };

    let mut event = DEBUG_EVENT::default();
    let mut seen_initial_bp = false;
    loop {
        if unsafe { WaitForDebugEventEx(&mut event, u32::MAX).is_err() } {
            break;
        }
        let mut continue_status = DBG_CONTINUE;
        match event.dwDebugEventCode {
            CREATE_PROCESS_DEBUG_EVENT => {
                let hfile = unsafe { event.u.CreateProcessInfo.hFile };
                if !hfile.is_invalid() {
                    unsafe {
                        let _ = CloseHandle(hfile);
                    }
                }
            }
            EXIT_PROCESS_DEBUG_EVENT => {
                let code = unsafe { event.u.ExitProcess.dwExitCode };
                report.exit_code = Some(code);
                let _ = unsafe {
                    ContinueDebugEvent(event.dwProcessId, event.dwThreadId, DBG_CONTINUE)
                };
                break;
            }
            EXCEPTION_DEBUG_EVENT => {
                let info = unsafe { event.u.Exception };
                let code = info.ExceptionRecord.ExceptionCode.0 as u32;
                let first_chance = info.dwFirstChance != 0;

                // Loader's initial breakpoint (0x80000003) must be continued with DBG_CONTINUE.
                if first_chance && code == 0x8000_0003 && !seen_initial_bp {
                    seen_initial_bp = true;
                    continue_status = DBG_CONTINUE;
                } else if first_chance {
                    // Pass EVERY first-chance exception directly back to the target!
                    report.first_chance_exceptions_passed += 1;
                    continue_status = DBG_EXCEPTION_NOT_HANDLED;
                } else {
                    // Second-chance unhandled fatal exception!
                    report.caught_crash = true;
                    report.exception_code = Some(code);
                    report.exception_code_hex = Some(format!("0x{code:08x}"));
                    report.exception_name = Some(exception_code_name(code).to_string());
                    report.exception_address = Some(info.ExceptionRecord.ExceptionAddress as u64);
                    report.faulting_tid = Some(event.dwThreadId);

                    if (code == 0xC000_0005 || code == 0xC000_0006)
                        && info.ExceptionRecord.NumberParameters >= 2
                    {
                        let kind = match info.ExceptionRecord.ExceptionInformation[0] {
                            0 => "read",
                            1 => "write",
                            8 => "execute",
                            _ => "other",
                        };
                        report.access_kind = Some(kind.to_string());
                        report.fault_va = Some(info.ExceptionRecord.ExceptionInformation[1] as u64);
                    }

                    // Capture faulting thread registers + stack.
                    if let Ok(mut modules) = enumerate_process_modules(event.dwProcessId)
                        && let Some(ref walker) = dbghelp
                    {
                        tables.add_modules(&mut modules);
                        let mut sym_cache = ModuleSymbolCache::new(opts.sym_paths.clone());
                        if let Ok((regs, frames)) = capture_suspended_thread(
                            hproc,
                            event.dwThreadId,
                            &modules,
                            walker,
                            &mut sym_cache,
                            max_f,
                            opts.with_lines,
                        ) {
                            report.registers = Some(regs);
                            report.faulting_stack = frames;
                        }
                    }

                    // Optionally write bounded diagnostic minidump with exception pointers.
                    if let Some(ref out_path) = opts.dump_out
                        && write_crash_minidump(
                            hproc,
                            event.dwProcessId,
                            event.dwThreadId,
                            out_path,
                        )
                        .is_ok()
                    {
                        report.dump_path = Some(out_path.display().to_string());
                    }

                    // Let the OS terminate the crashed process cleanly.
                    continue_status = DBG_EXCEPTION_NOT_HANDLED;
                }
            }
            _ => {}
        }

        let _ = unsafe { ContinueDebugEvent(event.dwProcessId, event.dwThreadId, continue_status) };
    }

    if opts.pid.is_some() {
        let _ = unsafe { DebugActiveProcessStop(pid) };
    }
    Ok(report)
}

fn write_crash_minidump(hproc: HANDLE, pid: u32, faulting_tid: u32, out_path: &Path) -> Result<()> {
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let wide = to_wide(out_path);
    let hfile = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
            FILE_SHARE_READ,
            None,
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }?;
    let exc_info = MINIDUMP_EXCEPTION_INFORMATION {
        ThreadId: faulting_tid,
        ExceptionPointers: std::ptr::null_mut(),
        ClientPointers: false.into(),
    };
    let res = unsafe {
        MiniDumpWriteDump(
            hproc,
            pid,
            hfile,
            MINIDUMP_TYPE(DIAG_MINIDUMP_TYPE as i32),
            Some(&exc_info),
            None,
            None,
        )
    };
    let _ = unsafe { FlushFileBuffers(hfile) };
    let _ = unsafe { CloseHandle(hfile) };
    res?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Thread & module enumeration + dbghelp StackWalk64/Ex helper
// ---------------------------------------------------------------------------

struct HandleGuard(HANDLE);
impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct SuspendGuard(HANDLE);
impl Drop for SuspendGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = ResumeThread(self.0);
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Address64 {
    offset: u64,
    segment: u16,
    mode: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct KdHelp64 {
    thread: u64,
    th_callback_stack: u32,
    th_callback_bstore: u32,
    next_callback: u32,
    frame_pointer: u32,
    ki_call_user_mode: u64,
    ke_user_callback_dispatcher: u64,
    system_range_start: u64,
    ki_user_exception_dispatcher: u64,
    stack_base: u64,
    stack_limit: u64,
    build_version: u32,
    retpoline_stub_function_table_size: u32,
    retpoline_stub_function_table: u64,
    retpoline_stub_offset: u32,
    retpoline_stub_size: u32,
    reserved0: [u64; 2],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct StackFrame64 {
    addr_pc: Address64,
    addr_return: Address64,
    addr_frame: Address64,
    addr_stack: Address64,
    addr_bstore: Address64,
    func_table_entry: *mut c_void,
    params: [u64; 4],
    far: i32,
    virtual_frame: i32,
    reserved: [u64; 3],
    kd_help: KdHelp64,
}

const IMAGE_FILE_MACHINE_AMD64: u32 = 0x8664;
const ADDR_MODE_FLAT: u32 = 3;

type StackWalk64Fn = unsafe extern "system" fn(
    machine_type: u32,
    h_process: HANDLE,
    h_thread: HANDLE,
    stack_frame: *mut StackFrame64,
    context_record: *mut c_void,
    read_memory_routine: *const c_void,
    function_table_access_routine: *const c_void,
    get_module_base_routine: *const c_void,
    translate_address: *const c_void,
) -> i32;

type SymInitializeWFn =
    unsafe extern "system" fn(h_process: HANDLE, user_search_path: *const u16, invade: i32) -> i32;
type SymCleanupFn = unsafe extern "system" fn(h_process: HANDLE) -> i32;
type FunctionTableAccessFn = unsafe extern "system" fn(h_process: HANDLE, addr: u64) -> *mut c_void;
type GetModuleBaseFn = unsafe extern "system" fn(h_process: HANDLE, addr: u64) -> u64;

/// dbghelp's own lookups, for addresses outside every extra image.
static DBGHELP_LOOKUPS: OnceLock<(FunctionTableAccessFn, GetModuleBaseFn)> = OnceLock::new();

/// `IMAGE_RUNTIME_FUNCTION_ENTRY`: what `StackWalk64` takes from a function table lookup.
#[repr(C)]
#[derive(Clone, Copy)]
struct RawRuntimeFunction {
    begin: u32,
    end: u32,
    unwind: u32,
}

/// One extra image's mapped range, `.pdata` (sorted by `begin`) and file.
struct ExtraTable {
    base: u64,
    end: u64,
    funcs: Vec<RawRuntimeFunction>,
    pe: occam_bin::PeBinary,
}

impl ExtraTable {
    /// The file's bytes for `len` bytes at `rva`, when all of them are headers or read-only
    /// data (where unwind info lives, and what a manual mapper may wipe or never map).
    fn file_bytes(&self, rva: u32, len: usize) -> Option<&[u8]> {
        let pe = &self.pe;
        let first = pe.sections.iter().map(|s| s.virtual_address).min()?;
        if (rva as usize).saturating_add(len) <= first as usize {
            return pe.data.get(rva as usize..rva as usize + len);
        }
        let sec = pe.section_for_rva(rva)?;
        // IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_WRITE: code and data come from the target.
        if sec.characteristics & (0x2000_0000 | 0x8000_0000) != 0 {
            return None;
        }
        pe.slice_at_rva(rva, len).filter(|b| b.len() == len)
    }
}

/// The extra images the walker's callbacks consult (callbacks take no context argument).
static EXTRA_TABLES: RwLock<Vec<ExtraTable>> = RwLock::new(Vec::new());

/// Extra images installed for one capture, as modules to name frames with; removed from the
/// walker again on drop.
struct ExtraTables(Vec<DumpModule>);

impl ExtraTables {
    /// Read each image's file and `.pdata` and publish them to the walker.
    fn install(extra: &[ExtraImage]) -> Result<Self> {
        let mut tables = Vec::with_capacity(extra.len());
        let mut modules = Vec::with_capacity(extra.len());
        for x in extra {
            let pe = occam_bin::PeBinary::load(&x.path)
                .with_context(|| format!("reading {}", x.path.display()))?;
            let size = pe.size_of_image as u64;
            let mut funcs: Vec<RawRuntimeFunction> = pe
                .pdata
                .iter()
                .map(|f| RawRuntimeFunction {
                    begin: f.begin_rva,
                    end: f.end_rva,
                    unwind: f.unwind_rva,
                })
                .collect();
            funcs.sort_by_key(|f| f.begin);
            tables.push(ExtraTable {
                base: x.base,
                end: x.base.saturating_add(size),
                funcs,
                pe,
            });
            let name = x
                .path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| x.path.display().to_string());
            modules.push(DumpModule {
                name,
                path: x.path.display().to_string(),
                base: x.base,
                size,
                end: x.base.saturating_add(size),
                pdb_file: None,
                pdb_id: None,
            });
        }
        *EXTRA_TABLES.write().unwrap_or_else(|e| e.into_inner()) = tables;
        Ok(Self(modules))
    }

    /// Put the extra images in `modules`, in place of any module they overlap.
    fn add_modules(&self, modules: &mut Vec<DumpModule>) {
        for x in &self.0 {
            modules.retain(|m| m.end <= x.base || m.base >= x.end);
            modules.push(x.clone());
        }
        modules.sort_by_key(|m| m.base);
    }
}

impl Drop for ExtraTables {
    fn drop(&mut self) {
        EXTRA_TABLES
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }
}

/// `StackWalk64`'s function table lookup: an extra image's own `.pdata` (null inside it for
/// a leaf function, which has no entry), else dbghelp's.
unsafe extern "system" fn function_table_access(h_process: HANDLE, addr: u64) -> *mut c_void {
    if let Ok(tables) = EXTRA_TABLES.read()
        && let Some(t) = tables.iter().find(|t| addr >= t.base && addr < t.end)
    {
        let rva = (addr - t.base) as u32;
        let i = t.funcs.partition_point(|f| f.begin <= rva);
        // The entry lives in `EXTRA_TABLES` until the capture ends.
        return match i.checked_sub(1).map(|i| &t.funcs[i]) {
            Some(f) if rva < f.end => f as *const RawRuntimeFunction as *mut c_void,
            _ => std::ptr::null_mut(),
        };
    }
    match DBGHELP_LOOKUPS.get() {
        Some((fta, _)) => unsafe { fta(h_process, addr) },
        None => std::ptr::null_mut(),
    }
}

/// `StackWalk64`'s memory reads: an extra image's headers and read-only data (its unwind info)
/// from its file, everything else from the target.
unsafe extern "system" fn read_memory(
    h_process: HANDLE,
    addr: u64,
    buf: *mut c_void,
    size: u32,
    read: *mut u32,
) -> i32 {
    if let Ok(tables) = EXTRA_TABLES.read()
        && let Some(t) = tables.iter().find(|t| addr >= t.base && addr < t.end)
        && let Some(bytes) = t.file_bytes((addr - t.base) as u32, size as usize)
    {
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf as *mut u8, bytes.len());
            *read = size;
        }
        return 1;
    }
    let mut n = 0usize;
    let ok = unsafe {
        ReadProcessMemory(
            h_process,
            addr as *const c_void,
            buf,
            size as usize,
            Some(&mut n),
        )
    };
    unsafe { *read = n as u32 };
    ok.is_ok() as i32
}

/// `StackWalk64`'s module base lookup: an extra image's base, else dbghelp's.
unsafe extern "system" fn module_base(h_process: HANDLE, addr: u64) -> u64 {
    if let Ok(tables) = EXTRA_TABLES.read()
        && let Some(t) = tables.iter().find(|t| addr >= t.base && addr < t.end)
    {
        return t.base;
    }
    match DBGHELP_LOOKUPS.get() {
        Some((_, gmb)) => unsafe { gmb(h_process, addr) },
        None => 0,
    }
}

pub struct DbgHelpWalker {
    stack_walk64: StackWalk64Fn,
    sym_initialize_w: SymInitializeWFn,
    sym_cleanup: SymCleanupFn,
}

impl DbgHelpWalker {
    pub fn load() -> Result<Self> {
        let wide = to_wide_str("dbghelp.dll");
        let hmod =
            unsafe { LoadLibraryW(PCWSTR(wide.as_ptr())) }.context("failed to load dbghelp.dll")?;
        let sw = unsafe { GetProcAddress(hmod, windows::core::s!("StackWalk64")) }
            .context("StackWalk64 not found in dbghelp.dll")?;
        let fta = unsafe { GetProcAddress(hmod, windows::core::s!("SymFunctionTableAccess64")) }
            .context("SymFunctionTableAccess64 not found in dbghelp.dll")?;
        let gmb = unsafe { GetProcAddress(hmod, windows::core::s!("SymGetModuleBase64")) }
            .context("SymGetModuleBase64 not found in dbghelp.dll")?;
        let si = unsafe { GetProcAddress(hmod, windows::core::s!("SymInitializeW")) }
            .context("SymInitializeW not found in dbghelp.dll")?;
        let sc = unsafe { GetProcAddress(hmod, windows::core::s!("SymCleanup")) }
            .context("SymCleanup not found in dbghelp.dll")?;

        DBGHELP_LOOKUPS.get_or_init(|| unsafe {
            (
                std::mem::transmute::<unsafe extern "system" fn() -> isize, FunctionTableAccessFn>(
                    fta,
                ),
                std::mem::transmute::<unsafe extern "system" fn() -> isize, GetModuleBaseFn>(gmb),
            )
        });
        Ok(Self {
            stack_walk64: unsafe {
                std::mem::transmute::<unsafe extern "system" fn() -> isize, StackWalk64Fn>(sw)
            },
            sym_initialize_w: unsafe {
                std::mem::transmute::<unsafe extern "system" fn() -> isize, SymInitializeWFn>(si)
            },
            sym_cleanup: unsafe {
                std::mem::transmute::<unsafe extern "system" fn() -> isize, SymCleanupFn>(sc)
            },
        })
    }

    pub fn walk_thread_ips(
        &self,
        hproc: HANDLE,
        hthread: HANDLE,
        ctx: &mut CONTEXT,
        max_frames: usize,
    ) -> Vec<u64> {
        unsafe {
            let _ = (self.sym_initialize_w)(hproc, std::ptr::null(), 1);
        }
        let mut frame = StackFrame64 {
            addr_pc: Address64 {
                offset: ctx.Rip,
                segment: 0,
                mode: ADDR_MODE_FLAT,
            },
            addr_frame: Address64 {
                offset: ctx.Rbp,
                segment: 0,
                mode: ADDR_MODE_FLAT,
            },
            addr_stack: Address64 {
                offset: ctx.Rsp,
                segment: 0,
                mode: ADDR_MODE_FLAT,
            },
            ..Default::default()
        };

        let mut ips = Vec::with_capacity(max_frames.min(64));
        for _ in 0..max_frames {
            let ok = unsafe {
                (self.stack_walk64)(
                    IMAGE_FILE_MACHINE_AMD64,
                    hproc,
                    hthread,
                    &mut frame,
                    ctx as *mut CONTEXT as *mut c_void,
                    read_memory as *const c_void,
                    function_table_access as *const c_void,
                    module_base as *const c_void,
                    std::ptr::null(),
                )
            };
            if ok == 0 || frame.addr_pc.offset == 0 {
                break;
            }
            ips.push(frame.addr_pc.offset);
        }
        unsafe {
            let _ = (self.sym_cleanup)(hproc);
        }
        ips
    }
}

fn capture_single_thread_stack(
    hproc: HANDLE,
    tid: u32,
    modules: &[DumpModule],
    walker: &DbgHelpWalker,
    sym_cache: &mut ModuleSymbolCache,
    max_frames: usize,
    with_lines: bool,
) -> Result<LiveThreadStack> {
    let hthread = unsafe {
        OpenThread(
            THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
            false,
            tid,
        )
    }?;
    let _tguard = HandleGuard(hthread);

    let prev = unsafe { SuspendThread(hthread) };
    if prev == u32::MAX {
        bail!("SuspendThread(tid={tid}) failed");
    }
    let _sguard = SuspendGuard(hthread);

    #[repr(C, align(16))]
    struct AlignedContext(CONTEXT);
    let mut aligned = AlignedContext(CONTEXT::default());
    aligned.0.ContextFlags = CONTEXT_FULL_AMD64;
    unsafe { GetThreadContext(hthread, &mut aligned.0) }?;

    let rip = aligned.0.Rip;
    let rsp = aligned.0.Rsp;
    let rbp = aligned.0.Rbp;
    let ips = walker.walk_thread_ips(hproc, hthread, &mut aligned.0, max_frames);
    drop(_sguard);

    let frames = ips
        .into_iter()
        .map(|ip| symbolize_addr(ip, modules, sym_cache, with_lines))
        .collect();

    Ok(LiveThreadStack {
        tid,
        rip,
        rsp,
        rbp,
        frames,
    })
}

fn capture_suspended_thread(
    hproc: HANDLE,
    tid: u32,
    modules: &[DumpModule],
    walker: &DbgHelpWalker,
    sym_cache: &mut ModuleSymbolCache,
    max_frames: usize,
    with_lines: bool,
) -> Result<(DumpRegisters, Vec<DumpStackFrame>)> {
    let hthread = unsafe { OpenThread(THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, false, tid) }?;
    let _tguard = HandleGuard(hthread);

    #[repr(C, align(16))]
    struct AlignedContext(CONTEXT);
    let mut aligned = AlignedContext(CONTEXT::default());
    aligned.0.ContextFlags = CONTEXT_FULL_AMD64;
    unsafe { GetThreadContext(hthread, &mut aligned.0) }?;

    let c = &aligned.0;
    let regs = DumpRegisters {
        rip: c.Rip,
        rsp: c.Rsp,
        rbp: c.Rbp,
        rax: c.Rax,
        rbx: c.Rbx,
        rcx: c.Rcx,
        rdx: c.Rdx,
        rsi: c.Rsi,
        rdi: c.Rdi,
        r8: c.R8,
        r9: c.R9,
        r10: c.R10,
        r11: c.R11,
        r12: c.R12,
        r13: c.R13,
        r14: c.R14,
        r15: c.R15,
        eflags: c.EFlags,
    };

    let ips = walker.walk_thread_ips(hproc, hthread, &mut aligned.0, max_frames);
    let frames = ips
        .into_iter()
        .map(|ip| symbolize_addr(ip, modules, sym_cache, with_lines))
        .collect();
    Ok((regs, frames))
}

pub fn enumerate_process_modules(pid: u32) -> Result<Vec<DumpModule>> {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) }
        .with_context(|| format!("CreateToolhelp32Snapshot(SNAPMODULE, pid={pid}) failed"))?;
    let _guard = HandleGuard(snap);

    let mut entry = MODULEENTRY32W {
        dwSize: std::mem::size_of::<MODULEENTRY32W>() as u32,
        ..Default::default()
    };
    let mut modules = Vec::new();
    if unsafe { Module32FirstW(snap, &mut entry).is_ok() } {
        loop {
            let name = utf16_z(&entry.szModule);
            let path = utf16_z(&entry.szExePath);
            let base = entry.modBaseAddr as u64;
            let size = entry.modBaseSize as u64;
            modules.push(DumpModule {
                name,
                path,
                base,
                size,
                end: base.saturating_add(size),
                pdb_file: None,
                pdb_id: None,
            });
            if unsafe { Module32NextW(snap, &mut entry).is_err() } {
                break;
            }
        }
    }
    modules.sort_by_key(|m| m.base);
    Ok(modules)
}

pub fn enumerate_process_threads(pid: u32) -> Result<Vec<u32>> {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) }
        .context("CreateToolhelp32Snapshot(SNAPTHREAD) failed")?;
    let _guard = HandleGuard(snap);

    let mut entry = THREADENTRY32 {
        dwSize: std::mem::size_of::<THREADENTRY32>() as u32,
        ..Default::default()
    };
    let mut tids = Vec::new();
    if unsafe { Thread32First(snap, &mut entry).is_ok() } {
        loop {
            if entry.th32OwnerProcessID == pid {
                tids.push(entry.th32ThreadID);
            }
            if unsafe { Thread32Next(snap, &mut entry).is_err() } {
                break;
            }
        }
    }
    Ok(tids)
}

fn query_creation_time_100ns(hproc: HANDLE) -> Option<u64> {
    let mut ct = Default::default();
    let mut et = Default::default();
    let mut kt = Default::default();
    let mut ut = Default::default();
    if unsafe { GetProcessTimes(hproc, &mut ct, &mut et, &mut kt, &mut ut).is_ok() } {
        Some(((ct.dwHighDateTime as u64) << 32) | (ct.dwLowDateTime as u64))
    } else {
        None
    }
}

fn query_volume_free_bytes(path: &Path) -> Result<u64> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let wide = to_wide(dir);
    let mut avail = 0u64;
    let mut total = 0u64;
    let mut free = 0u64;
    unsafe {
        GetDiskFreeSpaceExW(
            PCWSTR(wide.as_ptr()),
            Some(&mut avail),
            Some(&mut total),
            Some(&mut free),
        )
    }
    .with_context(|| format!("GetDiskFreeSpaceExW({}) failed", dir.display()))?;
    Ok(avail)
}

fn to_wide(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn to_wide_str(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn utf16_z(slice: &[u16]) -> String {
    let len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..len])
}

fn build_command_line(args: &[String]) -> String {
    args.iter()
        .map(|a| {
            if a.contains([' ', '\t', '"']) || a.is_empty() {
                format!("\"{}\"", a.replace('"', "\\\""))
            } else {
                a.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extra_images_unwind_from_the_file() {
        // This test binary, "mapped" where nothing is: its unwind info must come from the file.
        let exe = std::env::current_exe().unwrap();
        let base = 0x7ff0_0000_0000u64;
        let tables = ExtraTables::install(&[ExtraImage {
            path: exe.clone(),
            base,
        }])
        .unwrap();
        let pe = occam_bin::PeBinary::load(&exe).unwrap();
        let f = pe.pdata[pe.pdata.len() / 2];
        let read = |rva: u32, len: usize| {
            let mut buf = vec![0u8; len];
            let mut n = 0u32;
            let ok = unsafe {
                read_memory(
                    HANDLE(std::ptr::null_mut()),
                    base + rva as u64,
                    buf.as_mut_ptr() as *mut c_void,
                    len as u32,
                    &mut n,
                )
            };
            (ok != 0).then(|| buf[..n as usize].to_vec())
        };
        assert_eq!(
            read(f.unwind_rva, 4).as_deref(),
            pe.slice_at_rva(f.unwind_rva, 4)
        );
        assert_eq!(read(0, 2).as_deref(), Some(&b"MZ"[..]));
        // Code is read from the target, which has nothing there.
        assert_eq!(read(f.begin_rva, 4), None);
        let mut modules = Vec::new();
        tables.add_modules(&mut modules);
        assert_eq!(modules.len(), 1);
        assert_eq!(modules[0].base, base);
        drop(tables);
        assert!(EXTRA_TABLES.read().unwrap().is_empty());
    }
}
