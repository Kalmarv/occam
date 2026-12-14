//! Windows non-admin sampling implementation using `QueryThreadCycleTime` + `SuspendThread`
//! + `GetThreadContext` + `StackWalkEx`/`StackWalk64`.

use std::collections::HashMap;
use std::ffi::{OsStr, c_void};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use occam_bin::{PeBinary, SymbolIndex};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Diagnostics::Debug::{CONTEXT, CONTEXT_FULL_AMD64, GetThreadContext};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, TH32CS_SNAPMODULE,
    TH32CS_SNAPMODULE32, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::Threading::{
    GetExitCodeProcess, OpenProcess, OpenThread, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
    ResumeThread, SuspendThread, THREAD_GET_CONTEXT, THREAD_QUERY_INFORMATION,
    THREAD_SUSPEND_RESUME,
};
use windows::Win32::System::WindowsProgramming::QueryThreadCycleTime;
use windows::core::PCWSTR;

use crate::{
    ProfileOptions, ProfileReport, ResolvedFrame, SampleRecord, aggregate_samples, write_folded,
};

const STILL_ACTIVE: u32 = 259;
const IMAGE_FILE_MACHINE_AMD64: u32 = 0x8664;
const ADDR_MODE_FLAT: u32 = 3;
const SYM_STKWALK_DEFAULT: u32 = 0;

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

#[derive(Clone, Debug)]
struct ProcModule {
    name: String,
    path: String,
    base: u64,
    end: u64,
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
struct StackFrameEx {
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
    stack_frame_size: u32,
    inline_frame_context: u32,
}

type StackWalkExFn = unsafe extern "system" fn(
    machine_type: u32,
    h_process: HANDLE,
    h_thread: HANDLE,
    stack_frame: *mut StackFrameEx,
    context_record: *mut c_void,
    read_memory_routine: *const c_void,
    function_table_access_routine: *const c_void,
    get_module_base_routine: *const c_void,
    translate_address: *const c_void,
    flags: u32,
) -> i32;

type StackWalk64Fn = unsafe extern "system" fn(
    machine_type: u32,
    h_process: HANDLE,
    h_thread: HANDLE,
    stack_frame: *mut StackFrameEx,
    context_record: *mut c_void,
    read_memory_routine: *const c_void,
    function_table_access_routine: *const c_void,
    get_module_base_routine: *const c_void,
    translate_address: *const c_void,
) -> i32;

type SymInitializeWFn =
    unsafe extern "system" fn(h_process: HANDLE, user_search_path: *const u16, invade: i32) -> i32;
type SymCleanupFn = unsafe extern "system" fn(h_process: HANDLE) -> i32;

struct SamplerDbgHelp {
    stack_walk_ex: Option<StackWalkExFn>,
    stack_walk64: StackWalk64Fn,
    sym_function_table_access64: *const c_void,
    sym_get_module_base64: *const c_void,
    sym_initialize_w: SymInitializeWFn,
    sym_cleanup: SymCleanupFn,
}

impl SamplerDbgHelp {
    fn load() -> Result<Self> {
        let wide: Vec<u16> = OsStr::new("dbghelp.dll")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let hmod =
            unsafe { LoadLibraryW(PCWSTR(wide.as_ptr())) }.context("failed to load dbghelp.dll")?;
        let sw_ex = unsafe { GetProcAddress(hmod, windows::core::s!("StackWalkEx")) }
            .map(|f| unsafe { std::mem::transmute::<_, StackWalkExFn>(f) });
        let sw64 = unsafe { GetProcAddress(hmod, windows::core::s!("StackWalk64")) }
            .context("StackWalk64 missing from dbghelp.dll")?;
        let fta = unsafe { GetProcAddress(hmod, windows::core::s!("SymFunctionTableAccess64")) }
            .context("SymFunctionTableAccess64 missing from dbghelp.dll")?;
        let gmb = unsafe { GetProcAddress(hmod, windows::core::s!("SymGetModuleBase64")) }
            .context("SymGetModuleBase64 missing from dbghelp.dll")?;
        let si = unsafe { GetProcAddress(hmod, windows::core::s!("SymInitializeW")) }
            .context("SymInitializeW missing from dbghelp.dll")?;
        let sc = unsafe { GetProcAddress(hmod, windows::core::s!("SymCleanup")) }
            .context("SymCleanup missing from dbghelp.dll")?;
        Ok(Self {
            stack_walk_ex: sw_ex,
            stack_walk64: unsafe {
                std::mem::transmute::<unsafe extern "system" fn() -> isize, StackWalk64Fn>(sw64)
            },
            sym_function_table_access64: fta as *const c_void,
            sym_get_module_base64: gmb as *const c_void,
            sym_initialize_w: unsafe {
                std::mem::transmute::<unsafe extern "system" fn() -> isize, SymInitializeWFn>(si)
            },
            sym_cleanup: unsafe {
                std::mem::transmute::<unsafe extern "system" fn() -> isize, SymCleanupFn>(sc)
            },
        })
    }

    fn walk(
        &self,
        hproc: HANDLE,
        hthread: HANDLE,
        ctx: &mut CONTEXT,
        max_depth: usize,
    ) -> Vec<u64> {
        let mut frame = StackFrameEx {
            stack_frame_size: std::mem::size_of::<StackFrameEx>() as u32,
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

        let mut ips = Vec::with_capacity(max_depth.min(64));
        for _ in 0..max_depth {
            let ok = if let Some(ex) = self.stack_walk_ex {
                unsafe {
                    ex(
                        IMAGE_FILE_MACHINE_AMD64,
                        hproc,
                        hthread,
                        &mut frame,
                        ctx as *mut CONTEXT as *mut c_void,
                        std::ptr::null(),
                        self.sym_function_table_access64,
                        self.sym_get_module_base64,
                        std::ptr::null(),
                        SYM_STKWALK_DEFAULT,
                    )
                }
            } else {
                unsafe {
                    (self.stack_walk64)(
                        IMAGE_FILE_MACHINE_AMD64,
                        hproc,
                        hthread,
                        &mut frame,
                        ctx as *mut CONTEXT as *mut c_void,
                        std::ptr::null(),
                        self.sym_function_table_access64,
                        self.sym_get_module_base64,
                        std::ptr::null(),
                    )
                }
            };
            if ok == 0 || frame.addr_pc.offset == 0 {
                break;
            }
            ips.push(frame.addr_pc.offset);
        }
        ips
    }
}

pub fn run_sampler(opts: &ProfileOptions) -> Result<ProfileReport> {
    let (report, _samples) = run_sampler_with_stop(opts, None)?;
    Ok(report)
}

/// Run the Windows CPU sampler, returning both the aggregated `ProfileReport` and raw
/// QPC-timestamped `SampleRecord`s for unified timeline export.
pub fn run_sampler_with_stop(
    opts: &ProfileOptions,
    stop_flag: Option<Arc<AtomicBool>>,
) -> Result<(ProfileReport, Vec<SampleRecord>)> {
    run_sampler_streaming(opts, stop_flag, None::<fn(&[SampleRecord])>)
}

/// Run the Windows CPU sampler, streaming newly symbolized [`SampleRecord`] batches
/// every ~250ms via `on_batch` so crash-safe WAL timelines keep live CPU stacks even on hangs.
pub fn run_sampler_streaming<F>(
    opts: &ProfileOptions,
    stop_flag: Option<Arc<AtomicBool>>,
    mut on_batch: Option<F>,
) -> Result<(ProfileReport, Vec<SampleRecord>)>
where
    F: FnMut(&[SampleRecord]),
{
    let mut child_opt: Option<Child> = None;
    let pid = if let Some(pid) = opts.pid {
        pid
    } else if !opts.command.is_empty() {
        let mut cmd = Command::new(&opts.command[0]);
        cmd.args(&opts.command[1..]);
        let child = cmd
            .spawn()
            .with_context(|| format!("failed to launch target command '{}'", opts.command[0]))?;
        let pid = child.id();
        child_opt = Some(child);
        pid
    } else {
        bail!("either --pid or a target command is required");
    };

    let hproc = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid) }
        .with_context(|| format!("OpenProcess(pid={pid}) failed"))?;
    let _proc_guard = HandleGuard(hproc);

    let dbghelp = SamplerDbgHelp::load()?;
    unsafe {
        let _ = (dbghelp.sym_initialize_w)(hproc, std::ptr::null(), 1);
    }

    let hz = opts.hz.clamp(1, 2000);
    let period = Duration::from_secs_f64(1.0 / hz as f64);
    let max_depth = if opts.max_depth == 0 {
        64
    } else {
        opts.max_depth
    };
    let qpc_freq = occam_timeline::qpc_freq();
    let start_qpc = occam_timeline::qpc_now();
    let t_start = Instant::now();
    let deadline = if opts.duration_secs > 0.0 {
        Some(t_start + Duration::from_secs_f64(opts.duration_secs.max(0.05)))
    } else {
        None
    };

    let mut prev_cycles: HashMap<u32, u64> = HashMap::new();
    let mut raw_ip_stacks: Vec<(i64, u32, Vec<u64>)> = Vec::new();
    let mut ticks = 0u64;
    let mut skipped_idle = 0u64;

    // Live symbolization caches when streaming incrementally so samples hit disk during long runs/hangs.
    let mut modules = enumerate_modules(pid).unwrap_or_default();
    let mut sym_cache: HashMap<String, Option<SymbolIndex>> = HashMap::new();
    let mut addr_cache: HashMap<u64, ResolvedFrame> = HashMap::new();
    let mut streamed_records: Vec<SampleRecord> = Vec::new();
    let mut last_stream_flush = Instant::now();
    let mut last_mod_refresh = Instant::now();

    // Warm up thread cycle baseline on tick 0 if sampling active CPU threads only.
    if !opts.all_threads {
        if let Ok(tids) = enumerate_threads(pid) {
            for tid in tids {
                if let Ok(ht) = unsafe { OpenThread(THREAD_QUERY_INFORMATION, false, tid) } {
                    let _g = HandleGuard(ht);
                    let mut c = 0u64;
                    if unsafe { QueryThreadCycleTime(ht, &mut c).is_ok() } {
                        prev_cycles.insert(tid, c);
                    }
                }
            }
        }
        std::thread::sleep(period);
    }

    while deadline.is_none_or(|dl| Instant::now() < dl) {
        if stop_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Relaxed))
        {
            break;
        }
        let tick_start = Instant::now();
        let mut exit_code = 0u32;
        if unsafe { GetExitCodeProcess(hproc, &mut exit_code).is_ok() } && exit_code != STILL_ACTIVE
        {
            break;
        }
        ticks += 1;

        let tids = match enumerate_threads(pid) {
            Ok(t) => t,
            Err(_) => break,
        };

        for tid in tids {
            let Ok(hthread) = (unsafe {
                OpenThread(
                    THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
                    false,
                    tid,
                )
            }) else {
                continue;
            };
            let _tguard = HandleGuard(hthread);

            if !opts.all_threads {
                let mut cycles = 0u64;
                if unsafe { QueryThreadCycleTime(hthread, &mut cycles).is_ok() } {
                    let prev = prev_cycles.insert(tid, cycles);
                    if prev.is_some_and(|p| cycles <= p) {
                        skipped_idle += 1;
                        continue;
                    }
                }
            }

            let sample_qpc = occam_timeline::qpc_now();
            let prev_susp = unsafe { SuspendThread(hthread) };
            if prev_susp == u32::MAX {
                continue;
            }
            let _sguard = SuspendGuard(hthread);

            #[repr(C, align(16))]
            struct AlignedContext(CONTEXT);
            let mut aligned = AlignedContext(CONTEXT::default());
            aligned.0.ContextFlags = CONTEXT_FULL_AMD64;
            if unsafe { GetThreadContext(hthread, &mut aligned.0).is_ok() } {
                let ips = dbghelp.walk(hproc, hthread, &mut aligned.0, max_depth);
                drop(_sguard);
                if !ips.is_empty() {
                    raw_ip_stacks.push((sample_qpc, tid, ips));
                }
            }
        }

        if let Some(ref mut cb) = on_batch
            && !raw_ip_stacks.is_empty()
            && last_stream_flush.elapsed() >= Duration::from_millis(250)
        {
            if last_mod_refresh.elapsed() >= Duration::from_secs(2)
                && let Ok(fresh) = enumerate_modules(pid)
                && fresh.len() != modules.len()
            {
                modules = fresh;
                addr_cache.clear();
                last_mod_refresh = Instant::now();
            }
            let batch_raw = std::mem::take(&mut raw_ip_stacks);
            let mut batch_resolved = Vec::with_capacity(batch_raw.len());
            for (ts_qpc, tid, stack) in batch_raw {
                let frames: Vec<ResolvedFrame> = stack
                    .into_iter()
                    .map(|ip| {
                        addr_cache
                            .entry(ip)
                            .or_insert_with(|| {
                                resolve_ip(
                                    ip,
                                    &modules,
                                    &opts.sym_paths,
                                    opts.raw_rva,
                                    &mut sym_cache,
                                )
                            })
                            .clone()
                    })
                    .collect();
                batch_resolved.push(SampleRecord {
                    ts_qpc,
                    tid,
                    frames,
                });
            }
            cb(&batch_resolved);
            streamed_records.extend(batch_resolved);
            last_stream_flush = Instant::now();
        }

        if stop_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Relaxed))
        {
            break;
        }

        let spent = tick_start.elapsed();
        if spent < period {
            std::thread::sleep(period - spent);
        }
    }

    // Snapshot latest module list before target potentially exits / SymCleanup.
    if let Ok(fresh) = enumerate_modules(pid)
        && !fresh.is_empty()
    {
        if fresh.len() != modules.len() {
            addr_cache.clear();
        }
        modules = fresh;
    }
    unsafe {
        let _ = (dbghelp.sym_cleanup)(hproc);
    }
    let duration_ms =
        occam_timeline::qpc_delta_to_ms(occam_timeline::qpc_now() - start_qpc, qpc_freq);

    if let Some(mut child) = child_opt {
        let _ = child.wait();
    }

    // Symbolize any remaining captured IPs offline using cached per-module PDB + PE exports.
    let mut tail_records: Vec<SampleRecord> = Vec::with_capacity(raw_ip_stacks.len());
    for (ts_qpc, tid, stack) in raw_ip_stacks {
        let frames: Vec<ResolvedFrame> = stack
            .into_iter()
            .map(|ip| {
                addr_cache
                    .entry(ip)
                    .or_insert_with(|| {
                        resolve_ip(ip, &modules, &opts.sym_paths, opts.raw_rva, &mut sym_cache)
                    })
                    .clone()
            })
            .collect();
        tail_records.push(SampleRecord {
            ts_qpc,
            tid,
            frames,
        });
    }
    if let Some(ref mut cb) = on_batch
        && !tail_records.is_empty()
    {
        cb(&tail_records);
    }
    streamed_records.extend(tail_records);

    let resolved_stacks: Vec<Vec<ResolvedFrame>> =
        streamed_records.iter().map(|r| r.frames.clone()).collect();
    let report = aggregate_samples(
        pid,
        duration_ms,
        opts,
        ticks,
        skipped_idle,
        &resolved_stacks,
    );
    if let Some(ref folded_path) = opts.folded_out {
        write_folded(folded_path, &report.folded)?;
    }
    Ok((report, streamed_records))
}

fn resolve_ip(
    ip: u64,
    modules: &[ProcModule],
    sym_paths: &[PathBuf],
    raw_rva: bool,
    cache: &mut HashMap<String, Option<SymbolIndex>>,
) -> ResolvedFrame {
    let idx = modules.partition_point(|m| m.base <= ip);
    if idx == 0 {
        return ResolvedFrame {
            module: None,
            label: format!("0x{ip:016x}"),
        };
    }
    let m = &modules[idx - 1];
    if ip < m.base || ip >= m.end {
        return ResolvedFrame {
            module: None,
            label: format!("0x{ip:016x}"),
        };
    }
    let rva = (ip - m.base) as u32;
    if raw_rva {
        return ResolvedFrame {
            module: Some(m.name.clone()),
            label: format!("{}+0x{rva:x}", m.name),
        };
    }

    let key = m.path.to_ascii_lowercase();
    if !cache.contains_key(&key) {
        let loaded = load_module_index(&m.path, &m.name, sym_paths);
        cache.insert(key.clone(), loaded);
    }
    if let Some(Some(sym_idx)) = cache.get(&key)
        && let Some(sym) = sym_idx.resolve_rva(rva, false)
    {
        return ResolvedFrame {
            module: Some(m.name.clone()),
            label: format!("{}!{}", m.name, sym.name),
        };
    }
    ResolvedFrame {
        module: Some(m.name.clone()),
        label: format!("{}+0x{rva:x}", m.name),
    }
}

fn load_module_index(path: &str, name: &str, sym_paths: &[PathBuf]) -> Option<SymbolIndex> {
    let pe_path = if Path::new(path).is_file() {
        Some(PathBuf::from(path))
    } else {
        sym_paths.iter().map(|d| d.join(name)).find(|p| p.is_file())
    }?;
    let pe = PeBinary::load(&pe_path).ok()?;
    SymbolIndex::load(&pe, None).ok()
}

fn enumerate_modules(pid: u32) -> Result<Vec<ProcModule>> {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) }?;
    let _g = HandleGuard(snap);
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
            modules.push(ProcModule {
                name,
                path,
                base,
                end: base.saturating_add(size),
            });
            if unsafe { Module32NextW(snap, &mut entry).is_err() } {
                break;
            }
        }
    }
    modules.sort_by_key(|m| m.base);
    Ok(modules)
}

fn enumerate_threads(pid: u32) -> Result<Vec<u32>> {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) }?;
    let _g = HandleGuard(snap);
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

fn utf16_z(slice: &[u16]) -> String {
    let len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..len])
}
