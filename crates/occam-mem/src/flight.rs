//! 10-second in-memory real-time ETW flight-recorder ring mode (zero disk writes during steady state).
//!
//! Runs a real-time ETW consumer (`EVENT_TRACE_REAL_TIME_MODE`) feeding a bounded QPC ring buffer
//! (`--ring-secs 10.0`) and dumps a symbolized unified QPC timeline automatically on:
//! - GPU device removal / TDR (`0x887A0006` / `0x887A0005` / `0x887A0007` or DxgKrnl TDR 540/541/547/548)
//! - Submit stall (`--stall-secs 2.0`: in-flight GPU packet or silence after submissions while process is alive)
//! - Optional target process exit (`--dump-on-exit`) or bounded wait (`--max-wait`).

use std::collections::HashSet;
use std::ffi::c_void;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE};
use windows::Win32::System::Diagnostics::Etw::{
    CloseTrace, EVENT_RECORD, EVENT_TRACE_LOGFILEW, OpenTraceW, PROCESS_TRACE_MODE_EVENT_RECORD,
    PROCESS_TRACE_MODE_RAW_TIMESTAMP, PROCESS_TRACE_MODE_REAL_TIME, PROCESSTRACE_HANDLE,
    ProcessTrace,
};
use windows::Win32::System::Threading::{
    GetExitCodeProcess, OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::core::PWSTR;

use crate::symbols::Symbolizer;
use crate::timeline::{
    EventLogEntry, FlightTriggerInfo, StalledPacketInfo, TimelineBuilder, TimelineReport,
    probe_process_alive, qpc_frequency, qpc_now, query_recent_display_event_log,
    start_timeline_session, stop_session_handle,
};
use crate::win32::{
    LightweightProcessMemory, collect_descendants, inspect_handle_lightweight,
    inspect_process_lightweight, list_processes, resolve_best_descendant,
};

/// Default `--on` trigger specification when launching a child command (`-- <APPLICATION>...`).
/// Excludes `stall` and clean `exit` so transient 2s boot/load stalls do not abort a long run
/// unless explicitly requested.
pub const DEFAULT_LAUNCH_ON: &str = "tdr,device-removed,nvlddmkm,nonzero-exit";

/// Which conditions should trigger a flight-recorder dump (`--on tdr,device-removed,nvlddmkm,nonzero-exit`, `--on all`, etc.).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlightTriggers {
    pub removal_tdr: bool,
    pub nvlddmkm: bool,
    pub stall: bool,
    pub exit: bool,
    pub nonzero_exit: bool,
}

impl Default for FlightTriggers {
    fn default() -> Self {
        Self {
            removal_tdr: true,
            nvlddmkm: true,
            stall: true,
            exit: true,
            nonzero_exit: true,
        }
    }
}

impl FlightTriggers {
    /// Default trigger set for `-- <cmd>` launches (`tdr,device-removed,nvlddmkm,nonzero-exit`).
    pub fn launch_default() -> Self {
        Self {
            removal_tdr: true,
            nvlddmkm: true,
            stall: false,
            exit: false,
            nonzero_exit: true,
        }
    }

    /// Parses `all` or a comma-separated list from
    /// `{tdr, device-removed, removal, nvlddmkm, stall, exit, nonzero-exit}`.
    /// Accepts both hyphenated (`device-removed`, `nonzero-exit`) and underscored (`device_removed`, `nonzero_exit`) forms.
    pub fn parse(spec: &str) -> Result<Self, String> {
        let s = spec.trim().to_ascii_lowercase();
        if s.is_empty() || s == "all" {
            return Ok(Self::default());
        }
        let mut out = Self {
            removal_tdr: false,
            nvlddmkm: false,
            stall: false,
            exit: false,
            nonzero_exit: false,
        };
        for tok in s.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            let norm = tok.replace('-', "_");
            match norm.as_str() {
                "removal" | "device_removal" | "device_removed" | "tdr" | "hang" => {
                    out.removal_tdr = true;
                }
                "nvlddmkm" | "display" | "event_log" => out.nvlddmkm = true,
                "stall" | "gpu_stall" | "submit_stall" => out.stall = true,
                "exit" | "process_exit" => {
                    out.exit = true;
                    out.nonzero_exit = true;
                }
                "nonzero_exit" | "nonzero" | "crash" => out.nonzero_exit = true,
                "all" => return Ok(Self::default()),
                _ => {
                    return Err(format!(
                        "unknown --on trigger {tok:?} (expected comma-separated: tdr, device-removed, removal, nvlddmkm, stall, exit, nonzero-exit, or all)"
                    ));
                }
            }
        }
        if !out.removal_tdr && !out.nvlddmkm && !out.stall && !out.exit && !out.nonzero_exit {
            return Err(
                "--on must enable at least one trigger (tdr, device-removed, removal, nvlddmkm, stall, exit, nonzero-exit, or all)"
                    .into(),
            );
        }
        Ok(out)
    }
}

/// Configuration for the real-time in-memory flight recorder.
#[derive(Clone, Debug)]
pub struct FlightRecorderOptions {
    pub pid: u32,
    /// In-memory ring duration in seconds (default 10.0).
    pub ring_secs: f64,
    /// Stall threshold in seconds (default 2.0): triggers if an in-flight GPU packet or silence after
    /// active GPU submission exceeds this duration while the target process is still alive.
    pub stall_secs: f64,
    /// Trigger set (`--on`; defaults to `all` when attaching, or `tdr,device-removed,nvlddmkm,nonzero-exit` when launching `-- <cmd>`).
    pub triggers: FlightTriggers,
    /// Keep watching after a non-fatal dump (e.g. stall) until `--max-wait`, fatal removal/TDR, `max_dumps`, or exit.
    pub rearm: bool,
    /// When `true` (default when launching `-- <cmd>` unless `--stop-on-trigger` is passed), never abort
    /// early on transient triggers or intermediate followed-child exits: write each dump immediately and
    /// keep running until the root process exits, `max_dumps` is reached, or `max_wait_secs` elapses.
    pub keep_running_until_exit: bool,
    /// Optional cap on total dumps written before stopping early (`None` = unlimited while rearming /
    /// waiting for exit; `Some(1)` stops on the first dump like `--stop-on-trigger`).
    pub max_dumps: Option<usize>,
    /// Maximum wall-clock time to arm before dumping cleanly (`None` = wait until trigger).
    pub max_wait_secs: Option<f64>,
    /// Trigger a dump if the target process exits cleanly (`exit_code == 0`, also gated by `triggers.exit`).
    pub dump_on_exit: bool,
    /// Trigger a dump if the target process exits with a non-zero exit code (also gated by `triggers.nonzero_exit`).
    pub dump_on_nonzero_exit: bool,
    /// Automatically follow the GPU-active / heaviest child process spawned by `pid`.
    pub follow_child: bool,
    /// Optional executable name filter when following child processes.
    pub exe_name: Option<String>,
    /// Capture recent `nvlddmkm` / `Display` / `DXGKrnl` Windows Event Log entries on dump and monitor for new faults.
    pub capture_event_log: bool,
    /// Capture a final zero-suspend Win32 + D3DKMT lightweight memory snapshot on dump.
    pub capture_final_memory: bool,
    /// Capture inline ETW CPU stacks (symbolized out-of-process via dbghelp on dump).
    pub enable_stacks: bool,
    /// Hard event cap in the in-memory ring to bound RAM usage (default 600,000 ~ 10s at 60k ev/s).
    pub max_ring_events: usize,
}

impl FlightRecorderOptions {
    pub fn for_pid(pid: u32) -> Self {
        Self {
            pid,
            ring_secs: 10.0,
            stall_secs: 2.0,
            triggers: FlightTriggers::default(),
            rearm: false,
            keep_running_until_exit: false,
            max_dumps: None,
            max_wait_secs: None,
            dump_on_exit: true,
            dump_on_nonzero_exit: true,
            follow_child: false,
            exe_name: None,
            capture_event_log: true,
            capture_final_memory: true,
            enable_stacks: true,
            max_ring_events: 600_000,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TriggerKind {
    Stall,
    FatalGpuFault,
}

/// Decides whether the flight recorder should keep running after writing a dump for `kind`.
pub(crate) fn should_continue_after_trigger(
    opts: &FlightRecorderOptions,
    kind: TriggerKind,
    dumps_after_this: usize,
) -> bool {
    if let Some(limit) = opts.max_dumps
        && dumps_after_this >= limit
    {
        return false;
    }
    match kind {
        TriggerKind::Stall => opts.rearm || opts.keep_running_until_exit,
        TriggerKind::FatalGpuFault => opts.keep_running_until_exit,
    }
}

struct OwnedProcessHandle(HANDLE);

impl OwnedProcessHandle {
    fn open(pid: u32) -> Option<Self> {
        let h = unsafe {
            OpenProcess(PROCESS_QUERY_INFORMATION, false, pid)
                .or_else(|_| OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid))
        }
        .ok()?;
        if h.is_invalid() {
            return None;
        }
        Some(Self(h))
    }

    fn probe_alive(&self) -> (bool, Option<u32>) {
        const STILL_ACTIVE: u32 = 259;
        let mut code = 0u32;
        if unsafe { GetExitCodeProcess(self.0, &mut code) }.is_ok() {
            if code == STILL_ACTIVE {
                (true, None)
            } else {
                (false, Some(code))
            }
        } else {
            (false, None)
        }
    }
}

impl Drop for OwnedProcessHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

fn probe_target_alive(handle: Option<&OwnedProcessHandle>, pid: u32) -> (bool, Option<u32>) {
    if let Some(h) = handle {
        h.probe_alive()
    } else {
        probe_process_alive(pid)
    }
}

fn should_dump_on_exit(opts: &FlightRecorderOptions, exit_code: Option<u32>) -> bool {
    match exit_code {
        Some(0) => opts.dump_on_exit && opts.triggers.exit,
        Some(_) => {
            (opts.dump_on_nonzero_exit && opts.triggers.nonzero_exit)
                || (opts.dump_on_exit && opts.triggers.exit)
        }
        None => opts.dump_on_exit && opts.triggers.exit,
    }
}

fn capture_final_memory_snapshot(
    active_handle: Option<&OwnedProcessHandle>,
    active_pid: u32,
    last_live: Option<LightweightProcessMemory>,
) -> Option<LightweightProcessMemory> {
    let live_now = match active_handle {
        Some(h) => inspect_handle_lightweight(h.0, active_pid).ok(),
        None => inspect_process_lightweight(active_pid).ok(),
    };
    match (live_now, last_live) {
        (Some(mut now), Some(prev)) => {
            if now.video_memory.is_empty() && !prev.video_memory.is_empty() {
                now.video_memory = prev.video_memory;
                now.video_memory_error = Some(
                    "process exited; showing last live D3DKMT VRAM snapshot captured <=500ms prior"
                        .into(),
                );
            }
            if now.exe_name.is_none() {
                now.exe_name = prev.exe_name;
            }
            Some(now)
        }
        (Some(now), None) => Some(now),
        (None, Some(prev)) => Some(prev),
        (None, None) => None,
    }
}

struct SharedRing {
    builder: Mutex<TimelineBuilder>,
}

unsafe extern "system" fn flight_event_cb(rec: *mut EVENT_RECORD) {
    if rec.is_null() {
        return;
    }
    let rec_ref = unsafe { &*rec };
    if rec_ref.UserContext.is_null() {
        return;
    }
    let shared = unsafe { &*rec_ref.UserContext.cast::<SharedRing>() };
    if let Ok(mut b) = shared.builder.lock() {
        b.on_event(rec_ref);
    }
}

/// Arms the real-time in-memory flight recorder and blocks until a trigger fires (device removal /
/// TDR, submit stall, process exit, or `max_wait_secs`), then returns the symbolized 10-second ring report.
pub fn run_flight_recorder(opts: FlightRecorderOptions) -> Result<TimelineReport, String> {
    let mut last: Option<TimelineReport> = None;
    let mut single_opts = opts;
    single_opts.rearm = false;
    single_opts.keep_running_until_exit = false;
    single_opts.max_dumps = Some(1);
    run_flight_recorder_with_callback(single_opts, |_, rep| {
        last = Some(rep);
        Ok(())
    })?;
    last.ok_or_else(|| "flight recorder stopped without producing a report".into())
}

/// Arms the real-time flight recorder, calling `on_dump(dump_index, report)` on each trigger.
/// When `opts.rearm` or `opts.keep_running_until_exit` is `true`, non-stopping triggers snapshot
/// the ring immediately and keep watching until the target exits, `opts.max_dumps` is reached, or
/// `opts.max_wait_secs` elapses.
pub fn run_flight_recorder_with_callback<F>(
    opts: FlightRecorderOptions,
    mut on_dump: F,
) -> Result<usize, String>
where
    F: FnMut(usize, TimelineReport) -> Result<(), String>,
{
    let freq = qpc_frequency();
    let name = format!(
        "occam_flight_{}_{}",
        std::process::id(),
        qpc_now() & 0xFFFF_FFFF
    );
    let mut warnings = Vec::new();

    let root_pid = opts.pid;
    let root_handle = OwnedProcessHandle::open(root_pid);
    let mut active_pid = root_pid;
    let mut followed_from_pid: Option<u32> = None;

    if opts.follow_child {
        let res = resolve_best_descendant(root_pid, opts.exe_name.as_deref(), true);
        if res.followed {
            active_pid = res.pid;
            followed_from_pid = Some(root_pid);
        }
    }

    let mut active_handle = OwnedProcessHandle::open(active_pid);
    let mut last_live_memory: Option<LightweightProcessMemory> = if opts.capture_final_memory {
        active_handle
            .as_ref()
            .and_then(|h| inspect_handle_lightweight(h.0, active_pid).ok())
            .filter(|m| !m.process_exited)
    } else {
        None
    };

    // Baseline System Event Log record ID so we only trigger on *new* nvlddmkm/Display faults.
    let mut baseline_event_record_id: u64 = if opts.capture_event_log {
        query_recent_display_event_log(60.0, 4)
            .first()
            .map(|e| e.record_id)
            .unwrap_or(0)
    } else {
        0
    };

    // Pre-snapshot modules while target is live so we can still symbolize if target crashes/exits!
    let mut symbolizer = Symbolizer::for_process(active_pid);

    let (sess_handle, _) =
        start_timeline_session(&name, None, 0, opts.enable_stacks, true, &mut warnings)?;

    let shared = Arc::new(SharedRing {
        builder: Mutex::new(
            TimelineBuilder::new(Some(active_pid), freq)
                .with_ring(opts.ring_secs, opts.max_ring_events),
        ),
    });

    // Launch real-time ETW consumer thread.
    let consumer_shared = shared.clone();
    let consumer_name = name.clone();
    let consumer = std::thread::spawn(move || -> Result<(), String> {
        let mut wide_name: Vec<u16> = consumer_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut logfile: EVENT_TRACE_LOGFILEW = unsafe { std::mem::zeroed() };
        logfile.LoggerName = PWSTR(wide_name.as_mut_ptr());
        logfile.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME
            | PROCESS_TRACE_MODE_EVENT_RECORD
            | PROCESS_TRACE_MODE_RAW_TIMESTAMP;
        logfile.Anonymous2.EventRecordCallback = Some(flight_event_cb);
        logfile.Context = (Arc::as_ptr(&consumer_shared) as *mut SharedRing).cast::<c_void>();

        let h: PROCESSTRACE_HANDLE = unsafe { OpenTraceW(&mut logfile) };
        if h.Value == u64::MAX {
            return Err(format!(
                "OpenTraceW(real-time {consumer_name}) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let handles = [h];
        let rc = unsafe { ProcessTrace(&handles, None, None) };
        unsafe {
            let _ = CloseTrace(h);
        }
        if rc != ERROR_SUCCESS && rc.0 != 1223 {
            return Err(format!(
                "ProcessTrace(real-time) failed with Win32 error {}",
                rc.0
            ));
        }
        Ok(())
    });

    let started = Instant::now();
    let mut last_follow_scan = Instant::now();
    let mut last_mem_poll = Instant::now();
    let mut last_evlog_poll = Instant::now();
    let mut target_exit_code: Option<u32> = None;
    let mut ack_stalled_pkts: HashSet<(u64, u64)> = HashSet::new();
    let mut last_silence_dump: Option<Instant> = None;
    let mut dump_count = 0usize;
    let mut child_exit_dumped = false;
    type FinalTrigger = (
        i64,
        String,
        Option<StalledPacketInfo>,
        Vec<StalledPacketInfo>,
        Option<StalledPacketInfo>,
    );
    let final_trigger: Option<FinalTrigger>;

    let make_trigger_info =
        |b: &TimelineBuilder,
         trigger_qpc: i64,
         reason: String,
         stalled_packet: Option<StalledPacketInfo>,
         sibling_stalled_packets: Vec<StalledPacketInfo>,
         oldest_wait_packet: Option<StalledPacketInfo>| {
            let retained_secs = b.retained_ring_secs();
            let capped =
                b.raw_events.len() >= opts.max_ring_events && retained_secs + 0.25 < opts.ring_secs;
            FlightTriggerInfo {
                reason,
                trigger_qpc,
                ring_secs: opts.ring_secs,
                retained_secs,
                max_ring_events: opts.max_ring_events,
                capped_by_event_limit: capped,
                total_observed_events: b.total_raw_events,
                evicted_ring_events: b.evicted_events,
                stalled_packet,
                sibling_stalled_packets,
                oldest_wait_packet,
            }
        };

    loop {
        std::thread::sleep(Duration::from_millis(50));
        let now_qpc = qpc_now();

        // Periodically check for a spawned GPU-active / heaviest child process when follow_child is on.
        if opts.follow_child {
            let scan_every = if active_pid == root_pid {
                Duration::from_millis(200)
            } else {
                Duration::from_millis(500)
            };
            if last_follow_scan.elapsed() >= scan_every {
                last_follow_scan = Instant::now();
                let mut candidate_pid = active_pid;
                let mut candidate_exe: Option<String> = None;

                let res = resolve_best_descendant(root_pid, opts.exe_name.as_deref(), true);
                if res.pid != active_pid && res.pid != root_pid {
                    candidate_pid = res.pid;
                    candidate_exe = res.exe_name;
                } else if active_pid == root_pid
                    && let Ok(procs) = list_processes()
                {
                    let descs = collect_descendants(&procs, root_pid);
                    let b = shared.builder.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some((best_p, _)) = descs
                        .into_iter()
                        .filter(|(p, _)| b.pid_dxg_submits(p.pid) > 0)
                        .max_by_key(|(p, _)| b.pid_dxg_submits(p.pid))
                    {
                        candidate_pid = best_p.pid;
                        candidate_exe = Some(best_p.exe_name);
                    }
                }

                if candidate_pid != active_pid {
                    active_pid = candidate_pid;
                    followed_from_pid = (active_pid != root_pid).then_some(root_pid);
                    active_handle = OwnedProcessHandle::open(active_pid);
                    {
                        let mut b = shared.builder.lock().unwrap_or_else(|e| e.into_inner());
                        b.retarget_pid(active_pid, candidate_exe);
                    }
                    if let Ok(mods) = crate::symbols::snapshot_process_modules(active_pid) {
                        for m in mods {
                            symbolizer.add_module(m);
                        }
                    }
                    if opts.capture_final_memory {
                        last_live_memory = active_handle
                            .as_ref()
                            .and_then(|h| inspect_handle_lightweight(h.0, active_pid).ok())
                            .filter(|m| !m.process_exited);
                    }
                }
            }
        }

        // Lightweight (<0.1ms, zero-disk-write) memory snapshot every 500ms so we still have
        // final VRAM/DDR5/WS/Commit even if the target dies abruptly before we can inspect it.
        if opts.capture_final_memory && last_mem_poll.elapsed() >= Duration::from_millis(500) {
            last_mem_poll = Instant::now();
            if let Some(ref h) = active_handle
                && let Ok(mem) = inspect_handle_lightweight(h.0, active_pid)
                && !mem.process_exited
            {
                last_live_memory = Some(mem);
            }
        }

        // Check device-removal / TDR and submit stall conditions under lock.
        enum TriggerEvent {
            Stop(
                i64,
                String,
                Option<StalledPacketInfo>,
                Vec<StalledPacketInfo>,
                Option<StalledPacketInfo>,
            ),
            Continue(
                i64,
                String,
                Option<StalledPacketInfo>,
                Vec<StalledPacketInfo>,
                Option<StalledPacketInfo>,
                Vec<(u64, u64)>,
                bool, // mark silence cooldown
            ),
        }

        let check = {
            let mut b = shared.builder.lock().unwrap_or_else(|e| e.into_inner());
            let oldest_wait = b.oldest_in_flight_wait_packet(now_qpc);
            if opts.triggers.removal_tdr && b.tdr_or_removal_alert.is_some() {
                let will_continue = should_continue_after_trigger(
                    &opts,
                    TriggerKind::FatalGpuFault,
                    dump_count + 1,
                );
                let (qpc, msg) = if will_continue {
                    b.tdr_or_removal_alert.take().unwrap()
                } else {
                    b.tdr_or_removal_alert.clone().unwrap()
                };
                let (stalled, siblings) = b
                    .oldest_in_flight_work_packet_group(now_qpc, None)
                    .map(|(p, s)| (Some(p), s))
                    .unwrap_or((None, Vec::new()));
                let reason = format!("device_removal_or_tdr: {msg}");
                if will_continue {
                    Some(TriggerEvent::Continue(
                        qpc,
                        reason,
                        stalled,
                        siblings,
                        oldest_wait,
                        Vec::new(),
                        false,
                    ))
                } else {
                    Some(TriggerEvent::Stop(
                        qpc,
                        reason,
                        stalled,
                        siblings,
                        oldest_wait,
                    ))
                }
            } else if opts.triggers.stall && opts.stall_secs > 0.0 && b.total_target_submits > 0 {
                if let Some((pkt, siblings)) =
                    b.oldest_in_flight_work_packet_group(now_qpc, Some(&ack_stalled_pkts))
                    && pkt.age_secs >= opts.stall_secs
                {
                    let mut ack_keys = Vec::with_capacity(1 + siblings.len());
                    ack_keys.push((pkt.context, pkt.seq));
                    for s in &siblings {
                        ack_keys.push((s.context, s.seq));
                    }
                    let sib_note = if siblings.is_empty() {
                        String::new()
                    } else {
                        let list = siblings
                            .iter()
                            .map(|s| format!("{} seq={}", s.queue, s.seq))
                            .collect::<Vec<_>>()
                            .join(", ");
                        format!(" (+{} sibling: {list})", siblings.len())
                    };
                    let reason = format!(
                        "gpu_packet_stall: {}{sib_note} (>= {:.1}s threshold)",
                        pkt.format_compact(),
                        opts.stall_secs
                    );
                    if should_continue_after_trigger(&opts, TriggerKind::Stall, dump_count + 1) {
                        Some(TriggerEvent::Continue(
                            now_qpc,
                            reason,
                            Some(pkt),
                            siblings,
                            oldest_wait,
                            ack_keys,
                            false,
                        ))
                    } else {
                        Some(TriggerEvent::Stop(
                            now_qpc,
                            reason,
                            Some(pkt),
                            siblings,
                            oldest_wait,
                        ))
                    }
                } else if let Some(last_sub) = b.last_submit_qpc {
                    let silence = (now_qpc - last_sub).max(0) as f64 / freq as f64;
                    let cooled_down = last_silence_dump
                        .is_none_or(|t| t.elapsed().as_secs_f64() >= opts.stall_secs.max(1.0));
                    if silence >= opts.stall_secs
                        && cooled_down
                        && probe_target_alive(active_handle.as_ref(), active_pid).0
                    {
                        let reason = format!(
                            "submit_stall: no GPU submission on pid={} for {silence:.2}s (>= {:.1}s threshold after {} submits)",
                            active_pid, opts.stall_secs, b.total_target_submits
                        );
                        if should_continue_after_trigger(&opts, TriggerKind::Stall, dump_count + 1)
                        {
                            Some(TriggerEvent::Continue(
                                now_qpc,
                                reason,
                                None,
                                Vec::new(),
                                oldest_wait,
                                Vec::new(),
                                true,
                            ))
                        } else {
                            Some(TriggerEvent::Stop(
                                now_qpc,
                                reason,
                                None,
                                Vec::new(),
                                oldest_wait,
                            ))
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        };

        if let Some(ev) = check {
            match ev {
                TriggerEvent::Stop(qpc, reason, stalled, siblings, oldest_wait) => {
                    final_trigger = Some((qpc, reason, stalled, siblings, oldest_wait));
                    break;
                }
                TriggerEvent::Continue(
                    qpc,
                    reason,
                    stalled,
                    siblings,
                    oldest_wait,
                    ack_keys,
                    mark_silence,
                ) => {
                    if !ack_keys.is_empty() {
                        for k in ack_keys {
                            ack_stalled_pkts.insert(k);
                        }
                    }
                    if mark_silence {
                        last_silence_dump = Some(Instant::now());
                    }
                    if let Ok(mods) = crate::symbols::snapshot_process_modules(active_pid) {
                        for m in mods {
                            symbolizer.add_module(m);
                        }
                    }
                    let mut rep = {
                        let b = shared.builder.lock().unwrap_or_else(|e| e.into_inner());
                        let trig =
                            make_trigger_info(&b, qpc, reason, stalled, siblings, oldest_wait);
                        b.snapshot_report(
                            format!("flight_ring(pid={}, {:.0}s)", active_pid, opts.ring_secs),
                            &mut symbolizer,
                            warnings.clone(),
                            Some(trig),
                        )
                    };
                    rep.followed_from_pid = followed_from_pid;
                    if opts.capture_final_memory {
                        rep.final_memory = capture_final_memory_snapshot(
                            active_handle.as_ref(),
                            active_pid,
                            last_live_memory.clone(),
                        );
                    }
                    if opts.capture_event_log {
                        let lookback = (opts.ring_secs + 15.0).max(30.0);
                        rep.event_log_errors = query_recent_display_event_log(lookback, 20);
                    }
                    dump_count += 1;
                    on_dump(dump_count, rep)?;
                    continue;
                }
            }
        }

        // Poll System Event Log every 1.5s for brand-new nvlddmkm / Display error/warning events.
        if (opts.triggers.nvlddmkm || opts.triggers.removal_tdr)
            && opts.capture_event_log
            && last_evlog_poll.elapsed() >= Duration::from_millis(1500)
        {
            last_evlog_poll = Instant::now();
            let recent = query_recent_display_event_log(15.0, 8);
            let max_seen_id = recent
                .iter()
                .map(|e| e.record_id)
                .max()
                .unwrap_or(baseline_event_record_id);
            if let Some(ev) = recent.into_iter().find(|e| {
                e.record_id > baseline_event_record_id
                    && e.level <= 3
                    && (e.provider.eq_ignore_ascii_case("nvlddmkm")
                        || e.provider.eq_ignore_ascii_case("Display"))
            }) {
                baseline_event_record_id = baseline_event_record_id.max(max_seen_id);
                let (stalled, siblings, oldest_wait) = {
                    let b = shared.builder.lock().unwrap_or_else(|e| e.into_inner());
                    let (p, s) = b
                        .oldest_in_flight_work_packet_group(now_qpc, None)
                        .map(|(p, s)| (Some(p), s))
                        .unwrap_or((None, Vec::new()));
                    (p, s, b.oldest_in_flight_wait_packet(now_qpc))
                };
                let reason = format!("nvlddmkm_or_display_event: {}", ev.summary);
                if should_continue_after_trigger(&opts, TriggerKind::FatalGpuFault, dump_count + 1)
                {
                    if let Ok(mods) = crate::symbols::snapshot_process_modules(active_pid) {
                        for m in mods {
                            symbolizer.add_module(m);
                        }
                    }
                    let mut rep = {
                        let b = shared.builder.lock().unwrap_or_else(|e| e.into_inner());
                        let trig =
                            make_trigger_info(&b, now_qpc, reason, stalled, siblings, oldest_wait);
                        b.snapshot_report(
                            format!("flight_ring(pid={}, {:.0}s)", active_pid, opts.ring_secs),
                            &mut symbolizer,
                            warnings.clone(),
                            Some(trig),
                        )
                    };
                    rep.followed_from_pid = followed_from_pid;
                    if opts.capture_final_memory {
                        rep.final_memory = capture_final_memory_snapshot(
                            active_handle.as_ref(),
                            active_pid,
                            last_live_memory.clone(),
                        );
                    }
                    let lookback = (opts.ring_secs + 15.0).max(30.0);
                    rep.event_log_errors = query_recent_display_event_log(lookback, 20);
                    dump_count += 1;
                    on_dump(dump_count, rep)?;
                    continue;
                }
                final_trigger = Some((now_qpc, reason, stalled, siblings, oldest_wait));
                break;
            }
        }

        let (alive, mut exit_code) = probe_target_alive(active_handle.as_ref(), active_pid);
        if !alive {
            // If we were following a child process while the launched root process is still alive,
            // never prematurely abort and kill the root process: optionally dump the child's exit
            // (e.g. non-zero crash) and revert to monitoring the root process until it exits.
            if active_pid != root_pid && opts.keep_running_until_exit {
                let (root_alive, root_exit_code) =
                    probe_target_alive(root_handle.as_ref(), root_pid);
                if root_alive {
                    if should_dump_on_exit(&opts, exit_code) {
                        let (stalled, siblings, oldest_wait) = {
                            let b = shared.builder.lock().unwrap_or_else(|e| e.into_inner());
                            let (p, s) = b
                                .oldest_in_flight_work_packet_group(now_qpc, None)
                                .map(|(p, s)| (Some(p), s))
                                .unwrap_or((None, Vec::new()));
                            (p, s, b.oldest_in_flight_wait_packet(now_qpc))
                        };
                        let reason = match exit_code {
                            Some(c) if c != 0 => {
                                format!(
                                    "process_exited_nonzero: pid={active_pid} exit_code={c:#x} ({c})"
                                )
                            }
                            Some(0) => format!("process_exited: pid={active_pid} exit_code=0x0"),
                            None => format!("process_exited: pid={active_pid} terminated"),
                            _ => unreachable!(),
                        };
                        if opts.max_dumps.is_some_and(|m| dump_count + 1 >= m) {
                            target_exit_code = exit_code;
                            final_trigger = Some((now_qpc, reason, stalled, siblings, oldest_wait));
                            break;
                        }
                        let mut rep = {
                            let b = shared.builder.lock().unwrap_or_else(|e| e.into_inner());
                            let trig = make_trigger_info(
                                &b,
                                now_qpc,
                                reason,
                                stalled,
                                siblings,
                                oldest_wait,
                            );
                            b.snapshot_report(
                                format!("flight_ring(pid={}, {:.0}s)", active_pid, opts.ring_secs),
                                &mut symbolizer,
                                warnings.clone(),
                                Some(trig),
                            )
                        };
                        rep.followed_from_pid = followed_from_pid;
                        rep.target_exit_code = exit_code;
                        if opts.capture_final_memory {
                            rep.final_memory = capture_final_memory_snapshot(
                                active_handle.as_ref(),
                                active_pid,
                                last_live_memory.clone(),
                            );
                        }
                        if opts.capture_event_log {
                            let lookback = (opts.ring_secs + 15.0).max(30.0);
                            rep.event_log_errors = query_recent_display_event_log(lookback, 20);
                        }
                        dump_count += 1;
                        child_exit_dumped = true;
                        on_dump(dump_count, rep)?;
                    }
                    active_pid = root_pid;
                    followed_from_pid = None;
                    active_handle = OwnedProcessHandle::open(root_pid);
                    ack_stalled_pkts.clear();
                    last_silence_dump = None;
                    {
                        let mut b = shared.builder.lock().unwrap_or_else(|e| e.into_inner());
                        b.retarget_pid(root_pid, None);
                    }
                    if opts.capture_final_memory {
                        last_live_memory = active_handle
                            .as_ref()
                            .and_then(|h| inspect_handle_lightweight(h.0, active_pid).ok())
                            .filter(|m| !m.process_exited);
                    }
                    continue;
                }
                exit_code = exit_code.or(root_exit_code);
            }

            target_exit_code = exit_code;
            let skip_redundant_wrapper_exit = child_exit_dumped
                && active_pid == root_pid
                && shared
                    .builder
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .total_target_submits
                    == 0;
            if !skip_redundant_wrapper_exit && should_dump_on_exit(&opts, exit_code) {
                let (stalled, siblings, oldest_wait) = {
                    let b = shared.builder.lock().unwrap_or_else(|e| e.into_inner());
                    let (p, s) = b
                        .oldest_in_flight_work_packet_group(now_qpc, None)
                        .map(|(p, s)| (Some(p), s))
                        .unwrap_or((None, Vec::new()));
                    (p, s, b.oldest_in_flight_wait_packet(now_qpc))
                };
                let reason = match exit_code {
                    Some(c) if c != 0 => {
                        format!("process_exited_nonzero: pid={active_pid} exit_code={c:#x} ({c})")
                    }
                    Some(0) => format!("process_exited: pid={active_pid} exit_code=0x0"),
                    None => format!("process_exited: pid={active_pid} terminated"),
                    _ => unreachable!(),
                };
                final_trigger = Some((now_qpc, reason, stalled, siblings, oldest_wait));
            } else {
                final_trigger = None;
            }
            break;
        }

        if let Some(max_s) = opts.max_wait_secs
            && started.elapsed().as_secs_f64() >= max_s
        {
            if (!opts.rearm && !opts.keep_running_until_exit) || dump_count == 0 {
                let (stalled, siblings, oldest_wait) = {
                    let b = shared.builder.lock().unwrap_or_else(|e| e.into_inner());
                    let (p, s) = b
                        .oldest_in_flight_work_packet_group(now_qpc, None)
                        .map(|(p, s)| (Some(p), s))
                        .unwrap_or((None, Vec::new()));
                    (p, s, b.oldest_in_flight_wait_packet(now_qpc))
                };
                final_trigger = Some((
                    now_qpc,
                    format!("max_wait_elapsed: {max_s:.1}s window completed cleanly"),
                    stalled,
                    siblings,
                    oldest_wait,
                ));
            } else {
                final_trigger = None;
            }
            break;
        }
    }

    // Refresh modules one last time if process is still alive (picks up dynamically loaded DLLs).
    if let Ok(mods) = crate::symbols::snapshot_process_modules(active_pid) {
        for m in mods {
            symbolizer.add_module(m);
        }
    }

    let final_memory = if opts.capture_final_memory && final_trigger.is_some() {
        capture_final_memory_snapshot(active_handle.as_ref(), active_pid, last_live_memory)
    } else {
        None
    };

    // Stop the real-time ETW session; ProcessTrace returns cleanly once remaining buffers flush.
    stop_session_handle(sess_handle, &name);
    if let Ok(Err(e)) = consumer.join() {
        warnings.push(format!("real-time consumer note: {e}"));
    }

    let event_log_errors: Vec<EventLogEntry> = if opts.capture_event_log && final_trigger.is_some()
    {
        // Brief pause allows asynchronous nvlddmkm Event 153 / Display 4101 entries to land in System log.
        std::thread::sleep(Duration::from_millis(150));
        let lookback = (opts.ring_secs + 20.0).max(30.0);
        query_recent_display_event_log(lookback, 20)
    } else {
        Vec::new()
    };

    let builder = match Arc::try_unwrap(shared) {
        Ok(s) => s.builder.into_inner().unwrap_or_else(|e| e.into_inner()),
        Err(arc) => {
            let mut guard = arc.builder.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::replace(&mut *guard, TimelineBuilder::new(Some(active_pid), freq))
        }
    };

    if let Some((trigger_qpc, trigger_reason, stalled, siblings, oldest_wait)) = final_trigger {
        let trig = make_trigger_info(
            &builder,
            trigger_qpc,
            trigger_reason,
            stalled,
            siblings,
            oldest_wait,
        );
        let mut rep = builder.finish(
            format!("flight_ring(pid={}, {:.0}s)", active_pid, opts.ring_secs),
            &mut symbolizer,
            warnings,
            Some(trig),
        );
        rep.followed_from_pid = followed_from_pid;
        rep.target_exit_code =
            target_exit_code.or_else(|| final_memory.as_ref().and_then(|fm| fm.exit_code));
        rep.final_memory = final_memory;
        for ev in &event_log_errors {
            if ev.record_id > baseline_event_record_id && ev.level <= 3 {
                rep.alerts.push(format!("event_log: {}", ev.summary));
            }
        }
        rep.event_log_errors = event_log_errors;
        dump_count += 1;
        on_dump(dump_count, rep)?;
    }

    Ok(dump_count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_flight_triggers() {
        assert_eq!(
            FlightTriggers::parse("all").unwrap(),
            FlightTriggers::default()
        );
        assert_eq!(
            FlightTriggers::parse(DEFAULT_LAUNCH_ON).unwrap(),
            FlightTriggers::launch_default()
        );
        assert_eq!(
            FlightTriggers::parse("tdr,device-removed,nvlddmkm,nonzero-exit").unwrap(),
            FlightTriggers {
                removal_tdr: true,
                nvlddmkm: true,
                stall: false,
                exit: false,
                nonzero_exit: true,
            }
        );
        assert_eq!(
            FlightTriggers::parse("removal,tdr").unwrap(),
            FlightTriggers {
                removal_tdr: true,
                nvlddmkm: false,
                stall: false,
                exit: false,
                nonzero_exit: false,
            }
        );
        assert_eq!(
            FlightTriggers::parse("nvlddmkm").unwrap(),
            FlightTriggers {
                removal_tdr: false,
                nvlddmkm: true,
                stall: false,
                exit: false,
                nonzero_exit: false,
            }
        );
        assert_eq!(
            FlightTriggers::parse("gpu-stall,process-exit").unwrap(),
            FlightTriggers {
                removal_tdr: false,
                nvlddmkm: false,
                stall: true,
                exit: true,
                nonzero_exit: true,
            }
        );
        assert_eq!(
            FlightTriggers::parse("removal,nonzero_exit").unwrap(),
            FlightTriggers {
                removal_tdr: true,
                nvlddmkm: false,
                stall: false,
                exit: false,
                nonzero_exit: true,
            }
        );
        assert!(FlightTriggers::parse("bogus").is_err());
    }

    #[test]
    fn nonzero_exit_dump_policy() {
        let mut opts = FlightRecorderOptions::for_pid(1);
        opts.triggers = FlightTriggers::launch_default();
        opts.dump_on_exit = true;
        opts.dump_on_nonzero_exit = true;
        assert!(!should_dump_on_exit(&opts, Some(0)));
        assert!(should_dump_on_exit(&opts, Some(1)));
        assert!(should_dump_on_exit(&opts, Some(0xC000_0005)));
        assert!(!should_dump_on_exit(&opts, None));

        opts.triggers = FlightTriggers::default();
        opts.dump_on_exit = false;
        opts.dump_on_nonzero_exit = true;
        assert!(!should_dump_on_exit(&opts, Some(0)));
        assert!(should_dump_on_exit(&opts, Some(1)));

        opts.dump_on_exit = true;
        assert!(should_dump_on_exit(&opts, Some(0)));
    }

    #[test]
    fn should_continue_after_trigger_policy() {
        // Attach default: stop after 1 dump on both stall and fatal fault.
        let attach = FlightRecorderOptions::for_pid(1);
        assert!(!should_continue_after_trigger(
            &attach,
            TriggerKind::Stall,
            1
        ));
        assert!(!should_continue_after_trigger(
            &attach,
            TriggerKind::FatalGpuFault,
            1
        ));

        // Attach --rearm: continue on stall, stop on fatal fault.
        let mut attach_rearm = FlightRecorderOptions::for_pid(1);
        attach_rearm.rearm = true;
        assert!(should_continue_after_trigger(
            &attach_rearm,
            TriggerKind::Stall,
            1
        ));
        assert!(!should_continue_after_trigger(
            &attach_rearm,
            TriggerKind::FatalGpuFault,
            1
        ));

        // Attach --rearm --max-dumps 2: continue after dump #1, stop at dump #2.
        attach_rearm.max_dumps = Some(2);
        assert!(should_continue_after_trigger(
            &attach_rearm,
            TriggerKind::Stall,
            1
        ));
        assert!(!should_continue_after_trigger(
            &attach_rearm,
            TriggerKind::Stall,
            2
        ));

        // Launch default (-- <cmd>): never stop early on transient stall or GPU alert; wait for exit.
        let mut launch = FlightRecorderOptions::for_pid(1);
        launch.rearm = true;
        launch.keep_running_until_exit = true;
        launch.max_dumps = None;
        assert!(should_continue_after_trigger(
            &launch,
            TriggerKind::Stall,
            1
        ));
        assert!(should_continue_after_trigger(
            &launch,
            TriggerKind::Stall,
            5
        ));
        assert!(should_continue_after_trigger(
            &launch,
            TriggerKind::FatalGpuFault,
            1
        ));

        // Launch with --max-dumps 2: keep running on dump #1, stop at dump #2.
        launch.max_dumps = Some(2);
        assert!(should_continue_after_trigger(
            &launch,
            TriggerKind::Stall,
            1
        ));
        assert!(!should_continue_after_trigger(
            &launch,
            TriggerKind::Stall,
            2
        ));
        assert!(!should_continue_after_trigger(
            &launch,
            TriggerKind::FatalGpuFault,
            2
        ));

        // Launch with --stop-on-trigger: stop immediately on dump #1.
        let mut stop_early = FlightRecorderOptions::for_pid(1);
        stop_early.rearm = false;
        stop_early.keep_running_until_exit = false;
        stop_early.max_dumps = Some(1);
        assert!(!should_continue_after_trigger(
            &stop_early,
            TriggerKind::Stall,
            1
        ));
        assert!(!should_continue_after_trigger(
            &stop_early,
            TriggerKind::FatalGpuFault,
            1
        ));
    }
}
