//! `occam mem`: out-of-process, zero-suspend CPU and GPU (VidMm/DxgKrnl ETW) memory ground truth.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use clap::{Args, Subcommand};
use occam_mem::capture_join::join_capture;
use occam_mem::diff::{diff_reports, format_diff_text, load_report_or_etl};
use occam_mem::etw::{
    DXGKRNL_KEYWORDS_ALLOCS_ONLY, DXGKRNL_KEYWORDS_DEFAULT, LiveTraceOptions, TraceSession,
    parse_etl,
};
use occam_mem::flight::{
    DEFAULT_LAUNCH_ON, FlightRecorderOptions, FlightTriggers, run_flight_recorder_with_callback,
};
use occam_mem::labels::LabelMap;
use occam_mem::map_peek::{
    MapOptions, build_memory_map, format_hex_dump, format_memory_map_text, peek_process_memory,
};
use occam_mem::reconcile::{
    AllocSort, FormatOptions, PlacementFilter, format_text_with_options, parse_byte_size, reconcile,
};
use occam_mem::symbols::Symbolizer;
use occam_mem::timeline::{
    LiveTimelineOptions, TimelineCutOptions, TimelineEventKind, TimelineFormatOptions,
    capture_live_timeline, format_capabilities_text, format_timeline_text,
    parse_timeline_etl_with_options, probe_etw_capabilities,
};
use occam_mem::win32::{
    ChildProcessGuard, InspectOptions, inspect_process, resolve_best_descendant, resolve_target_pid,
};
use serde::Serialize;

#[derive(Args)]
pub struct TargetArgs {
    /// Target process ID (mutually exclusive with --pid-of-child / --exe-name).
    #[arg(long, conflicts_with_all = ["pid_of_child", "exe_name"])]
    pub pid: Option<u32>,
    /// Resolve target as the live child/descendant process of this parent PID (e.g. a launcher/runner PID); may be combined with --exe-name.
    #[arg(long, alias = "child-of")]
    pub pid_of_child: Option<u32>,
    /// Resolve target by executable name (case-insensitive, with or without `.exe`); may be combined with --pid-of-child or `-- <APPLICATION>...`.
    #[arg(long, alias = "name")]
    pub exe_name: Option<String>,
    /// Follow the GPU-active or heaviest child/descendant process (default ON when launching `-- <APPLICATION>...`, and auto-triggers if a child owns GPU VRAM).
    #[arg(long, conflicts_with = "no_follow_child")]
    pub follow_child: bool,
    /// Disable automatic child-process following (inspect/trace the outer PID directly).
    #[arg(long)]
    pub no_follow_child: bool,
}

#[derive(Args)]
pub struct FilterArgs {
    /// Filter Top-N VidMm allocations by placement (`all`, `local`, `vram`, `bar`, `host`, `demoted`, `evicted`, `unknown`).
    #[arg(long, default_value = "all")]
    placement: String,
    /// Minimum allocation size filter for Top-N tables (e.g. `64K`, `1M`, `64MiB`).
    #[arg(long)]
    min: Option<String>,
    /// Maximum allocation size filter for Top-N tables (e.g. `4M`, `256MiB`).
    #[arg(long)]
    max: Option<String>,
    /// Sort order for Top-N VidMm allocations (`size`, `newest`, `oldest`).
    #[arg(long, default_value = "size")]
    sort: String,
    /// Show inactive adapter segments with 0 samples in text output.
    #[arg(long)]
    all_segments: bool,
    /// Number of top allocations / owners to show in text output.
    #[arg(long, default_value_t = 25)]
    top: usize,
    /// Emit the full report as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
pub struct InspectArgs {
    #[command(flatten)]
    target: TargetArgs,
    /// Delay (ms) after launch/start before taking the snapshot (ignored if `--at-s` is provided).
    #[arg(long, default_value_t = 0)]
    delay_ms: u64,
    /// Comma-separated snapshot timestamps in seconds from launch/start (e.g. `--at-s 64,130`).
    #[arg(long, value_name = "T1,T2,...")]
    at_s: Option<String>,
    /// Optional output file or directory for the rendered report(s) (with `--at-s`, writes per-timestamp files + combined JSON/text).
    #[arg(long, alias = "out")]
    report_out: Option<PathBuf>,
    /// When launching `-- <APPLICATION>...`, wait for the child to exit naturally instead of terminating it after the final snapshot.
    #[arg(long)]
    wait_exit: bool,
    /// Optional TSV mapping address ranges to owners: `start<TAB>end<TAB>owner` (or `start..end<TAB>owner`, `[start..end] -> owner`, or header `start<TAB>size<TAB>owner`); nested ranges allowed (innermost wins).
    #[arg(long)]
    labels: Option<PathBuf>,
    /// Optional DxgKrnl/kernel .etl trace to reconcile against Win32 and QueryVideoMemoryInfo.
    #[arg(long)]
    etl: Option<PathBuf>,
    /// Optional occam capture.db (or capture folder) to join `d12_draw_descriptors`.
    #[arg(long)]
    capture: Option<PathBuf>,
    /// Page stride for QueryWorkingSetEx (1 = exact every 4 KiB page).
    #[arg(long, default_value_t = 1)]
    sample_step: u64,
    #[command(flatten)]
    filter: FilterArgs,
    /// Optional command to launch and inspect (`-- <APPLICATION> [args...]`; auto-follows spawned GPU child).
    #[arg(last = true)]
    application: Vec<OsString>,
}

#[derive(Args)]
pub struct TraceArgs {
    #[command(flatten)]
    target: TargetArgs,
    /// Delay (ms) after launch/start before opening the trace window (ignored if `--at-s` is provided).
    #[arg(long, default_value_t = 0)]
    delay_ms: u64,
    /// Comma-separated trace start timestamps in seconds from launch/start (e.g. `--at-s 64,130`).
    #[arg(long, value_name = "T1,T2,...")]
    at_s: Option<String>,
    /// Recording window in seconds (per snapshot when `--at-s` is set).
    #[arg(long, default_value_t = 5.0)]
    duration: f64,
    /// Low-overhead mode: drops high-volume `Base` (per-draw/scheduler/VSync) and `GPUVA` steady-state events while still capturing full `CAPTURE_STATE` rundown for segments and live allocations.
    #[arg(long)]
    allocs_only: bool,
    /// Maximum ETL file size cap in MiB (default 2048; if reached, recording truncates with a warning rather than failing). On large D3D12 titles (~60k+ allocs), initial + final rundowns alone can use ~250-350 MiB.
    #[arg(long, default_value_t = 2048)]
    max_etl_mb: u32,
    /// Path for the recorded .etl file (defaults to a temp file deleted after parsing unless --keep-etl).
    #[arg(long)]
    out: Option<PathBuf>,
    /// Keep the recorded .etl file on disk after parsing.
    #[arg(long)]
    keep_etl: bool,
    /// Optional output file or directory for the rendered report(s) (with `--at-s`, writes per-timestamp files + combined report).
    #[arg(long)]
    report_out: Option<PathBuf>,
    /// When launching `-- <APPLICATION>...`, wait for the child to exit naturally instead of terminating it after the final snapshot.
    #[arg(long)]
    wait_exit: bool,
    /// Optional TSV mapping address ranges to owners: `start<TAB>end<TAB>owner` (or `start..end<TAB>owner`, `[start..end] -> owner`, or header `start<TAB>size<TAB>owner`); nested ranges allowed (innermost wins).
    #[arg(long)]
    labels: Option<PathBuf>,
    /// Optional occam capture.db (or capture folder) to join `d12_draw_descriptors`.
    #[arg(long)]
    capture: Option<PathBuf>,
    /// Page stride for QueryWorkingSetEx (1 = exact every 4 KiB page).
    #[arg(long, default_value_t = 1)]
    sample_step: u64,
    #[command(flatten)]
    filter: FilterArgs,
    /// Optional command to launch and trace (`-- <APPLICATION> [args...]`; auto-follows spawned GPU child).
    #[arg(last = true)]
    application: Vec<OsString>,
}

#[derive(Args)]
pub struct EtlArgs {
    /// Path to the `.etl` file.
    etl: PathBuf,
    /// Optional target PID filter.
    #[arg(long)]
    pid: Option<u32>,
    /// Optional TSV mapping address ranges to owners: `start<TAB>end<TAB>owner` (or `start..end<TAB>owner`, `[start..end] -> owner`, or header `start<TAB>size<TAB>owner`); nested ranges allowed (innermost wins).
    #[arg(long)]
    labels: Option<PathBuf>,
    /// Optional occam capture.db (or capture folder) to join `d12_draw_descriptors`.
    #[arg(long)]
    capture: Option<PathBuf>,
    #[command(flatten)]
    filter: FilterArgs,
}

#[derive(Args)]
pub struct DiffArgs {
    /// Baseline snapshot JSON or `.etl` trace (`A`).
    a: PathBuf,
    /// Later snapshot JSON or `.etl` trace (`B`).
    b: PathBuf,
    /// Optional PID filter when loading `.etl` inputs.
    #[arg(long)]
    pid: Option<u32>,
    /// Optional TSV mapping address ranges to owners (used to attribute new allocations).
    #[arg(long)]
    labels: Option<PathBuf>,
    #[command(flatten)]
    filter: FilterArgs,
}

#[derive(Args)]
pub struct TimelineFilterArgs {
    /// Filter printed timeline events to duration >= N ms (e.g. `1.0`).
    #[arg(long)]
    min_ms: Option<f64>,
    /// Filter printed timeline events by kind (`gpu_busy`, `submit`, `fence_signal`, `fence_wait`, `present`, `paging`, `vprotect`, `hard_fault`, `cswitch_wait`, `cpu_sample`, `tdr`, `device_removed`).
    #[arg(long)]
    kind: Option<String>,
    /// Filter printed timeline events to a single thread ID.
    #[arg(long)]
    tid: Option<u32>,
    /// Number of top queues / waits / stacks / frames to show.
    #[arg(long, default_value_t = 20)]
    top: usize,
    /// Maximum timeline event lines to print in greppable text mode (0 hides individual `EV` lines).
    #[arg(long, default_value_t = 120)]
    limit: usize,
    /// Print active DxgKrnl process summary (`PIDS`) and exit without per-event listing (helpful to pick `--pid`).
    #[arg(long)]
    list_pids: bool,
    /// Emit structured JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
pub struct TimelineArgs {
    #[command(flatten)]
    target: TargetArgs,
    /// Optional existing `.etl` trace to decode offline instead of recording live.
    #[arg(long)]
    etl: Option<PathBuf>,
    /// Live recording duration in seconds (ignored when `--etl` is given).
    #[arg(long, default_value_t = 3.0)]
    duration: f64,
    /// Disable inline ETW stack capture during live recording.
    #[arg(long)]
    no_stacks: bool,
    /// Maximum ETL file size cap in MiB for live timeline recording (default 1024).
    #[arg(long, default_value_t = 1024)]
    max_etl_mb: u32,
    /// Optional path to save the recorded `.etl` file.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Keep the recorded `.etl` file on disk after parsing.
    #[arg(long)]
    keep_etl: bool,
    /// Cut the timeline (queues, waits, paging/demotion, frames, stacks, EV) strictly to complete present-to-present boundaries `[present[0], present[last]]` (drops pre-first-present startup/rundown and post-last-present tail). Combine with `--frame N` to isolate a single frame.
    #[arg(long)]
    between_presents: bool,
    /// Isolate one 0-based complete present-to-present frame `[present[N], present[N+1]]` (implies `--between-presents`).
    #[arg(long)]
    frame: Option<usize>,
    /// Opt-in exact-size VidMm allocation lookup for the target PID (e.g. `1792MiB`): prints every alive match (resident, demoted, evicted, or uncommitted) with handle, CpuVisible flag, rundown priority, segment/residency, and CPU/GPU VA ranges, with no top-N cutoff and an explicit zero-match count.
    #[arg(long, value_name = "SIZE")]
    alloc_size: Option<String>,
    /// Print every exact-size bucket of the PID's alive VidMm allocation histogram (by segment/residency, kind, and priority) and every handle-joined eviction row without top-N truncation.
    #[arg(long)]
    alloc_hist: bool,
    #[command(flatten)]
    view: TimelineFilterArgs,
}

#[derive(Args)]
pub struct FlightArgs {
    #[command(flatten)]
    target: TargetArgs,
    /// In-memory QPC ring duration in seconds (default 10.0; zero disk writes while armed).
    #[arg(long, default_value_t = 10.0)]
    ring_secs: f64,
    /// Submit stall threshold in seconds (default 2.0): dumps ring on in-flight GPU stall or submit silence while process is alive (only active when `stall` is enabled in `--on`).
    #[arg(long, default_value_t = 2.0)]
    stall_secs: f64,
    /// Comma-separated trigger set (`all`, or subset of `tdr,device-removed,removal,nvlddmkm,stall,exit,nonzero-exit`; defaults to `tdr,device-removed,nvlddmkm,nonzero-exit` when launching `-- <APPLICATION>...`, or `all` when attaching to a PID).
    #[arg(long)]
    on: Option<String>,
    /// Keep watching after a non-fatal dump (e.g. stall) until `--max-wait`, fatal removal/TDR, `--max-dumps`, or exit (always numbered when `--out` is set; enabled automatically when launching `-- <APPLICATION>...` unless `--stop-on-trigger` is passed).
    #[arg(long, conflicts_with = "stop_on_trigger")]
    rearm: bool,
    /// Stop early (and terminate a launched `-- <APPLICATION>...` child) immediately after the first trigger dump instead of waiting for the child to exit.
    #[arg(long, conflicts_with_all = ["rearm", "max_dumps"])]
    stop_on_trigger: bool,
    /// Stop early (and terminate a launched `-- <APPLICATION>...` child) after writing N trigger dumps (omitted = run until child exit when launching `-- <APPLICATION>...`).
    #[arg(long, value_name = "N")]
    max_dumps: Option<usize>,
    /// Optional maximum wall-clock seconds to stay armed before dumping cleanly.
    #[arg(long)]
    max_wait: Option<f64>,
    /// Dump when the target exits with a non-zero exit code (skipping clean exit code 0; default when launching `-- <APPLICATION>...`).
    #[arg(long)]
    dump_on_nonzero_exit: bool,
    /// Do not dump if the target process exits cleanly (or at all unless `--dump-on-nonzero-exit` is set).
    #[arg(long)]
    no_dump_on_exit: bool,
    /// Disable querying Windows System Event Log (`nvlddmkm` / `Display` / `DXGKrnl`) on fault/exit.
    #[arg(long)]
    no_event_log: bool,
    /// Disable final Win32/D3DKMT lightweight memory snapshot on dump.
    #[arg(long)]
    no_final_mem: bool,
    /// Disable inline ETW stack capture.
    #[arg(long)]
    no_stacks: bool,
    /// Maximum retained events in the in-memory ring (default 600000 ~ 10s at 60k target ev/s).
    #[arg(long, default_value_t = 600_000)]
    max_ring_events: usize,
    /// Optional output file path for the dumped flight report (also prints a one-line summary to stdout).
    #[arg(long)]
    out: Option<PathBuf>,
    #[command(flatten)]
    view: TimelineFilterArgs,
    /// Optional bare command to launch with ZERO Vulkan layer and zero disk writes while armed (`-- <APPLICATION> [args...]`; runs until child exits unless `--stop-on-trigger` / `--max-dumps` / `--max-wait` is set, auto-follows spawned child, and defaults `--on` to `tdr,device-removed,nvlddmkm,nonzero-exit`).
    #[arg(last = true)]
    application: Vec<OsString>,
}

#[derive(Subcommand)]
pub enum MemCommand {
    /// Zero-suspend Win32 + D3DKMT snapshot of a running process (optionally enriched with an .etl, --labels, and --capture).
    Inspect(Box<InspectArgs>),
    /// Live zero-suspend trace: records system-wide DxgKrnl + kernel HardFaults ETW (with rundown), snapshots Win32 + D3DKMT, and reconciles.
    /// Note: DxgKrnl is a system-wide kernel provider (~150-300k events/s, ~70 MB/s on active D3D12 titles); pass --allocs-only and/or --max-etl-mb to reduce ETL volume beside timed runs.
    Trace(Box<TraceArgs>),
    /// Offline analysis of an existing DxgKrnl / WPR / xperf `.etl` trace (optionally joined with --labels and --capture).
    Etl(Box<EtlArgs>),
    /// Diff two `occam mem` JSON reports or `.etl` traces to show new/grown allocations grouped by placement, owner, and size class.
    Diff(Box<DiffArgs>),
    /// Unified QPC timeline + wait attribution + out-of-process symbolized CPU stacks (live or offline `.etl`), greppable text + JSON.
    Timeline(Box<TimelineArgs>),
    /// 10-second in-memory real-time ETW flight-recorder ring that dumps on device removal (`0x887a0006`/TDR) or 2 s submit stall (zero disk writes while armed).
    Flight(Box<FlightArgs>),
    /// Probe which ETW kernel/system providers and StackWalk flags succeed non-admin on this machine.
    EtwCaps {
        /// Emit structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Passive per-region VA/commit/resident/mapped-file map (`VirtualQueryEx` + `QueryWorkingSetEx`, zero suspends).
    Map {
        /// Target process ID.
        pid: u32,
        /// Minimum region size filter (e.g. `64K`, `1M`).
        #[arg(long)]
        min: Option<String>,
        /// Show committed regions only (hide `MEM_RESERVE`).
        #[arg(long)]
        committed: bool,
        /// Filter by memory type (`private`, `mapped`, `image`).
        #[arg(long, rename_all = "kebab-case")]
        mem_type: Option<String>,
        /// Sort order (`va`, `size`, `resident`, `private`).
        #[arg(long, default_value = "va")]
        sort: String,
        /// Maximum rows to display (0 = all).
        #[arg(long, default_value_t = 200)]
        limit: usize,
        /// Page stride for `QueryWorkingSetEx` (default 1 = exact every 4 KiB page).
        #[arg(long, default_value_t = 1)]
        sample_step: u64,
        /// Emit full structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Passive out-of-process `ReadProcessMemory` hex/struct peek (zero suspends).
    Peek {
        /// Target process ID.
        pid: u32,
        /// Virtual address to read (hex like `0x7ff6...` or decimal).
        address: String,
        /// Number of bytes to read (default 64).
        #[arg(default_value_t = 64)]
        len: usize,
        /// Output decode format (`hex`, `u32`, `u64`, `ptr`, `f32`, `f64`, `utf8`, `utf16`).
        #[arg(long, default_value = "hex")]
        format: String,
        /// Emit structured JSON.
        #[arg(long)]
        json: bool,
    },
}

pub fn run(cmd: MemCommand) -> Result<(), String> {
    match cmd {
        MemCommand::Inspect(args) => {
            let InspectArgs {
                target,
                delay_ms,
                at_s,
                report_out,
                wait_exit,
                labels,
                etl,
                capture,
                sample_step,
                filter,
                application,
            } = *args;
            let fmt_opts = build_format_options(&filter)?;
            let label_map = load_labels(labels.as_deref())?;
            let schedule = build_snapshot_schedule(at_s.as_deref(), delay_ms)?;
            let multi_mode = at_s.is_some();

            let (mut child_guard, base_pid, launched) =
                prepare_target_or_launch(&target, &application, !wait_exit)?;
            let t0 = Instant::now();
            let mut snapshots = Vec::with_capacity(schedule.len());
            let mut run_warnings = Vec::new();
            let mut child_exit_code: Option<i32> = None;

            for (idx, &target_s) in schedule.iter().enumerate() {
                if let Some(code) = wait_until_elapsed(t0, target_s, child_guard.as_mut())? {
                    child_exit_code = Some(code);
                    run_warnings.push(format!(
                        "launched process exited early at t={:.2}s with exit_code={code} before snapshot #{} (target t={target_s:.1}s)",
                        t0.elapsed().as_secs_f64(),
                        idx + 1
                    ));
                    break;
                }
                let actual_s = t0.elapsed().as_secs_f64();
                let (pid, followed_from, follow_note) =
                    resolve_active_pid_for_snapshot(base_pid, &target, launched);

                let mut etw_rep = etl
                    .as_deref()
                    .map(|p| parse_etl(p, Some(pid)))
                    .transpose()?;
                let win32 = match inspect_process(pid, InspectOptions { sample_step }) {
                    Ok(w) => Some(w),
                    Err(e) if etw_rep.is_some() => {
                        if let Some(ref mut er) = etw_rep {
                            er.warnings.push(format!(
                                "Win32 process inspection unavailable ({e}); showing ETW adapter-wide / PID data only"
                            ));
                        }
                        None
                    }
                    Err(e) => {
                        if multi_mode && !snapshots.is_empty() {
                            run_warnings.push(format!(
                                "snapshot #{} @ t={target_s:.1}s failed (pid={pid}): {e}",
                                idx + 1
                            ));
                            break;
                        }
                        return Err(e);
                    }
                };
                let cap_rep = capture
                    .as_deref()
                    .map(|p| join_capture(p, &label_map, etw_rep.as_ref()))
                    .transpose()?;
                let mut rep = reconcile(win32, etw_rep, &label_map, cap_rep);
                if let Some(note) = follow_note {
                    rep.warnings.push(note);
                }

                if multi_mode && let Some(ref out_target) = report_out {
                    let per_file = stamped_report_path(out_target, target_s, filter.json);
                    write_single_report(&per_file, &rep, Some(&label_map), &fmt_opts, filter.json)?;
                }

                snapshots.push(TimedSnapshot {
                    index: idx,
                    target_s,
                    actual_s,
                    pid,
                    followed_from_pid: followed_from,
                    report: rep,
                });
            }

            if let Some(ref mut guard) = child_guard {
                if wait_exit {
                    if child_exit_code.is_none()
                        && let Ok(st) = guard.wait()
                    {
                        child_exit_code = st.code();
                    }
                } else {
                    if child_exit_code.is_none()
                        && let Ok(Some(st)) = guard.try_wait()
                    {
                        child_exit_code = st.code();
                    }
                    guard.terminate_tree();
                }
            }

            emit_snapshot_results(
                snapshots,
                multi_mode,
                launched.then_some(base_pid),
                child_exit_code,
                run_warnings,
                report_out.as_deref(),
                Some(&label_map),
                &fmt_opts,
                filter.json,
            )
        }
        MemCommand::Trace(args) => {
            let TraceArgs {
                target,
                delay_ms,
                at_s,
                duration,
                allocs_only,
                max_etl_mb,
                out: etl_out,
                keep_etl,
                report_out,
                wait_exit,
                labels,
                capture,
                sample_step,
                filter,
                application,
            } = *args;
            let fmt_opts = build_format_options(&filter)?;
            let label_map = load_labels(labels.as_deref())?;
            let schedule = build_snapshot_schedule(at_s.as_deref(), delay_ms)?;
            let multi_mode = at_s.is_some();

            let (mut child_guard, base_pid, launched) =
                prepare_target_or_launch(&target, &application, !wait_exit)?;
            let t0 = Instant::now();
            let mut snapshots = Vec::with_capacity(schedule.len());
            let mut run_warnings = Vec::new();
            let mut child_exit_code: Option<i32> = None;

            for (idx, &target_s) in schedule.iter().enumerate() {
                if let Some(code) = wait_until_elapsed(t0, target_s, child_guard.as_mut())? {
                    child_exit_code = Some(code);
                    run_warnings.push(format!(
                        "launched process exited early at t={:.2}s with exit_code={code} before trace #{} (target t={target_s:.1}s)",
                        t0.elapsed().as_secs_f64(),
                        idx + 1
                    ));
                    break;
                }
                let actual_s = t0.elapsed().as_secs_f64();
                let (mut pid, mut followed_from, mut follow_note) =
                    resolve_active_pid_for_snapshot(base_pid, &target, launched);

                let is_temp = etl_out.is_none();
                let etl_path = match etl_out.as_ref() {
                    Some(base) if multi_mode => stamped_etl_path(base, target_s),
                    Some(base) => base.clone(),
                    None => std::env::temp_dir().join(format!(
                        "occam_mem_{}_{}_{}.etl",
                        pid,
                        std::process::id(),
                        idx
                    )),
                };
                let mut trace_opts = LiveTraceOptions::new(etl_path.clone());
                trace_opts.max_file_mb = max_etl_mb.max(16);
                if allocs_only {
                    trace_opts.dxgkrnl_keywords = DXGKRNL_KEYWORDS_ALLOCS_ONLY;
                }
                let mut sess = TraceSession::start(trace_opts)?;
                let hf_enabled = sess.hard_fault_provider_enabled;
                let mut extra_warnings = Vec::new();

                let dur_ms = (duration.max(0.1) * 1000.0) as u64;
                let window_end = Instant::now() + Duration::from_millis(dur_ms);
                while Instant::now() < window_end {
                    let rem = window_end.saturating_duration_since(Instant::now());
                    std::thread::sleep(rem.min(Duration::from_millis(50)));
                    if let Some(ref mut g) = child_guard
                        && let Ok(Some(st)) = g.try_wait()
                    {
                        child_exit_code = st.code();
                        extra_warnings.push(format!(
                            "launched process exited during trace window (exit_code={:?})",
                            child_exit_code
                        ));
                        break;
                    }
                }

                // Re-resolve at the end of the trace window in case the child spawned or initialized
                // its GPU device during the window!
                if !target.no_follow_child {
                    let (pid2, f2, note2) =
                        resolve_active_pid_for_snapshot(base_pid, &target, launched);
                    if pid2 != pid {
                        pid = pid2;
                        followed_from = f2;
                        follow_note = note2;
                    }
                }

                // Take zero-suspend Win32 + D3DKMT snapshot while target is live; if the target is a
                // protected process (e.g. dwm.exe -> Access Denied), still keep the ETW adapter-wide + PID report!
                let win32 = match inspect_process(pid, InspectOptions { sample_step }) {
                    Ok(w) => Some(w),
                    Err(e) => {
                        extra_warnings.push(format!(
                            "Win32 process inspection unavailable ({e}); showing ETW adapter-wide / PID data only"
                        ));
                        None
                    }
                };
                sess.capture_state(DXGKRNL_KEYWORDS_DEFAULT);
                std::thread::sleep(Duration::from_millis(150));
                let stop_res = sess.stop_with_stats()?;
                let mut warnings = stop_res.warnings;
                warnings.extend(extra_warnings);

                let mut etw_rep = parse_etl(&stop_res.etl_path, Some(pid))?;
                etw_rep.events_lost = stop_res.events_lost;
                etw_rep.truncated_by_max_size = stop_res.truncated_by_max_size;
                etw_rep.apply_live_session_metadata(hf_enabled, warnings);

                if is_temp && !keep_etl {
                    let _ = std::fs::remove_file(&stop_res.etl_path);
                }

                let cap_rep = capture
                    .as_deref()
                    .map(|p| join_capture(p, &label_map, Some(&etw_rep)))
                    .transpose()?;
                let mut rep = reconcile(win32, Some(etw_rep), &label_map, cap_rep);
                if let Some(note) = follow_note {
                    rep.warnings.push(note);
                }

                if multi_mode && let Some(ref out_target) = report_out {
                    let per_file = stamped_report_path(out_target, target_s, filter.json);
                    write_single_report(&per_file, &rep, Some(&label_map), &fmt_opts, filter.json)?;
                }

                snapshots.push(TimedSnapshot {
                    index: idx,
                    target_s,
                    actual_s,
                    pid,
                    followed_from_pid: followed_from,
                    report: rep,
                });
            }

            if let Some(ref mut guard) = child_guard {
                if wait_exit {
                    if child_exit_code.is_none()
                        && let Ok(st) = guard.wait()
                    {
                        child_exit_code = st.code();
                    }
                } else {
                    if child_exit_code.is_none()
                        && let Ok(Some(st)) = guard.try_wait()
                    {
                        child_exit_code = st.code();
                    }
                    guard.terminate_tree();
                }
            }

            emit_snapshot_results(
                snapshots,
                multi_mode,
                launched.then_some(base_pid),
                child_exit_code,
                run_warnings,
                report_out.as_deref(),
                Some(&label_map),
                &fmt_opts,
                filter.json,
            )
        }
        MemCommand::Etl(args) => {
            let EtlArgs {
                etl,
                pid,
                labels,
                capture,
                filter,
            } = *args;
            let fmt_opts = build_format_options(&filter)?;
            let label_map = load_labels(labels.as_deref())?;
            let etw_rep = parse_etl(&etl, pid)?;
            let cap_rep = capture
                .as_deref()
                .map(|p| join_capture(p, &label_map, Some(&etw_rep)))
                .transpose()?;
            let rep = reconcile(None, Some(etw_rep), &label_map, cap_rep);
            emit(&rep, Some(&label_map), &fmt_opts, filter.json)
        }
        MemCommand::Diff(args) => {
            let DiffArgs {
                a,
                b,
                pid,
                labels,
                filter,
            } = *args;
            let fmt_opts = build_format_options(&filter)?;
            let label_map = load_labels(labels.as_deref())?;
            let rep_a = load_report_or_etl(&a, pid, &label_map)?;
            let rep_b = load_report_or_etl(&b, pid, &label_map)?;
            let diff = diff_reports(
                &a.display().to_string(),
                &rep_a,
                &b.display().to_string(),
                &rep_b,
                &label_map,
            );
            if filter.json {
                let s = serde_json::to_string_pretty(&diff)
                    .map_err(|e| format!("serialize diff: {e}"))?;
                println!("{s}");
            } else {
                println!("{}", format_diff_text(&diff, &fmt_opts));
            }
            Ok(())
        }
        MemCommand::Timeline(args) => {
            let kind_filter = args
                .view
                .kind
                .as_deref()
                .map(TimelineEventKind::parse_filter)
                .transpose()?;
            let fmt_opts = TimelineFormatOptions {
                min_ms: args.view.min_ms,
                kind: kind_filter,
                tid: args.view.tid,
                top: args.view.top,
                limit: args.view.limit,
                list_pids: args.view.list_pids,
            };
            let alloc_size_bytes = args
                .alloc_size
                .as_deref()
                .map(parse_byte_size)
                .transpose()?;
            let cut = TimelineCutOptions {
                between_presents: args.between_presents || args.frame.is_some(),
                frame_index: args.frame,
                alloc_size_bytes,
                full_alloc_hist: args.alloc_hist,
            };
            let rep = if let Some(ref etl_path) = args.etl {
                let pid = if args.target.pid.is_some()
                    || args.target.pid_of_child.is_some()
                    || args.target.exe_name.is_some()
                {
                    Some(resolve_target_pid(
                        args.target.pid,
                        args.target.pid_of_child,
                        args.target.exe_name.as_deref(),
                    )?)
                } else {
                    None
                };
                let mut sym = pid
                    .map(Symbolizer::for_process)
                    .unwrap_or_else(|| Symbolizer::new(None));
                parse_timeline_etl_with_options(etl_path, pid, &mut sym, cut)?
            } else {
                let pid = resolve_target_pid(
                    args.target.pid,
                    args.target.pid_of_child,
                    args.target.exe_name.as_deref(),
                )?;
                capture_live_timeline(LiveTimelineOptions {
                    pid,
                    duration_secs: args.duration,
                    enable_stacks: !args.no_stacks,
                    max_etl_mb: args.max_etl_mb,
                    etl_out: args.out,
                    keep_etl: args.keep_etl,
                    cut,
                })?
            };
            if args.view.json {
                let s = serde_json::to_string_pretty(&rep)
                    .map_err(|e| format!("serialize timeline: {e}"))?;
                println!("{s}");
            } else {
                println!("{}", format_timeline_text(&rep, &fmt_opts));
            }
            if rep.target_events == 0
                && let Some(exit_ms) = rep.target_exited_at_ms
            {
                let code_note = rep
                    .target_exit_code
                    .map(|c| format!(" (exit_code={c:#x})"))
                    .unwrap_or_default();
                return Err(format!(
                    "target pid {} exited at +{exit_ms:.0} ms{code_note} with 0 target events",
                    rep.pid.unwrap_or(0)
                ));
            }
            Ok(())
        }
        MemCommand::Flight(args) => {
            let launched = !args.application.is_empty();
            let policy = resolve_flight_policy(&args, launched)?;
            let kind_filter = args
                .view
                .kind
                .as_deref()
                .map(TimelineEventKind::parse_filter)
                .transpose()?;
            let fmt_opts = TimelineFormatOptions {
                min_ms: args.view.min_ms,
                kind: kind_filter,
                tid: args.view.tid,
                top: args.view.top,
                limit: args.view.limit,
                list_pids: args.view.list_pids,
            };
            let (mut child_guard, pid, _) =
                prepare_target_or_launch(&args.target, &args.application, true)?;
            let out_base = args.out.clone();
            let as_json = args.view.json;
            let always_number = policy.always_number_dumps;

            let follow_child = !args.target.no_follow_child
                && (launched || args.target.follow_child || args.target.pid_of_child.is_some());

            let dumps = run_flight_recorder_with_callback(
                FlightRecorderOptions {
                    pid,
                    ring_secs: args.ring_secs,
                    stall_secs: args.stall_secs,
                    triggers: policy.triggers,
                    rearm: policy.rearm,
                    keep_running_until_exit: policy.keep_running_until_exit,
                    max_dumps: policy.max_dumps,
                    max_wait_secs: args.max_wait,
                    dump_on_exit: policy.dump_on_exit,
                    dump_on_nonzero_exit: policy.dump_on_nonzero_exit,
                    follow_child,
                    exe_name: args.target.exe_name.clone(),
                    capture_event_log: !args.no_event_log,
                    capture_final_memory: !args.no_final_mem,
                    enable_stacks: !args.no_stacks,
                    max_ring_events: args.max_ring_events,
                },
                |dump_idx, rep| {
                    let rendered = if as_json {
                        serde_json::to_string_pretty(&rep)
                            .map_err(|e| format!("serialize flight report: {e}"))?
                    } else {
                        format_timeline_text(&rep, &fmt_opts)
                    };
                    if let Some(ref base) = out_base {
                        let dest = flight_dump_path(base, dump_idx, always_number);
                        if let Some(parent) = dest.parent()
                            && !parent.as_os_str().is_empty()
                        {
                            let _ = std::fs::create_dir_all(parent);
                        }
                        std::fs::write(&dest, &rendered)
                            .map_err(|e| format!("write flight report {}: {e}", dest.display()))?;
                        println!(
                            "flight dump #{dump_idx} written to {} (trigger={:?}, events={}, retained_secs={:.2}, evlog={})",
                            dest.display(),
                            rep.flight_trigger.as_ref().map(|t| t.reason.as_str()),
                            rep.target_events,
                            rep.flight_trigger
                                .as_ref()
                                .map(|t| t.retained_secs)
                                .unwrap_or(rep.duration_ms / 1000.0),
                            rep.event_log_errors.len(),
                        );
                    } else {
                        println!("{rendered}");
                    }
                    Ok(())
                },
            )?;
            if let Some(ref mut guard) = child_guard {
                let early_stop_possible =
                    args.stop_on_trigger || policy.max_dumps.is_some() || args.max_wait.is_some();
                if early_stop_possible {
                    guard.terminate_tree();
                } else {
                    let _ = guard.wait();
                    guard.terminate_tree();
                }
            }
            if dumps == 0 {
                println!(
                    "flight recorder exited cleanly without firing any configured trigger (--on={})",
                    policy.effective_on
                );
            }
            Ok(())
        }
        MemCommand::EtwCaps { json } => {
            let rep = probe_etw_capabilities()?;
            if json {
                let s = serde_json::to_string_pretty(&rep)
                    .map_err(|e| format!("serialize etw-caps: {e}"))?;
                println!("{s}");
            } else {
                println!("{}", format_capabilities_text(&rep));
            }
            Ok(())
        }
        MemCommand::Map {
            pid,
            min,
            committed,
            mem_type,
            sort,
            limit,
            sample_step,
            json,
        } => {
            let min_bytes = min
                .as_deref()
                .map(parse_byte_size)
                .transpose()?
                .unwrap_or(0);
            let rep = build_memory_map(
                pid,
                &MapOptions {
                    sample_step,
                    min_bytes,
                    committed_only: committed,
                    type_filter: mem_type,
                    sort_by: sort,
                    limit,
                },
            )?;
            if json {
                let s = serde_json::to_string_pretty(&rep)
                    .map_err(|e| format!("serialize map: {e}"))?;
                println!("{s}");
            } else {
                print!("{}", format_memory_map_text(&rep));
            }
            Ok(())
        }
        MemCommand::Peek {
            pid,
            address,
            len,
            format,
            json,
        } => {
            let va = occam_bin::parse_hex_or_dec_u64(&address).map_err(|e| e.to_string())?;
            let res = peek_process_memory(pid, va, len, &format)?;
            if json {
                let s = serde_json::to_string_pretty(&res)
                    .map_err(|e| format!("serialize peek: {e}"))?;
                println!("{s}");
            } else {
                println!(
                    "PEEK pid={} addr={} read={}/{}B format={} suspends={}",
                    res.pid,
                    res.address_hex,
                    res.bytes_read,
                    res.requested_len,
                    res.format,
                    res.thread_suspends
                );
                if res.format == "hex" {
                    let bytes: Vec<u8> = (0..res.hex.len())
                        .step_by(2)
                        .filter_map(|i| u8::from_str_radix(&res.hex[i..i + 2], 16).ok())
                        .collect();
                    print!("{}", format_hex_dump(res.address, &bytes));
                } else {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&res.decoded).unwrap_or_default()
                    );
                }
            }
            Ok(())
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ResolvedFlightPolicy {
    effective_on: String,
    triggers: FlightTriggers,
    rearm: bool,
    keep_running_until_exit: bool,
    max_dumps: Option<usize>,
    dump_on_exit: bool,
    dump_on_nonzero_exit: bool,
    always_number_dumps: bool,
}

fn resolve_flight_policy(
    args: &FlightArgs,
    launched: bool,
) -> Result<ResolvedFlightPolicy, String> {
    if args.max_dumps == Some(0) {
        return Err("--max-dumps must be >= 1".into());
    }
    let effective_on = args
        .on
        .as_deref()
        .unwrap_or(if launched { DEFAULT_LAUNCH_ON } else { "all" })
        .to_string();
    let triggers = FlightTriggers::parse(&effective_on)?;

    let (rearm, keep_running_until_exit, max_dumps) = if args.stop_on_trigger {
        (false, false, Some(1))
    } else if launched {
        (true, true, args.max_dumps)
    } else {
        (
            args.rearm || args.max_dumps.is_some_and(|n| n > 1),
            false,
            args.max_dumps,
        )
    };

    let (dump_on_exit, dump_on_nonzero_exit) = if args.dump_on_nonzero_exit {
        (false, true)
    } else {
        (!args.no_dump_on_exit, !args.no_dump_on_exit)
    };

    Ok(ResolvedFlightPolicy {
        effective_on,
        triggers,
        rearm,
        keep_running_until_exit,
        max_dumps,
        dump_on_exit,
        dump_on_nonzero_exit,
        always_number_dumps: args.rearm,
    })
}

fn flight_dump_path(base: &Path, dump_idx: usize, always_number: bool) -> PathBuf {
    if always_number || dump_idx > 1 {
        let stem = base
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("flight");
        let ext = base.extension().and_then(|s| s.to_str());
        let name = match ext {
            Some(e) => format!("{stem}.{dump_idx}.{e}"),
            None => format!("{stem}.{dump_idx}"),
        };
        base.with_file_name(name)
    } else {
        base.to_path_buf()
    }
}

fn build_format_options(filter: &FilterArgs) -> Result<FormatOptions, String> {
    Ok(FormatOptions {
        top: filter.top,
        placement: PlacementFilter::parse(&filter.placement)?,
        min_bytes: filter.min.as_deref().map(parse_byte_size).transpose()?,
        max_bytes: filter.max.as_deref().map(parse_byte_size).transpose()?,
        sort: AllocSort::parse(&filter.sort)?,
        all_segments: filter.all_segments,
    })
}

fn load_labels(path: Option<&std::path::Path>) -> Result<LabelMap, String> {
    match path {
        Some(p) => LabelMap::from_file(p),
        None => Ok(LabelMap::default()),
    }
}

fn emit(
    rep: &occam_mem::reconcile::MemReport,
    labels: Option<&LabelMap>,
    opts: &FormatOptions,
    json: bool,
) -> Result<(), String> {
    if json {
        let s = serde_json::to_string_pretty(rep).map_err(|e| format!("serialize report: {e}"))?;
        println!("{s}");
    } else {
        println!("{}", format_text_with_options(rep, labels, opts));
    }
    Ok(())
}

#[derive(Serialize)]
struct TimedSnapshot {
    index: usize,
    target_s: f64,
    actual_s: f64,
    pid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    followed_from_pid: Option<u32>,
    report: occam_mem::reconcile::MemReport,
}

#[derive(Serialize)]
struct MultiSnapshotReport {
    #[serde(skip_serializing_if = "Option::is_none")]
    launched_pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    child_exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
    snapshots: Vec<TimedSnapshot>,
}

fn parse_at_s_schedule(spec: &str) -> Result<Vec<f64>, String> {
    let mut times = Vec::new();
    for raw in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let trimmed = raw
            .strip_suffix('s')
            .or_else(|| raw.strip_suffix('S'))
            .unwrap_or(raw);
        let t: f64 = trimmed
            .parse()
            .map_err(|e| format!("invalid --at-s value {raw:?}: {e}"))?;
        if !t.is_finite() || t < 0.0 {
            return Err(format!("invalid negative/non-finite --at-s value {raw:?}"));
        }
        times.push(t);
    }
    if times.is_empty() {
        return Err(
            "--at-s must specify at least one timestamp in seconds (e.g. --at-s 64,130)".into(),
        );
    }
    times.sort_by(|a, b| a.total_cmp(b));
    Ok(times)
}

fn build_snapshot_schedule(at_s: Option<&str>, delay_ms: u64) -> Result<Vec<f64>, String> {
    if let Some(spec) = at_s {
        parse_at_s_schedule(spec)
    } else {
        Ok(vec![delay_ms as f64 / 1000.0])
    }
}

fn prepare_target_or_launch(
    target: &TargetArgs,
    application: &[OsString],
    kill_on_drop: bool,
) -> Result<(Option<ChildProcessGuard>, u32, bool), String> {
    if !application.is_empty() {
        if target.pid.is_some() || target.pid_of_child.is_some() {
            return Err("cannot combine --pid or --pid-of-child with `-- <APPLICATION>...`".into());
        }
        let guard = ChildProcessGuard::spawn(application, kill_on_drop)?;
        let pid = guard.pid();
        Ok((Some(guard), pid, true))
    } else {
        let pid = resolve_target_pid(target.pid, target.pid_of_child, target.exe_name.as_deref())?;
        Ok((None, pid, false))
    }
}

fn wait_until_elapsed(
    t0: Instant,
    target_s: f64,
    mut child: Option<&mut ChildProcessGuard>,
) -> Result<Option<i32>, String> {
    let target_dur = Duration::from_secs_f64(target_s.max(0.0));
    while t0.elapsed() < target_dur {
        if let Some(ref mut g) = child
            && let Some(st) = g.try_wait()?
        {
            return Ok(Some(st.code().unwrap_or(-1)));
        }
        let rem = target_dur.saturating_sub(t0.elapsed());
        std::thread::sleep(rem.min(Duration::from_millis(50)));
    }
    if let Some(ref mut g) = child
        && let Some(st) = g.try_wait()?
    {
        return Ok(Some(st.code().unwrap_or(-1)));
    }
    Ok(None)
}

fn resolve_active_pid_for_snapshot(
    base_pid: u32,
    target: &TargetArgs,
    launched: bool,
) -> (u32, Option<u32>, Option<String>) {
    if target.no_follow_child {
        return (base_pid, None, None);
    }
    let prefer_child = launched || target.follow_child;
    let res = resolve_best_descendant(base_pid, target.exe_name.as_deref(), prefer_child);
    if res.followed {
        let exe = res.exe_name.as_deref().unwrap_or("?");
        let vram_mib =
            (res.d3dkmt_local_bytes + res.d3dkmt_non_local_bytes) as f64 / (1024.0 * 1024.0);
        let note = format!(
            "auto-followed child pid={} ({exe}, D3DKMT={vram_mib:.1} MiB) from outer pid={base_pid} (pass --no-follow-child to target outer pid)",
            res.pid
        );
        (res.pid, Some(base_pid), Some(note))
    } else {
        (base_pid, None, None)
    }
}

fn fmt_time_tag(t_s: f64) -> String {
    if (t_s - t_s.round()).abs() < 1e-6 {
        format!("t{}s", t_s.round() as u64)
    } else {
        format!("t{:.1}s", t_s).replace('.', "p")
    }
}

fn stamped_etl_path(base: &Path, t_s: f64) -> PathBuf {
    let tag = fmt_time_tag(t_s);
    if base.is_dir() {
        return base.join(format!("trace_{tag}.etl"));
    }
    let stem = base.file_stem().and_then(|s| s.to_str()).unwrap_or("trace");
    let ext = base.extension().and_then(|s| s.to_str()).unwrap_or("etl");
    base.with_file_name(format!("{stem}.{tag}.{ext}"))
}

fn stamped_report_path(base: &Path, t_s: f64, json: bool) -> PathBuf {
    let tag = fmt_time_tag(t_s);
    let default_ext = if json { "json" } else { "txt" };
    if base.is_dir() || base.to_string_lossy().ends_with(['\\', '/']) {
        return base.join(format!("snapshot_{tag}.{default_ext}"));
    }
    let stem = base
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("snapshot");
    let ext = base
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or(default_ext);
    base.with_file_name(format!("{stem}.{tag}.{ext}"))
}

fn write_single_report(
    dest: &Path,
    rep: &occam_mem::reconcile::MemReport,
    labels: Option<&LabelMap>,
    opts: &FormatOptions,
    json: bool,
) -> Result<(), String> {
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    let rendered = if json {
        serde_json::to_string_pretty(rep).map_err(|e| format!("serialize report: {e}"))?
    } else {
        format_text_with_options(rep, labels, opts)
    };
    std::fs::write(dest, rendered).map_err(|e| format!("write {}: {e}", dest.display()))
}

#[allow(clippy::too_many_arguments)]
fn emit_snapshot_results(
    snapshots: Vec<TimedSnapshot>,
    multi_mode: bool,
    launched_pid: Option<u32>,
    child_exit_code: Option<i32>,
    warnings: Vec<String>,
    report_out: Option<&Path>,
    labels: Option<&LabelMap>,
    opts: &FormatOptions,
    json: bool,
) -> Result<(), String> {
    if !multi_mode {
        if let Some(only) = snapshots.into_iter().next() {
            if let Some(dest) = report_out {
                write_single_report(dest, &only.report, labels, opts, json)?;
            }
            return emit(&only.report, labels, opts, json);
        }
        return Err(warnings
            .into_iter()
            .next()
            .unwrap_or_else(|| "no snapshot captured".into()));
    }

    if json {
        let combined = MultiSnapshotReport {
            launched_pid,
            child_exit_code,
            warnings,
            snapshots,
        };
        let rendered = serde_json::to_string_pretty(&combined)
            .map_err(|e| format!("serialize multi-snapshot report: {e}"))?;
        if let Some(out_target) = report_out {
            let dest = if out_target.is_dir() || out_target.to_string_lossy().ends_with(['\\', '/'])
            {
                out_target.join("snapshots.json")
            } else {
                out_target.to_path_buf()
            };
            if let Some(parent) = dest.parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = std::fs::create_dir_all(parent);
            }
            std::fs::write(&dest, &rendered)
                .map_err(|e| format!("write {}: {e}", dest.display()))?;
        }
        println!("{rendered}");
    } else {
        let mut combined_txt = String::new();
        use std::fmt::Write;
        for w in &warnings {
            let _ = writeln!(combined_txt, "WARN {w}");
        }
        for snap in &snapshots {
            let follow = snap
                .followed_from_pid
                .map(|p| format!(", followed_from={p}"))
                .unwrap_or_default();
            let _ = writeln!(
                combined_txt,
                "=== SNAPSHOT #{} @ t={:.1}s (actual={:.2}s, pid={}{follow}) ===",
                snap.index + 1,
                snap.target_s,
                snap.actual_s,
                snap.pid,
            );
            combined_txt.push_str(&format_text_with_options(&snap.report, labels, opts));
            combined_txt.push('\n');
        }
        if let Some(out_target) = report_out {
            let dest = if out_target.is_dir() || out_target.to_string_lossy().ends_with(['\\', '/'])
            {
                out_target.join("snapshots.txt")
            } else {
                out_target.to_path_buf()
            };
            if let Some(parent) = dest.parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = std::fs::create_dir_all(parent);
            }
            std::fs::write(&dest, &combined_txt)
                .map_err(|e| format!("write {}: {e}", dest.display()))?;
        }
        print!("{combined_txt}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct TestFlightCli {
        #[command(flatten)]
        args: FlightArgs,
    }

    fn parse_flight(argv: &[&str]) -> FlightArgs {
        TestFlightCli::try_parse_from(argv)
            .expect("parse flight args")
            .args
    }

    #[test]
    fn parses_at_s_schedule_sorted() {
        assert_eq!(
            parse_at_s_schedule("130, 64, 1.5s").unwrap(),
            vec![1.5, 64.0, 130.0]
        );
        assert!(parse_at_s_schedule("").is_err());
        assert!(parse_at_s_schedule("-5").is_err());
        assert!(parse_at_s_schedule("abc").is_err());
    }

    #[test]
    fn stamps_paths_cleanly() {
        assert_eq!(
            stamped_report_path(Path::new("out/snap.json"), 64.0, true),
            PathBuf::from("out/snap.t64s.json")
        );
        assert_eq!(
            stamped_etl_path(Path::new("out/mem.etl"), 1.5),
            PathBuf::from("out/mem.t1p5s.etl")
        );
    }

    #[test]
    fn flight_launch_defaults_exclude_stall_and_keep_running() {
        let args = parse_flight(&[
            "flight",
            "--out",
            "flight.json",
            "--",
            "cmd",
            "/c",
            "exit",
            "0",
        ]);
        let pol = resolve_flight_policy(&args, true).unwrap();
        assert_eq!(pol.effective_on, DEFAULT_LAUNCH_ON);
        assert_eq!(pol.triggers, FlightTriggers::launch_default());
        assert!(!pol.triggers.stall);
        assert!(!pol.triggers.exit);
        assert!(pol.triggers.removal_tdr);
        assert!(pol.triggers.nvlddmkm);
        assert!(pol.triggers.nonzero_exit);
        assert!(pol.rearm);
        assert!(pol.keep_running_until_exit);
        assert_eq!(pol.max_dumps, None);
        assert!(!pol.always_number_dumps);
    }

    #[test]
    fn flight_launch_explicit_stall_still_keeps_running_unless_opted_in() {
        let args = parse_flight(&[
            "flight",
            "--on",
            "stall,tdr",
            "--",
            "cmd",
            "/c",
            "exit",
            "0",
        ]);
        let pol = resolve_flight_policy(&args, true).unwrap();
        assert!(pol.triggers.stall);
        assert!(pol.triggers.removal_tdr);
        assert!(pol.rearm);
        assert!(pol.keep_running_until_exit);
        assert_eq!(pol.max_dumps, None);

        let stop_args = parse_flight(&[
            "flight",
            "--stop-on-trigger",
            "--on",
            "stall",
            "--",
            "cmd",
            "/c",
            "exit",
            "0",
        ]);
        let stop_pol = resolve_flight_policy(&stop_args, true).unwrap();
        assert!(!stop_pol.rearm);
        assert!(!stop_pol.keep_running_until_exit);
        assert_eq!(stop_pol.max_dumps, Some(1));

        let capped_args =
            parse_flight(&["flight", "--max-dumps", "3", "--", "cmd", "/c", "exit", "0"]);
        let capped_pol = resolve_flight_policy(&capped_args, true).unwrap();
        assert!(capped_pol.rearm);
        assert!(capped_pol.keep_running_until_exit);
        assert_eq!(capped_pol.max_dumps, Some(3));

        let zero_args =
            parse_flight(&["flight", "--max-dumps", "0", "--", "cmd", "/c", "exit", "0"]);
        assert!(resolve_flight_policy(&zero_args, true).is_err());
    }

    #[test]
    fn flight_attach_defaults_keep_existing_behavior() {
        let args = parse_flight(&["flight", "--pid", "1234"]);
        let pol = resolve_flight_policy(&args, false).unwrap();
        assert_eq!(pol.effective_on, "all");
        assert_eq!(pol.triggers, FlightTriggers::default());
        assert!(!pol.rearm);
        assert!(!pol.keep_running_until_exit);
        assert_eq!(pol.max_dumps, None);

        let capped = parse_flight(&["flight", "--pid", "1234", "--max-dumps", "2"]);
        let capped_pol = resolve_flight_policy(&capped, false).unwrap();
        assert!(capped_pol.rearm);
        assert!(!capped_pol.keep_running_until_exit);
        assert_eq!(capped_pol.max_dumps, Some(2));
    }

    #[test]
    fn flight_dump_path_preserves_exact_first_path_unless_rearm_flag() {
        let base = Path::new("out/flight.json");
        assert_eq!(
            flight_dump_path(base, 1, false),
            PathBuf::from("out/flight.json")
        );
        assert_eq!(
            flight_dump_path(base, 2, false),
            PathBuf::from("out/flight.2.json")
        );
        assert_eq!(
            flight_dump_path(base, 1, true),
            PathBuf::from("out/flight.1.json")
        );
        assert_eq!(
            flight_dump_path(base, 2, true),
            PathBuf::from("out/flight.2.json")
        );
    }
}
