//! `occam record`: enable every available producer on raw Windows QPC time into one
//! crash-safe SQLite WAL timeline store with incremental flushing, Ctrl+C handling,
//! real `cuptiGetTimestamp` QPC anchoring, and Vulkan-submit -> ETW GPU flow correlation.

use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use clap::Args;
use occam_fault::control::{
    LAYER_CTL_ENV, LAYER_START_QPC_ENV, LAYER_STATE_ARMED, LAYER_STATE_DORMANT, LayerControlWriter,
};
use occam_pmu::cupti_pm::{
    CuptiPmReport, PmuCaptureOptions, PmuSampleRow, PmuStatusKind,
    sample_cupti_pmu_around_streaming,
};
use occam_pmu::diagnose::classify_bottleneck_with_context;
use occam_pmu::nvml_watch::{NvmlSample, WatchOptions, watch_nvml_streaming};
use occam_timeline::{
    ProducerRow, ProducerStatus, SliceEvent, TimelineStore, link_vk_submits_to_etw_gpu, ms_to_qpc,
    qpc_delta_to_ms, qpc_freq, qpc_now,
};
use serde_json::json;

use crate::vk_cmd;

static CTRL_C_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(windows)]
mod ctrl_c {
    use super::CTRL_C_REQUESTED;
    use std::sync::atomic::Ordering;

    unsafe extern "system" {
        fn SetConsoleCtrlHandler(
            handler_routine: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
    }

    unsafe extern "system" fn handler(_ctrl_type: u32) -> i32 {
        CTRL_C_REQUESTED.store(true, Ordering::SeqCst);
        1
    }

    pub struct CtrlCGuard;

    impl CtrlCGuard {
        pub fn install() -> Self {
            CTRL_C_REQUESTED.store(false, Ordering::SeqCst);
            unsafe {
                let _ = SetConsoleCtrlHandler(Some(handler), 1);
            }
            Self
        }
    }

    impl Drop for CtrlCGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = SetConsoleCtrlHandler(Some(handler), 0);
            }
        }
    }
}

#[cfg(not(windows))]
mod ctrl_c {
    pub struct CtrlCGuard;
    impl CtrlCGuard {
        pub fn install() -> Self {
            Self
        }
    }
}

#[derive(Args)]
pub struct RecordArgs {
    /// Output SQLite timeline store path.
    #[arg(long, default_value = "occam-timeline.sqlite")]
    pub out: PathBuf,
    /// Attach to an already-running process ID instead of launching an application.
    #[arg(long, conflicts_with = "application")]
    pub pid: Option<u32>,
    /// Delay in milliseconds before arming Vulkan logging and starting CUPTI/ETW/NVML/CPU sampling.
    #[arg(long, default_value_t = 0)]
    pub delay_ms: u64,
    /// Maximum recording duration in milliseconds after delay_ms (default: full process lifetime when launching, 5000 ms for --pid).
    #[arg(long)]
    pub duration_ms: Option<u64>,
    /// Follow the GPU-active/heaviest descendant process (default ON for `-- <cmd>`, also works with `--pid`).
    #[arg(long, conflicts_with = "no_follow_child")]
    pub follow_child: bool,
    /// Disable automatic child-process following (track the outer launcher / specified PID directly).
    #[arg(long)]
    pub no_follow_child: bool,
    /// CUPTI PMU metric preset (overview|memory|pcie|aperture|lmem|stalls|rt|frontend|wfi|all) or comma-separated metric list (default: overview).
    #[arg(long, default_value = "overview")]
    pub metrics: String,
    /// NVML + Windows OS process polling interval in milliseconds.
    #[arg(long, default_value_t = 20)]
    pub interval_ms: u64,
    /// CUPTI PMU hardware sampling frequency in Hz.
    #[arg(long, default_value_t = 500)]
    pub sample_hz: u32,
    /// Windows CPU stack profiler sampling frequency in Hz.
    #[arg(long, default_value_t = 100)]
    pub profile_hz: u32,
    /// Explicit path to VkLayer_occam.json or its directory (auto-discovered if omitted).
    #[arg(long)]
    pub layer: Option<PathBuf>,
    /// Disable CUPTI hardware PMU sampling.
    #[arg(long)]
    pub no_cupti: bool,
    /// Disable DxgKrnl + SystemMemory ETW capture.
    #[arg(long)]
    pub no_etw: bool,
    /// Disable CPU stack sampling (`occam-profile`).
    #[arg(long)]
    pub no_profile: bool,
    /// Disable Vulkan fault-guard / live QPC layer injection.
    #[arg(long)]
    pub no_vk: bool,
    /// Emit recording summary as JSON.
    #[arg(long)]
    pub json: bool,
    /// Target application and its arguments (after `--`).
    #[arg(last = true)]
    pub application: Vec<OsString>,
}

enum StreamMsg {
    SetTarget { pid: u32, launch_qpc: i64 },
    NvmlSample(Box<NvmlSample>),
    CuptiRows(Vec<PmuSampleRow>),
    CpuSamples(Vec<occam_profile::SampleRecord>),
    Finish,
}

#[derive(Default)]
struct LiveFlushStats {
    nvml_events: u64,
    proc_events: u64,
    cupti_events: u64,
    cpu_events: u64,
    vk_events: u64,
    vk_byte_offset: u64,
    fault_ingested: bool,
    fault_trigger_api: Option<String>,
    fault_copied_to: Option<PathBuf>,
}

fn classify_etw_error(err: &str) -> (ProducerStatus, String) {
    let lower = err.to_ascii_lowercase();
    if lower.contains("access")
        || lower.contains("denied")
        || lower.contains("code=5")
        || lower.contains("error 5")
        || lower.contains("elevat")
        || lower.contains("privilege")
        || lower.contains("0x80070005")
    {
        (
            ProducerStatus::Skipped,
            format!(
                "not elevated (DxgKrnl/SystemMemory ETW requires Administrator or Performance Log Users): {err}"
            ),
        )
    } else {
        (ProducerStatus::Error, err.to_string())
    }
}

pub fn run(args: RecordArgs, out: &mut impl Write) -> Result<()> {
    if args.pid.is_none() && args.application.is_empty() {
        bail!(
            "provide either `--pid <PID>` or a target command after `--` (e.g. `occam record -- myapp.exe`)"
        );
    }

    let _ctrl_c_guard = ctrl_c::CtrlCGuard::install();
    let freq = qpc_freq();
    let start_qpc = qpc_now();
    let created_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    let store = TimelineStore::create(&args.out)?;
    store.set_meta("start_qpc", start_qpc)?;
    store.set_meta("end_qpc", start_qpc)?;
    store.set_meta("created_unix_ms", created_unix_ms)?;

    let command_str: String;
    let exe_label: String;
    if let Some(pid) = args.pid {
        command_str = format!("pid:{pid}");
        exe_label = format!("pid:{pid}");
    } else {
        command_str = args
            .application
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(" ");
        exe_label = PathBuf::from(&args.application[0])
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| args.application[0].to_string_lossy().into_owned());
    }
    store.set_meta("command", &command_str)?;

    // Scratch folder for injected Vulkan layer output (live QPC JSONL + optional fault_report.json).
    let vk_scratch = std::env::temp_dir().join(format!(
        "occam_record_vk_{}_{}",
        std::process::id(),
        start_qpc & 0xFFFF_FFFF
    ));
    let vk_events_path = vk_scratch.join("vk_events.jsonl");

    let initial_vk_note: (ProducerStatus, String) = if args.no_vk {
        (ProducerStatus::Skipped, "disabled by --no-vk".to_string())
    } else if args.pid.is_some() {
        (
            ProducerStatus::Skipped,
            "layer injection requires launching target via `occam record -- <app>` (skipped for --pid attach)".to_string(),
        )
    } else {
        (
            ProducerStatus::Active,
            "Vulkan fault-guard + live QPC layer".to_string(),
        )
    };

    // Start dedicated incremental WAL flusher thread (commits every <= 250 ms so killing occam
    // during a target hang still leaves a valid, queryable SQLite store on disk).
    let (tx, rx) = mpsc::channel::<StreamMsg>();
    let flusher_vk_events = vk_events_path.clone();
    let flusher_vk_scratch = vk_scratch.clone();
    let flusher_out_path = args.out.clone();
    let flusher_handle = std::thread::spawn(move || -> Result<(TimelineStore, LiveFlushStats)> {
        let mut store = store;
        let mut stats = LiveFlushStats::default();
        let mut target_pid: Option<u32> = None;
        let mut pending_nvml: Vec<NvmlSample> = Vec::new();
        let mut pending_cupti: Vec<PmuSampleRow> = Vec::new();
        let mut pending_cpu: Vec<occam_profile::SampleRecord> = Vec::new();
        let mut last_flush = Instant::now();
        let mut finished = false;

        let flush_once = |store: &mut TimelineStore,
                          stats: &mut LiveFlushStats,
                          target_pid: Option<u32>,
                          pending_nvml: &mut Vec<NvmlSample>,
                          pending_cupti: &mut Vec<PmuSampleRow>,
                          pending_cpu: &mut Vec<occam_profile::SampleRecord>|
         -> Result<()> {
            let mut w = store.writer()?;
            for s in pending_nvml.drain(..) {
                let (n, p) =
                    occam_pmu::timeline::export_nvml_sample_to_timeline(&s, target_pid, &mut w)?;
                stats.nvml_events += n;
                stats.proc_events += p;
            }
            if !pending_cupti.is_empty() {
                stats.cupti_events += occam_pmu::timeline::export_cupti_rows_to_timeline(
                    pending_cupti,
                    target_pid,
                    &mut w,
                )?;
                pending_cupti.clear();
            }
            if !pending_cpu.is_empty()
                && let Some(pid) = target_pid
            {
                stats.cpu_events +=
                    occam_profile::export_samples_to_timeline(pid, pending_cpu, &mut w)?;
                pending_cpu.clear();
            }
            // Incrementally tail live Vulkan layer JSONL + watch for fault_report.json.
            stats.vk_events += occam_fault::timeline::import_layer_events_jsonl_incremental(
                &flusher_vk_events,
                &mut stats.vk_byte_offset,
                &mut w,
            )?;
            if !stats.fault_ingested {
                let fault_json = flusher_vk_scratch.join("fault_report.json");
                if fault_json.is_file()
                    && let Ok(rep) = occam_fault::report::load_report(&fault_json)
                {
                    stats.vk_events +=
                        occam_fault::timeline::export_fault_report_to_timeline(&rep, &mut w)?;
                    stats.fault_trigger_api = Some(rep.trigger_api.clone());
                    let dst = flusher_out_path.with_extension("fault_report.json");
                    if std::fs::copy(&fault_json, &dst).is_ok() {
                        stats.fault_copied_to = Some(dst);
                    }
                    stats.fault_ingested = true;
                }
            }
            w.set_meta("end_qpc", qpc_now())?;
            if stats.nvml_events > 0 {
                w.record_producer(
                    "pmu_nvml",
                    ProducerStatus::Active,
                    "recording...",
                    stats.nvml_events,
                )?;
            }
            if stats.proc_events > 0 {
                w.record_producer(
                    "proc_os",
                    ProducerStatus::Active,
                    "recording...",
                    stats.proc_events,
                )?;
            }
            if stats.cupti_events > 0 {
                w.record_producer(
                    "pmu_cupti",
                    ProducerStatus::Active,
                    "recording...",
                    stats.cupti_events,
                )?;
            }
            if stats.cpu_events > 0 {
                w.record_producer(
                    "cpu_profile",
                    ProducerStatus::Active,
                    "recording...",
                    stats.cpu_events,
                )?;
            }
            if stats.vk_events > 0 {
                w.record_producer(
                    "vk_fault",
                    ProducerStatus::Active,
                    "recording...",
                    stats.vk_events,
                )?;
            }
            w.commit()?;
            Ok(())
        };

        while !finished {
            match rx.recv_timeout(Duration::from_millis(250)) {
                Ok(StreamMsg::SetTarget { pid, launch_qpc }) => {
                    target_pid = Some(pid);
                    let _ = store.set_meta("target_pid", pid);
                    let _ = store.set_meta("start_qpc", launch_qpc);
                }
                Ok(StreamMsg::NvmlSample(s)) => pending_nvml.push(*s),
                Ok(StreamMsg::CuptiRows(rows)) => pending_cupti.extend(rows),
                Ok(StreamMsg::CpuSamples(samples)) => pending_cpu.extend(samples),
                Ok(StreamMsg::Finish) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                    finished = true;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }

            let pending_total = pending_nvml.len() + pending_cupti.len() + pending_cpu.len();
            if finished
                || pending_total >= 200
                || last_flush.elapsed() >= Duration::from_millis(250)
            {
                let _ = flush_once(
                    &mut store,
                    &mut stats,
                    target_pid,
                    &mut pending_nvml,
                    &mut pending_cupti,
                    &mut pending_cpu,
                );
                last_flush = Instant::now();
            }
        }

        Ok((store, stats))
    });

    // Duration policy: --pid defaults to 5000ms; launched app runs until exit unless --duration-ms is set.
    let duration_cap_ms = args.duration_ms.or_else(|| args.pid.map(|_| 5000));
    let launched = args.pid.is_none();
    let follow_child_enabled = !args.no_follow_child;
    let prefer_child = launched || args.follow_child;
    let stop_flag = Arc::new(AtomicBool::new(false));

    let mut vk_note = initial_vk_note.clone();
    let mut vk_ctl: Option<LayerControlWriter> = None;
    let mut child_guard: Option<occam_mem::win32::ChildProcessGuard> = None;

    // Launch target command immediately (before delay_ms) with the Vulkan layer dormant when delay_ms > 0.
    let launch_qpc: i64;
    let root_pid: u32 = if let Some(pid) = args.pid {
        launch_qpc = qpc_now();
        pid
    } else {
        let mut cmd = Command::new(&args.application[0]);
        cmd.args(&args.application[1..]);

        if !args.no_vk {
            match vk_cmd::resolve_layer_directory(args.layer.as_deref()) {
                Ok((dir, layer_name)) => {
                    std::fs::create_dir_all(&vk_scratch)?;
                    let (layer_path, layers) = vk_cmd::layer_env(&dir, &layer_name)?;
                    let initial_state = if args.delay_ms > 0 {
                        LAYER_STATE_DORMANT
                    } else {
                        LAYER_STATE_ARMED
                    };
                    let planned_arm_qpc = if args.delay_ms > 0 {
                        qpc_now().saturating_add(ms_to_qpc(args.delay_ms as f64, freq))
                    } else {
                        qpc_now()
                    };
                    cmd.env("VK_LAYER_PATH", layer_path)
                        .env("VK_INSTANCE_LAYERS", layers)
                        .env("OCCAM_FAULT_GUARD", "1")
                        .env("OCCAM_FAULT_OUT", &vk_scratch)
                        .env("OCCAM_TIMELINE_EVENTS", &vk_events_path);
                    if std::env::var_os("OCCAM_FAULT_CHECKPOINTS").is_none() {
                        // Avoid per-draw vkCmdSetCheckpointNV overhead during steady-state profiling
                        // while preserving op counts, submit QPC slices, and VK_EXT_device_fault VA lookup.
                        cmd.env("OCCAM_FAULT_CHECKPOINTS", "submits");
                    }
                    if let Ok(ctl) = LayerControlWriter::create_unique(
                        start_qpc as u64,
                        initial_state,
                        planned_arm_qpc,
                    ) {
                        cmd.env(LAYER_CTL_ENV, ctl.name());
                        vk_ctl = Some(ctl);
                    }
                    if args.delay_ms > 0 {
                        cmd.env(LAYER_START_QPC_ENV, planned_arm_qpc.to_string());
                    }
                    vk_note = (
                        ProducerStatus::Active,
                        format!("Vulkan layer active ({})", dir.display()),
                    );
                }
                Err(e) => {
                    vk_note = (
                        ProducerStatus::Skipped,
                        format!("Vulkan layer unavailable: {e}"),
                    );
                }
            }
        }

        launch_qpc = qpc_now();
        let child = cmd.spawn().with_context(|| {
            format!(
                "failed to launch target command '{}'",
                args.application[0].to_string_lossy()
            )
        })?;
        let guard = occam_mem::win32::ChildProcessGuard::from_child(child, false);
        let pid = guard.pid();
        child_guard = Some(guard);
        pid
    };

    // Phase 1: Dormant delay window — do NOT start CUPTI, ETW, NVML, or CPU profile sampling yet,
    // and keep the Vulkan layer dormant until delay_ms elapses.
    let mut exit_code: Option<i32> = None;
    let mut interrupted = false;
    let mut exited_during_delay = false;
    let mut active_pid = root_pid;
    let mut followed_from_pid: Option<u32> = None;

    if args.delay_ms > 0 {
        let delay_deadline = Instant::now() + Duration::from_millis(args.delay_ms);
        while Instant::now() < delay_deadline {
            if CTRL_C_REQUESTED.load(Ordering::SeqCst) {
                interrupted = true;
                exited_during_delay = true;
                break;
            }
            if let Some(ref mut guard) = child_guard {
                if exit_code.is_none()
                    && let Ok(Some(status)) = guard.try_wait()
                {
                    exit_code = status.code();
                    // A launcher wrapper may exit after spawning the real child process.
                    if follow_child_enabled {
                        let res =
                            occam_mem::win32::resolve_best_descendant(root_pid, None, prefer_child);
                        if res.followed {
                            active_pid = res.pid;
                            followed_from_pid = Some(root_pid);
                        } else {
                            exited_during_delay = true;
                            break;
                        }
                    } else {
                        exited_during_delay = true;
                        break;
                    }
                } else if exit_code.is_some()
                    && !occam_mem::timeline::probe_process_alive(active_pid).0
                {
                    exited_during_delay = true;
                    break;
                }
            } else {
                let (alive, _) = occam_mem::timeline::probe_process_alive(active_pid);
                if !alive {
                    if follow_child_enabled {
                        let res =
                            occam_mem::win32::resolve_best_descendant(root_pid, None, prefer_child);
                        if res.followed {
                            active_pid = res.pid;
                            followed_from_pid = Some(root_pid);
                        } else {
                            exited_during_delay = true;
                            break;
                        }
                    } else {
                        exited_during_delay = true;
                        break;
                    }
                }
            }
            let rem = delay_deadline.saturating_duration_since(Instant::now());
            std::thread::sleep(rem.min(Duration::from_millis(20)));
        }
    }

    // Phase 2: Resolve heaviest / GPU-owning child PID right as the steady-state window opens.
    if !exited_during_delay && follow_child_enabled {
        let res = occam_mem::win32::resolve_best_descendant(root_pid, None, prefer_child);
        if res.followed {
            active_pid = res.pid;
            followed_from_pid = Some(root_pid);
        }
    }

    struct WindowOutcome {
        target_pid: u32,
        followed_from_pid: Option<u32>,
        launch_qpc: i64,
        window_start_qpc: i64,
        exit_qpc: i64,
        exit_code: Option<i32>,
        interrupted: bool,
        duration_expired: bool,
        nvml_res: Option<Result<occam_pmu::nvml_watch::NvmlWatchReport>>,
        etw_res: Option<std::result::Result<occam_mem::timeline::TimelineReport, String>>,
        profile_res: Option<
            Result<(
                occam_profile::ProfileReport,
                Vec<occam_profile::SampleRecord>,
            )>,
        >,
        vk_producer_note: (ProducerStatus, String),
    }

    let mut outcome: Option<WindowOutcome> = None;
    let tx_window = tx.clone();

    if exited_during_delay {
        if let Some(ref ctl) = vk_ctl {
            ctl.disarm();
        }
        let reason = if interrupted {
            format!(
                "interrupted by Ctrl+C before --delay-ms {} elapsed",
                args.delay_ms
            )
        } else {
            format!("target exited before --delay-ms {} elapsed", args.delay_ms)
        };
        if vk_note.0 == ProducerStatus::Active {
            vk_note = (ProducerStatus::Skipped, reason.clone());
        }
        let now_q = qpc_now();
        let _ = tx_window.send(StreamMsg::SetTarget {
            pid: active_pid,
            launch_qpc,
        });
        outcome = Some(WindowOutcome {
            target_pid: active_pid,
            followed_from_pid,
            launch_qpc,
            window_start_qpc: now_q,
            exit_qpc: now_q,
            exit_code,
            interrupted,
            duration_expired: false,
            nvml_res: None,
            etw_res: None,
            profile_res: None,
            vk_producer_note: vk_note.clone(),
        });
    }

    let mut run_target_window = |ext_stop: &Option<Arc<AtomicBool>>| -> Result<()> {
        let target_pid = active_pid;
        let window_start_qpc = qpc_now();
        let _ = tx_window.send(StreamMsg::SetTarget {
            pid: target_pid,
            launch_qpc: window_start_qpc,
        });

        // Arm the Vulkan layer right as the steady-state measurement window opens.
        if let Some(ref ctl) = vk_ctl {
            ctl.arm();
        }

        let local_stop = Arc::new(AtomicBool::new(false));

        // Producer A: NVML + DXGI + Windows OS process telemetry (streaming live into WAL).
        let nvml_handle = {
            let stop = local_stop.clone();
            let tx_nvml = tx_window.clone();
            let opts = WatchOptions {
                device_index: 0,
                interval_ms: args.interval_ms.max(5),
                delay_ms: 0,
                duration_ms: duration_cap_ms.unwrap_or(0),
                pid: Some(target_pid),
                follow_child: follow_child_enabled,
                exe_name: None,
                include_samples: false,
            };
            std::thread::spawn(move || {
                watch_nvml_streaming(
                    &opts,
                    Some(stop),
                    Some(move |s: &NvmlSample| {
                        let _ = tx_nvml.send(StreamMsg::NvmlSample(Box::new(s.clone())));
                    }),
                )
            })
        };

        // Producer C: DxgKrnl + SystemMemory ETW (degrades cleanly when not elevated).
        let etw_handle = if args.no_etw {
            None
        } else {
            let stop = local_stop.clone();
            let dur_secs = duration_cap_ms.map(|m| m as f64 / 1000.0).unwrap_or(0.0);
            Some(std::thread::spawn(move || {
                occam_mem::timeline::capture_live_timeline_with_stop(
                    occam_mem::timeline::LiveTimelineOptions {
                        pid: target_pid,
                        duration_secs: dur_secs,
                        enable_stacks: false,
                        max_etl_mb: 128,
                        etl_out: None,
                        keep_etl: false,
                        cut: occam_mem::timeline::TimelineCutOptions::default(),
                    },
                    Some(stop),
                )
            }))
        };

        // Producer D: Non-admin Windows CPU stack profiler (streaming live every ~250ms into WAL).
        let profile_handle = if args.no_profile {
            None
        } else {
            let stop = local_stop.clone();
            let tx_prof = tx_window.clone();
            let dur_secs = duration_cap_ms.map(|m| m as f64 / 1000.0).unwrap_or(0.0);
            let opts = occam_profile::ProfileOptions {
                pid: Some(target_pid),
                duration_secs: dur_secs,
                hz: args.profile_hz.clamp(1, 2000),
                ..Default::default()
            };
            Some(std::thread::spawn(move || {
                occam_profile::run_sampler_streaming(
                    &opts,
                    Some(stop),
                    Some(move |batch: &[occam_profile::SampleRecord]| {
                        let _ = tx_prof.send(StreamMsg::CpuSamples(batch.to_vec()));
                    }),
                )
            }))
        };

        // Wait for child/target exit, duration cap, or Ctrl+C.
        let wait_start = Instant::now();
        let deadline = duration_cap_ms.map(|ms| wait_start + Duration::from_millis(ms));
        let mut duration_expired = false;

        if child_guard.is_some() {
            loop {
                if exit_code.is_none()
                    && let Some(ref mut guard) = child_guard
                    && let Ok(Some(status)) = guard.try_wait()
                {
                    exit_code = status.code();
                    if followed_from_pid.is_none() {
                        break;
                    }
                }
                if followed_from_pid.is_some()
                    && !occam_mem::timeline::probe_process_alive(target_pid).0
                {
                    break;
                }
                if CTRL_C_REQUESTED.load(Ordering::SeqCst) {
                    interrupted = true;
                    break;
                }
                if let Some(dl) = deadline
                    && Instant::now() >= dl
                {
                    duration_expired = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        } else if let Some(dl) = deadline {
            while Instant::now() < dl {
                if CTRL_C_REQUESTED.load(Ordering::SeqCst) {
                    interrupted = true;
                    break;
                }
                if !occam_mem::timeline::probe_process_alive(target_pid).0 {
                    break;
                }
                let rem = dl.saturating_duration_since(Instant::now());
                std::thread::sleep(rem.min(Duration::from_millis(25)));
            }
            if !interrupted && Instant::now() >= dl {
                duration_expired = true;
            }
        }

        // Disarm Vulkan layer logging immediately as the measurement window closes.
        if let Some(ref ctl) = vk_ctl {
            ctl.disarm();
        }
        let exit_qpc = qpc_now();
        local_stop.store(true, Ordering::Relaxed);
        if let Some(flag) = ext_stop {
            flag.store(true, Ordering::Relaxed);
        }

        let nvml_res = nvml_handle
            .join()
            .map_err(|_| anyhow::anyhow!("nvml watcher thread panicked"))?;
        let etw_res = etw_handle.and_then(|h| h.join().ok());
        let profile_res = profile_handle.and_then(|h| h.join().ok());

        // If NVML discovered a newly spawned child during a delay_ms==0 window, surface that PID.
        let mut final_pid = target_pid;
        let mut final_followed_from = followed_from_pid;
        if let Ok(ref rep) = nvml_res
            && let Some(npid) = rep.pid
            && npid != target_pid
        {
            final_pid = npid;
            if final_followed_from.is_none() {
                final_followed_from = rep.followed_from_pid.or(Some(root_pid));
            }
        }

        outcome = Some(WindowOutcome {
            target_pid: final_pid,
            followed_from_pid: final_followed_from,
            launch_qpc,
            window_start_qpc,
            exit_qpc,
            exit_code,
            interrupted,
            duration_expired,
            nvml_res: Some(nvml_res),
            etw_res,
            profile_res,
            vk_producer_note: vk_note.clone(),
        });
        Ok(())
    };

    // Bracket target measurement window inside CUPTI init/start..stop/teardown (strictly AFTER delay_ms),
    // streaming hardware-calibrated (`cuptiGetTimestamp`) rows live into the WAL flusher.
    let cupti_res: Option<CuptiPmReport> = if exited_during_delay || args.no_cupti {
        if !exited_during_delay {
            run_target_window(&None)?;
        }
        None
    } else {
        let cupti_opts = PmuCaptureOptions {
            device_index: 0,
            delay_ms: 0,
            duration_ms: duration_cap_ms.unwrap_or(600_000),
            sample_hz: args.sample_hz.clamp(20, 4000),
            metrics_spec: args.metrics.clone(),
            include_samples: false,
        };
        let tx_cupti = tx.clone();
        let on_rows: occam_pmu::cupti_pm::CuptiRowCallback =
            Arc::new(move |rows: &[PmuSampleRow]| {
                let _ = tx_cupti.send(StreamMsg::CuptiRows(rows.to_vec()));
            });
        let rep = sample_cupti_pmu_around_streaming(
            &cupti_opts,
            Some(stop_flag.clone()),
            Some(on_rows),
            |pass_idx, _pass_ms, ext_stop| {
                if pass_idx == 0 {
                    run_target_window(ext_stop)?;
                }
                Ok(())
            },
        )?;
        Some(rep)
    };

    // Terminate the launched process tree cleanly after all producers + CUPTI have stopped
    // when --duration-ms expired or Ctrl+C interrupted (never touch --pid external processes).
    if let Some(ref mut guard) = child_guard
        && let Some(ref out_win) = outcome
        && (out_win.duration_expired || out_win.interrupted)
    {
        guard.terminate_tree();
    }
    drop(vk_ctl);

    let _ = tx.send(StreamMsg::Finish);
    drop(tx);
    drop(tx_window);

    let (mut store, mut live_stats) = flusher_handle
        .join()
        .map_err(|_| anyhow::anyhow!("timeline WAL flusher thread panicked"))??;

    let WindowOutcome {
        target_pid,
        followed_from_pid,
        launch_qpc,
        window_start_qpc,
        exit_qpc,
        exit_code,
        interrupted,
        duration_expired,
        nvml_res,
        etw_res,
        profile_res,
        mut vk_producer_note,
    } = outcome.context("target recording window did not execute")?;

    let end_qpc = qpc_now().max(exit_qpc);
    let mut producer_rows: Vec<ProducerRow> = Vec::new();
    let mut gpu_name: Option<String> = None;

    {
        let mut w = store.writer()?;
        w.set_meta("launch_qpc", launch_qpc)?;
        w.set_meta("start_qpc", window_start_qpc)?;
        w.set_meta("end_qpc", end_qpc)?;
        w.set_meta("delay_ms", args.delay_ms)?;
        w.set_meta("target_pid", target_pid)?;
        if let Some(parent_pid) = followed_from_pid {
            w.set_meta("followed_from_pid", parent_pid)?;
        }
        if let Some(code) = exit_code {
            w.set_meta("exit_code", code)?;
        }
        if interrupted {
            w.set_meta("interrupted", "ctrl_c")?;
        }

        // Process / recording window slice
        let proc_args = json!({
            "command": command_str,
            "delay_ms": args.delay_ms,
            "followed_from_pid": followed_from_pid,
            "exit_code": exit_code,
            "interrupted": interrupted,
            "duration_expired": duration_expired,
        });
        w.insert_slice(&SliceEvent {
            producer: "record",
            category: "process",
            name: &exe_label,
            pid: Some(target_pid),
            tid: None,
            track: Some("process"),
            ts_qpc: window_start_qpc,
            dur_qpc: exit_qpc.saturating_sub(window_start_qpc).max(0),
            args: Some(&proc_args),
        })?;

        // NVML + Windows OS process telemetry (already streamed live into WAL!)
        let mut nvml_report_opt = None;
        match nvml_res {
            Some(Ok(rep)) => {
                gpu_name = Some(rep.device_name.clone());
                w.set_meta("gpu_name", &rep.device_name)?;
                let nvml_status = if live_stats.nvml_events > 0 {
                    ProducerStatus::Active
                } else {
                    ProducerStatus::Skipped
                };
                let nvml_detail = format!("{} ({} samples)", rep.device_name, rep.sample_count);
                w.record_producer(
                    "pmu_nvml",
                    nvml_status,
                    &nvml_detail,
                    live_stats.nvml_events,
                )?;
                producer_rows.push(ProducerRow {
                    name: "pmu_nvml".into(),
                    status: nvml_status.as_str().into(),
                    detail: nvml_detail,
                    event_count: live_stats.nvml_events as i64,
                });

                let (proc_status, proc_detail) = if live_stats.proc_events > 0 {
                    (
                        ProducerStatus::Active,
                        format!("Win32 page-fault/CPU/IO counters (pid={target_pid})"),
                    )
                } else {
                    (
                        ProducerStatus::Skipped,
                        format!("no OS process samples captured for pid={target_pid}"),
                    )
                };
                w.record_producer("proc_os", proc_status, &proc_detail, live_stats.proc_events)?;
                producer_rows.push(ProducerRow {
                    name: "proc_os".into(),
                    status: proc_status.as_str().into(),
                    detail: proc_detail,
                    event_count: live_stats.proc_events as i64,
                });
                nvml_report_opt = Some(rep);
            }
            Some(Err(e)) => {
                let msg = format!("{e:#}");
                w.record_producer(
                    "pmu_nvml",
                    ProducerStatus::Error,
                    &msg,
                    live_stats.nvml_events,
                )?;
                producer_rows.push(ProducerRow {
                    name: "pmu_nvml".into(),
                    status: "error".into(),
                    detail: msg,
                    event_count: live_stats.nvml_events as i64,
                });
                w.record_producer(
                    "proc_os",
                    ProducerStatus::Skipped,
                    "nvml watcher failed",
                    live_stats.proc_events,
                )?;
                producer_rows.push(ProducerRow {
                    name: "proc_os".into(),
                    status: "skipped".into(),
                    detail: "nvml watcher failed".into(),
                    event_count: live_stats.proc_events as i64,
                });
            }
            None => {
                let reason = format!(
                    "skipped (target exited before --delay-ms {} elapsed)",
                    args.delay_ms
                );
                w.record_producer("pmu_nvml", ProducerStatus::Skipped, &reason, 0)?;
                producer_rows.push(ProducerRow {
                    name: "pmu_nvml".into(),
                    status: "skipped".into(),
                    detail: reason.clone(),
                    event_count: 0,
                });
                w.record_producer("proc_os", ProducerStatus::Skipped, &reason, 0)?;
                producer_rows.push(ProducerRow {
                    name: "proc_os".into(),
                    status: "skipped".into(),
                    detail: reason,
                    event_count: 0,
                });
            }
        }

        // CUPTI hardware PMU (already streamed live with hardware `cuptiGetTimestamp` calibration!)
        let mut cupti_report_opt = None;
        if args.no_cupti {
            w.record_producer(
                "pmu_cupti",
                ProducerStatus::Skipped,
                "disabled by --no-cupti",
                0,
            )?;
            producer_rows.push(ProducerRow {
                name: "pmu_cupti".into(),
                status: "skipped".into(),
                detail: "disabled by --no-cupti".into(),
                event_count: 0,
            });
        } else if let Some(rep) = cupti_res {
            if let Some(ref cal) = rep.clock_calibration
                && let Ok(cal_json) = serde_json::to_string(cal)
            {
                w.set_meta("cupti_clock_calibration", cal_json)?;
            }
            match rep.status {
                PmuStatusKind::Ok => {
                    let cal_note = rep
                        .clock_calibration
                        .as_ref()
                        .map(|c| format!(" cal={} (±{:.1}us)", c.method, c.uncertainty_us))
                        .unwrap_or_default();
                    let detail = format!(
                        "{} preset={} ({} samples){}",
                        rep.chip_name.as_deref().unwrap_or("GPU"),
                        rep.preset_or_spec,
                        rep.total_samples,
                        cal_note
                    );
                    w.record_producer(
                        "pmu_cupti",
                        ProducerStatus::Active,
                        &detail,
                        live_stats.cupti_events,
                    )?;
                    producer_rows.push(ProducerRow {
                        name: "pmu_cupti".into(),
                        status: "active".into(),
                        detail,
                        event_count: live_stats.cupti_events as i64,
                    });
                    cupti_report_opt = Some(rep);
                }
                PmuStatusKind::InsufficientPrivileges
                | PmuStatusKind::LibraryNotFound
                | PmuStatusKind::HardwareBusy
                | PmuStatusKind::UnsupportedGpu => {
                    let detail = rep
                        .status_detail
                        .clone()
                        .unwrap_or_else(|| format!("{:?}", rep.status));
                    w.record_producer("pmu_cupti", ProducerStatus::Skipped, &detail, 0)?;
                    producer_rows.push(ProducerRow {
                        name: "pmu_cupti".into(),
                        status: "skipped".into(),
                        detail,
                        event_count: 0,
                    });
                }
                PmuStatusKind::Error => {
                    let detail = rep
                        .status_detail
                        .clone()
                        .unwrap_or_else(|| "CUPTI error".to_string());
                    w.record_producer("pmu_cupti", ProducerStatus::Error, &detail, 0)?;
                    producer_rows.push(ProducerRow {
                        name: "pmu_cupti".into(),
                        status: "error".into(),
                        detail,
                        event_count: 0,
                    });
                }
            }
        } else if exited_during_delay {
            let reason = format!(
                "skipped (target exited before --delay-ms {} elapsed)",
                args.delay_ms
            );
            w.record_producer("pmu_cupti", ProducerStatus::Skipped, &reason, 0)?;
            producer_rows.push(ProducerRow {
                name: "pmu_cupti".into(),
                status: "skipped".into(),
                detail: reason,
                event_count: 0,
            });
        }

        // Bottleneck verdict instant
        if nvml_report_opt.is_some() || cupti_report_opt.is_some() {
            let empty_metrics = std::collections::BTreeMap::new();
            let pmu_metrics = cupti_report_opt
                .as_ref()
                .map(|c| &c.metrics)
                .unwrap_or(&empty_metrics);
            let pmu_derived = cupti_report_opt.as_ref().map(|c| &c.derived);
            let pmu_idle = cupti_report_opt.as_ref().and_then(|c| c.idle_gaps.as_ref());
            let verdict = classify_bottleneck_with_context(
                pmu_metrics,
                pmu_derived,
                pmu_idle,
                nvml_report_opt.as_ref(),
                None,
            );
            let n = occam_pmu::timeline::export_verdict_to_timeline(
                &verdict,
                Some(target_pid),
                end_qpc,
                &mut w,
            )?;
            w.record_producer(
                "pmu_diagnose",
                ProducerStatus::Active,
                &verdict.primary_label,
                n,
            )?;
            producer_rows.push(ProducerRow {
                name: "pmu_diagnose".into(),
                status: "active".into(),
                detail: verdict.primary_label,
                event_count: n as i64,
            });
        }

        // ETW (`occam-mem`)
        if args.no_etw {
            w.record_producer(
                "etw_mem",
                ProducerStatus::Skipped,
                "disabled by --no-etw",
                0,
            )?;
            producer_rows.push(ProducerRow {
                name: "etw_mem".into(),
                status: "skipped".into(),
                detail: "disabled by --no-etw".into(),
                event_count: 0,
            });
        } else if let Some(res) = etw_res {
            match res {
                Ok(rep) => {
                    let n = occam_mem::timeline::export_report_to_timeline(&rep, &mut w)?;
                    let detail = if rep.providers_active.is_empty() {
                        format!("{} events", rep.events.len())
                    } else {
                        format!("providers=[{}]", rep.providers_active.join(", "))
                    };
                    w.record_producer("etw_mem", ProducerStatus::Active, &detail, n)?;
                    producer_rows.push(ProducerRow {
                        name: "etw_mem".into(),
                        status: "active".into(),
                        detail,
                        event_count: n as i64,
                    });
                }
                Err(err) => {
                    let (st, detail) = classify_etw_error(&err);
                    w.record_producer("etw_mem", st, &detail, 0)?;
                    producer_rows.push(ProducerRow {
                        name: "etw_mem".into(),
                        status: st.as_str().into(),
                        detail,
                        event_count: 0,
                    });
                }
            }
        } else if exited_during_delay {
            let reason = format!(
                "skipped (target exited before --delay-ms {} elapsed)",
                args.delay_ms
            );
            w.record_producer("etw_mem", ProducerStatus::Skipped, &reason, 0)?;
            producer_rows.push(ProducerRow {
                name: "etw_mem".into(),
                status: "skipped".into(),
                detail: reason,
                event_count: 0,
            });
        }

        // CPU stack profiler (already streamed live into WAL!)
        if args.no_profile {
            w.record_producer(
                "cpu_profile",
                ProducerStatus::Skipped,
                "disabled by --no-profile",
                0,
            )?;
            producer_rows.push(ProducerRow {
                name: "cpu_profile".into(),
                status: "skipped".into(),
                detail: "disabled by --no-profile".into(),
                event_count: 0,
            });
        } else if let Some(res) = profile_res {
            match res {
                Ok((rep, _samples)) => {
                    let detail = format!(
                        "{} samples across {} ticks (hz={})",
                        rep.total_samples, rep.ticks, rep.target_hz
                    );
                    w.record_producer(
                        "cpu_profile",
                        ProducerStatus::Active,
                        &detail,
                        live_stats.cpu_events,
                    )?;
                    producer_rows.push(ProducerRow {
                        name: "cpu_profile".into(),
                        status: "active".into(),
                        detail,
                        event_count: live_stats.cpu_events as i64,
                    });
                }
                Err(e) => {
                    let detail = format!("{e:#}");
                    w.record_producer(
                        "cpu_profile",
                        ProducerStatus::Error,
                        &detail,
                        live_stats.cpu_events,
                    )?;
                    producer_rows.push(ProducerRow {
                        name: "cpu_profile".into(),
                        status: "error".into(),
                        detail,
                        event_count: live_stats.cpu_events as i64,
                    });
                }
            }
        } else if exited_during_delay {
            let reason = format!(
                "skipped (target exited before --delay-ms {} elapsed)",
                args.delay_ms
            );
            w.record_producer("cpu_profile", ProducerStatus::Skipped, &reason, 0)?;
            producer_rows.push(ProducerRow {
                name: "cpu_profile".into(),
                status: "skipped".into(),
                detail: reason,
                event_count: 0,
            });
        }

        // Final tail of Vulkan layer events + fault_report.json
        if vk_producer_note.0 == ProducerStatus::Active {
            live_stats.vk_events += occam_fault::timeline::import_layer_events_jsonl_incremental(
                &vk_events_path,
                &mut live_stats.vk_byte_offset,
                &mut w,
            )?;
            if !live_stats.fault_ingested {
                let fault_json = vk_scratch.join("fault_report.json");
                if fault_json.is_file() {
                    let rep = occam_fault::report::load_report(&fault_json)?;
                    live_stats.vk_events +=
                        occam_fault::timeline::export_fault_report_to_timeline(&rep, &mut w)?;
                    live_stats.fault_trigger_api = Some(rep.trigger_api.clone());
                    let dst = args.out.with_extension("fault_report.json");
                    if std::fs::copy(&fault_json, &dst).is_ok() {
                        live_stats.fault_copied_to = Some(dst);
                    }
                    live_stats.fault_ingested = true;
                }
            }
            if let Some(ref api) = live_stats.fault_trigger_api {
                vk_producer_note.1 = format!(
                    "GPU FAULT CAPTURED ({api}) + {} timeline events",
                    live_stats.vk_events
                );
            } else if live_stats.vk_events == 0 {
                vk_producer_note.1 =
                    "Vulkan layer armed (0 Vulkan calls observed in target)".to_string();
            } else {
                vk_producer_note.1 = format!(
                    "Vulkan layer active ({} QPC events, no GPU fault)",
                    live_stats.vk_events
                );
            }
        }
        w.record_producer(
            "vk_fault",
            vk_producer_note.0,
            &vk_producer_note.1,
            live_stats.vk_events,
        )?;
        producer_rows.push(ProducerRow {
            name: "vk_fault".into(),
            status: vk_producer_note.0.as_str().into(),
            detail: vk_producer_note.1.clone(),
            event_count: live_stats.vk_events as i64,
        });

        w.commit()?;
    }

    // Correlate Vulkan CPU submit slices -> kernel DxgKrnl GPU execution slices via shared flows!
    let linked_flows = link_vk_submits_to_etw_gpu(&mut store)?;
    let (corr_status, corr_detail) = if linked_flows > 0 {
        (
            ProducerStatus::Active,
            format!("linked {linked_flows} Vulkan submit -> DxgKrnl GPU exec flows"),
        )
    } else {
        (
            ProducerStatus::Skipped,
            "no overlapping vk_submit + etw_mem gpu_busy slices to link".to_string(),
        )
    };
    store.record_producer("correlator", corr_status, &corr_detail, linked_flows)?;
    producer_rows.push(ProducerRow {
        name: "correlator".into(),
        status: corr_status.as_str().into(),
        detail: corr_detail,
        event_count: linked_flows as i64,
    });

    // Checkpoint WAL cleanly so the single .sqlite file is self-contained.
    let _ = store.db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    let _ = std::fs::remove_dir_all(&vk_scratch);

    let schema = store.inspect_schema(&args.out)?;
    let duration_ms = qpc_delta_to_ms(end_qpc - window_start_qpc, freq);

    if args.json {
        let summary = json!({
            "store": args.out.display().to_string(),
            "pid": target_pid,
            "followed_from_pid": followed_from_pid,
            "delay_ms": args.delay_ms,
            "exit_code": exit_code,
            "interrupted": interrupted,
            "gpu": gpu_name,
            "qpc_freq_hz": freq,
            "launch_qpc": launch_qpc,
            "start_qpc": window_start_qpc,
            "end_qpc": end_qpc,
            "duration_ms": (duration_ms * 100.0).round() / 100.0,
            "fault_report": live_stats.fault_copied_to.as_ref().map(|p| p.display().to_string()),
            "producers": producer_rows,
            "tables": schema.tables.iter().map(|t| json!({"name": t.name, "rows": t.row_count})).collect::<Vec<_>>(),
        });
        writeln!(out, "{}", serde_json::to_string_pretty(&summary)?)?;
        return Ok(());
    }

    let follow_suffix = followed_from_pid
        .map(|p| format!(" (followed from {p})"))
        .unwrap_or_default();
    let delay_suffix = if args.delay_ms > 0 {
        format!(" | delay={}ms", args.delay_ms)
    } else {
        String::new()
    };
    writeln!(
        out,
        "OCCAM RECORD | store={} | pid={}{} | exit={:?}{}{} | duration={:.1}ms | qpc_freq={}Hz",
        args.out.display(),
        target_pid,
        follow_suffix,
        exit_code,
        if interrupted { " (Ctrl+C)" } else { "" },
        delay_suffix,
        duration_ms,
        freq
    )?;
    if let Some(ref g) = gpu_name {
        writeln!(out, "GPU          | {g}")?;
    }
    if let Some(ref fp) = live_stats.fault_copied_to {
        writeln!(out, "GPU FAULT    | saved fault report to {}", fp.display())?;
    }
    writeln!(out, "\nPRODUCERS:")?;
    for p in &producer_rows {
        writeln!(
            out,
            "  {:<14} {:<8} events={:<7} {}",
            p.name, p.status, p.event_count, p.detail
        )?;
    }
    let count_of = |name: &str| -> i64 {
        schema
            .tables
            .iter()
            .find(|t| t.name == name)
            .map(|t| t.row_count)
            .unwrap_or(0)
    };
    writeln!(
        out,
        "\nROWS         | slices={} instants={} counters={} flows={}",
        count_of("slices"),
        count_of("instants"),
        count_of("counters"),
        count_of("flows"),
    )?;
    writeln!(
        out,
        "NEXT         | occam schema {}  |  occam sql {} \"SELECT submit_id, vk_api, op_count, submit_t_ms, submit_cpu_ms, gpu_track, gpu_dur_ms FROM vk_submit_gpu_exec ORDER BY gpu_dur_ms DESC\"",
        args.out.display(),
        args.out.display()
    )?;
    Ok(())
}
