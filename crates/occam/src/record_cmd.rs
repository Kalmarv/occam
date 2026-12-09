//! `occam record`: enable every available producer on raw Windows QPC time into one SQLite timeline store.

use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use clap::Args;
use occam_pmu::cupti_pm::{
    CuptiPmReport, PmuCaptureOptions, PmuStatusKind, sample_cupti_pmu_around,
};
use occam_pmu::diagnose::classify_bottleneck_with_context;
use occam_pmu::nvml_watch::{WatchOptions, watch_nvml};
use occam_timeline::{
    ProducerRow, ProducerStatus, SliceEvent, TimelineStore, qpc_delta_to_ms, qpc_freq, qpc_now,
};
use serde_json::json;

use crate::vk_cmd;

#[derive(Args)]
pub struct RecordArgs {
    /// Output SQLite timeline store path.
    #[arg(long, default_value = "occam-timeline.sqlite")]
    pub out: PathBuf,
    /// Attach to an already-running process ID instead of launching an application.
    #[arg(long, conflicts_with = "application")]
    pub pid: Option<u32>,
    /// Maximum recording duration in milliseconds (default: full process lifetime when launching, 5000 ms for --pid).
    #[arg(long)]
    pub duration_ms: Option<u64>,
    /// CUPTI PMU metric preset or comma-separated metric list (default: overview).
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
            format!("not elevated (DxgKrnl/SystemMemory ETW requires Administrator or Performance Log Users): {err}"),
        )
    } else {
        (ProducerStatus::Error, err.to_string())
    }
}

pub fn run(args: RecordArgs, out: &mut impl Write) -> Result<()> {
    if args.pid.is_none() && args.application.is_empty() {
        bail!("provide either `--pid <PID>` or a target command after `--` (e.g. `occam record -- myapp.exe`)");
    }

    let freq = qpc_freq();
    let start_qpc = qpc_now();
    let created_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    let mut store = TimelineStore::create(&args.out)?;
    store.set_meta("start_qpc", start_qpc)?;
    store.set_meta("created_unix_ms", created_unix_ms)?;

    // Scratch folder for injected Vulkan layer output (live QPC JSONL + optional fault_report.json).
    let vk_scratch = std::env::temp_dir().join(format!(
        "occam_record_vk_{}_{}",
        std::process::id(),
        start_qpc & 0xFFFF_FFFF
    ));
    let vk_events_path = vk_scratch.join("vk_events.jsonl");

    // 1. Launch target (with Vulkan layer if available) or attach to existing PID.
    let mut vk_producer_note: (ProducerStatus, String) = if args.no_vk {
        (ProducerStatus::Skipped, "disabled by --no-vk".to_string())
    } else if args.pid.is_some() {
        (
            ProducerStatus::Skipped,
            "layer injection requires launching target via `occam record -- <app>` (skipped for --pid attach)".to_string(),
        )
    } else {
        (ProducerStatus::Active, "Vulkan fault-guard + live QPC layer".to_string())
    };

    let mut child_opt: Option<Child> = None;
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

    // Duration policy: --pid defaults to 5000ms; launched app runs until exit unless --duration-ms is set.
    let duration_cap_ms = args.duration_ms.or_else(|| args.pid.map(|_| 5000));
    let stop_flag = Arc::new(AtomicBool::new(false));

    struct WindowOutcome {
        target_pid: u32,
        launch_qpc: i64,
        exit_qpc: i64,
        exit_code: Option<i32>,
        nvml_res: Result<occam_pmu::nvml_watch::NvmlWatchReport>,
        etw_res: Option<std::result::Result<occam_mem::timeline::TimelineReport, String>>,
        profile_res: Option<Result<(occam_profile::ProfileReport, Vec<occam_profile::SampleRecord>)>>,
        vk_producer_note: (ProducerStatus, String),
    }

    let mut outcome: Option<WindowOutcome> = None;
    let mut run_target_window = |ext_stop: &Option<Arc<AtomicBool>>| -> Result<()> {
        let mut vk_note = vk_producer_note.clone();
        let launch_qpc: i64;
        let target_pid = if let Some(pid) = args.pid {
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
                        cmd.env("VK_LAYER_PATH", layer_path)
                            .env("VK_INSTANCE_LAYERS", layers)
                            .env("OCCAM_FAULT_GUARD", "1")
                            .env("OCCAM_FAULT_OUT", &vk_scratch)
                            .env("OCCAM_TIMELINE_EVENTS", &vk_events_path);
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
            let pid = child.id();
            child_opt = Some(child);
            pid
        };

        let local_stop = Arc::new(AtomicBool::new(false));

        // Producer A: NVML + DXGI + Windows OS process telemetry (zero admin).
        let nvml_handle = {
            let stop = local_stop.clone();
            let opts = WatchOptions {
                device_index: 0,
                interval_ms: args.interval_ms.max(5),
                delay_ms: 0,
                duration_ms: duration_cap_ms.unwrap_or(0),
                pid: Some(target_pid),
                include_samples: true,
            };
            std::thread::spawn(move || watch_nvml(&opts, Some(stop)))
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

        // Producer D: Non-admin Windows CPU stack profiler (`occam-profile`).
        let profile_handle = if args.no_profile {
            None
        } else {
            let stop = local_stop.clone();
            let dur_secs = duration_cap_ms.map(|m| m as f64 / 1000.0).unwrap_or(0.0);
            let opts = occam_profile::ProfileOptions {
                pid: Some(target_pid),
                duration_secs: dur_secs,
                hz: args.profile_hz.clamp(1, 2000),
                ..Default::default()
            };
            Some(std::thread::spawn(move || {
                occam_profile::run_sampler_with_stop(&opts, Some(stop))
            }))
        };

        // Wait for child exit or duration cap.
        let wait_start = Instant::now();
        let deadline = duration_cap_ms.map(|ms| wait_start + Duration::from_millis(ms));
        let mut exit_code: Option<i32> = None;

        if let Some(ref mut child) = child_opt {
            loop {
                if let Ok(Some(status)) = child.try_wait() {
                    exit_code = status.code();
                    break;
                }
                if let Some(dl) = deadline
                    && Instant::now() >= dl
                {
                    let _ = child.kill();
                    if let Ok(status) = child.wait() {
                        exit_code = status.code();
                    }
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        } else if let Some(dl) = deadline {
            while Instant::now() < dl {
                let rem = dl.saturating_duration_since(Instant::now());
                std::thread::sleep(rem.min(Duration::from_millis(25)));
            }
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

        outcome = Some(WindowOutcome {
            target_pid,
            launch_qpc,
            exit_qpc,
            exit_code,
            nvml_res,
            etw_res,
            profile_res,
            vk_producer_note: vk_note,
        });
        Ok(())
    };

    // Bracket target execution inside CUPTI init/start..stop/teardown so CUPTI never
    // initializes or tears down CUDA/NvPerf while Vulkan submits are in flight!
    let cupti_res: Option<CuptiPmReport> = if args.no_cupti {
        run_target_window(&None)?;
        None
    } else {
        let cupti_opts = PmuCaptureOptions {
            device_index: 0,
            delay_ms: 0,
            duration_ms: duration_cap_ms.unwrap_or(600_000),
            sample_hz: args.sample_hz.clamp(20, 4000),
            metrics_spec: args.metrics.clone(),
            include_samples: true,
        };
        let rep = sample_cupti_pmu_around(
            &cupti_opts,
            Some(stop_flag.clone()),
            |pass_idx, _pass_ms, ext_stop| {
                if pass_idx == 0 {
                    run_target_window(ext_stop)?;
                }
                Ok(())
            },
        )?;
        Some(rep)
    };

    let WindowOutcome {
        target_pid,
        launch_qpc,
        exit_qpc,
        exit_code,
        nvml_res,
        etw_res,
        profile_res,
        mut vk_producer_note,
    } = outcome.context("target recording window did not execute")?;

    store.set_meta("target_pid", target_pid)?;

    let end_qpc = qpc_now().max(exit_qpc);
    let mut producer_rows: Vec<ProducerRow> = Vec::new();
    let mut gpu_name: Option<String> = None;
    let mut fault_copied_to: Option<PathBuf> = None;

    {
        let mut w = store.writer()?;
        w.set_meta("start_qpc", launch_qpc)?;
        w.set_meta("end_qpc", end_qpc)?;
        if let Some(code) = exit_code {
            w.set_meta("exit_code", code)?;
        }

        // Process lifetime slice
        let proc_args = json!({
            "command": command_str,
            "exit_code": exit_code,
        });
        w.insert_slice(&SliceEvent {
            producer: "record",
            category: "process",
            name: &exe_label,
            pid: Some(target_pid),
            tid: None,
            track: Some("process"),
            ts_qpc: launch_qpc,
            dur_qpc: exit_qpc.saturating_sub(launch_qpc).max(0),
            args: Some(&proc_args),
        })?;

        // NVML + Windows OS process telemetry
        let mut nvml_report_opt = None;
        match nvml_res {
            Ok(rep) => {
                gpu_name = Some(rep.device_name.clone());
                w.set_meta("gpu_name", &rep.device_name)?;
                let (nvml_n, proc_n) =
                    occam_pmu::timeline::export_nvml_and_proc_to_timeline(&rep, Some(target_pid), &mut w)?;
                let nvml_status = if nvml_n > 0 {
                    ProducerStatus::Active
                } else {
                    ProducerStatus::Skipped
                };
                let nvml_detail = format!("{} ({} samples)", rep.device_name, rep.sample_count);
                w.record_producer("pmu_nvml", nvml_status, &nvml_detail, nvml_n)?;
                producer_rows.push(ProducerRow {
                    name: "pmu_nvml".into(),
                    status: nvml_status.as_str().into(),
                    detail: nvml_detail,
                    event_count: nvml_n as i64,
                });

                let (proc_status, proc_detail) = if proc_n > 0 {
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
                w.record_producer("proc_os", proc_status, &proc_detail, proc_n)?;
                producer_rows.push(ProducerRow {
                    name: "proc_os".into(),
                    status: proc_status.as_str().into(),
                    detail: proc_detail,
                    event_count: proc_n as i64,
                });
                nvml_report_opt = Some(rep);
            }
            Err(e) => {
                let msg = format!("{e:#}");
                w.record_producer("pmu_nvml", ProducerStatus::Error, &msg, 0)?;
                producer_rows.push(ProducerRow {
                    name: "pmu_nvml".into(),
                    status: "error".into(),
                    detail: msg.clone(),
                    event_count: 0,
                });
                w.record_producer("proc_os", ProducerStatus::Skipped, "nvml watcher failed", 0)?;
                producer_rows.push(ProducerRow {
                    name: "proc_os".into(),
                    status: "skipped".into(),
                    detail: "nvml watcher failed".into(),
                    event_count: 0,
                });
            }
        }

        // CUPTI hardware PMU
        let mut cupti_report_opt = None;
        if args.no_cupti {
            w.record_producer("pmu_cupti", ProducerStatus::Skipped, "disabled by --no-cupti", 0)?;
            producer_rows.push(ProducerRow {
                name: "pmu_cupti".into(),
                status: "skipped".into(),
                detail: "disabled by --no-cupti".into(),
                event_count: 0,
            });
        } else if let Some(rep) = cupti_res {
            match rep.status {
                PmuStatusKind::Ok => {
                    let n = occam_pmu::timeline::export_cupti_to_timeline(&rep, Some(target_pid), &mut w)?;
                    let detail = format!(
                        "{} preset={} ({} samples)",
                        rep.chip_name.as_deref().unwrap_or("GPU"),
                        rep.preset_or_spec,
                        rep.total_samples
                    );
                    w.record_producer("pmu_cupti", ProducerStatus::Active, &detail, n)?;
                    producer_rows.push(ProducerRow {
                        name: "pmu_cupti".into(),
                        status: "active".into(),
                        detail,
                        event_count: n as i64,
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
        }

        // Emit bottleneck verdict instant when NVML or CUPTI produced telemetry
        if nvml_report_opt.is_some() || cupti_report_opt.is_some() {
            let empty_metrics = std::collections::BTreeMap::new();
            let pmu_metrics = cupti_report_opt
                .as_ref()
                .map(|c| &c.metrics)
                .unwrap_or(&empty_metrics);
            let pmu_derived = cupti_report_opt.as_ref().map(|c| &c.derived);
            let pmu_idle = cupti_report_opt
                .as_ref()
                .and_then(|c| c.idle_gaps.as_ref());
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
            w.record_producer("pmu_diagnose", ProducerStatus::Active, &verdict.primary_label, n)?;
            producer_rows.push(ProducerRow {
                name: "pmu_diagnose".into(),
                status: "active".into(),
                detail: verdict.primary_label,
                event_count: n as i64,
            });
        }

        // ETW (`occam-mem`)
        if args.no_etw {
            w.record_producer("etw_mem", ProducerStatus::Skipped, "disabled by --no-etw", 0)?;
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
        }

        // CPU stack profiler (`occam-profile`)
        if args.no_profile {
            w.record_producer("cpu_profile", ProducerStatus::Skipped, "disabled by --no-profile", 0)?;
            producer_rows.push(ProducerRow {
                name: "cpu_profile".into(),
                status: "skipped".into(),
                detail: "disabled by --no-profile".into(),
                event_count: 0,
            });
        } else if let Some(res) = profile_res {
            match res {
                Ok((rep, samples)) => {
                    let n = occam_profile::export_samples_to_timeline(target_pid, &samples, &mut w)?;
                    let detail = format!(
                        "{} samples across {} ticks (hz={})",
                        rep.total_samples, rep.ticks, rep.target_hz
                    );
                    w.record_producer("cpu_profile", ProducerStatus::Active, &detail, n)?;
                    producer_rows.push(ProducerRow {
                        name: "cpu_profile".into(),
                        status: "active".into(),
                        detail,
                        event_count: n as i64,
                    });
                }
                Err(e) => {
                    let detail = format!("{e:#}");
                    w.record_producer("cpu_profile", ProducerStatus::Error, &detail, 0)?;
                    producer_rows.push(ProducerRow {
                        name: "cpu_profile".into(),
                        status: "error".into(),
                        detail,
                        event_count: 0,
                    });
                }
            }
        }

        // Vulkan layer QPC events + fault_report.json (`vk_fault`)
        let mut vk_events = 0u64;
        if vk_producer_note.0 == ProducerStatus::Active {
            vk_events += occam_fault::timeline::import_layer_events_jsonl(&vk_events_path, &mut w)?;
            let fault_json = vk_scratch.join("fault_report.json");
            if fault_json.is_file() {
                let rep = occam_fault::report::load_report(&fault_json)?;
                vk_events += occam_fault::timeline::export_fault_report_to_timeline(&rep, &mut w)?;
                // Preserve fault_report.json beside the timeline store on actual GPU fault!
                let dst = args.out.with_extension("fault_report.json");
                if std::fs::copy(&fault_json, &dst).is_ok() {
                    fault_copied_to = Some(dst);
                }
                vk_producer_note.1 = format!(
                    "GPU FAULT CAPTURED ({}) + {} timeline events",
                    rep.trigger_api, vk_events
                );
            } else if vk_events == 0 {
                vk_producer_note.1 =
                    "Vulkan layer armed (0 Vulkan calls observed in target)".to_string();
            } else {
                vk_producer_note.1 =
                    format!("Vulkan layer active ({vk_events} QPC events, no GPU fault)");
            }
        }
        w.record_producer("vk_fault", vk_producer_note.0, &vk_producer_note.1, vk_events)?;
        producer_rows.push(ProducerRow {
            name: "vk_fault".into(),
            status: vk_producer_note.0.as_str().into(),
            detail: vk_producer_note.1.clone(),
            event_count: vk_events as i64,
        });

        w.commit()?;
    }

    let _ = std::fs::remove_dir_all(&vk_scratch);

    let schema = store.inspect_schema(&args.out)?;
    let duration_ms = qpc_delta_to_ms(end_qpc - start_qpc, freq);

    if args.json {
        let summary = json!({
            "store": args.out.display().to_string(),
            "pid": target_pid,
            "exit_code": exit_code,
            "gpu": gpu_name,
            "qpc_freq_hz": freq,
            "start_qpc": start_qpc,
            "end_qpc": end_qpc,
            "duration_ms": (duration_ms * 100.0).round() / 100.0,
            "fault_report": fault_copied_to.as_ref().map(|p| p.display().to_string()),
            "producers": producer_rows,
            "tables": schema.tables.iter().map(|t| json!({"name": t.name, "rows": t.row_count})).collect::<Vec<_>>(),
        });
        writeln!(out, "{}", serde_json::to_string_pretty(&summary)?)?;
        return Ok(());
    }

    writeln!(
        out,
        "OCCAM RECORD | store={} | pid={} | exit={:?} | duration={:.1}ms | qpc_freq={}Hz",
        args.out.display(),
        target_pid,
        exit_code,
        duration_ms,
        freq
    )?;
    if let Some(ref g) = gpu_name {
        writeln!(out, "GPU          | {g}")?;
    }
    if let Some(ref fp) = fault_copied_to {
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
        "NEXT         | occam schema {}  |  occam sql {} \"SELECT shape, producer, name, t_ms, value FROM timeline_events ORDER BY ts_qpc\"",
        args.out.display(),
        args.out.display()
    )?;
    Ok(())
}
