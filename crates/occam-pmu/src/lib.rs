//! Native agent-first GPU hardware PMU profiler (`occam-pmu`).
//!
//! Three clean layers, ZERO wrapping of `nsys`, `ncu`, or `nvidia-smi`:
//! - **Layer A (`nvml_watch`)**: Continuous dynamic `nvml.dll` + DXGI `IDXGIAdapter3` + `D3DKMT`
//!   telemetry (zero admin, works everywhere).
//! - **Layer B1 (`nvperf_pm`)**: Native Blackwell (`gb20x`) / Ada / Ampere / Turing hardware PMU
//!   periodic sampler via dynamic `nvperf_target.dll` + `nvperf_grfx_host.dll`/`nvperf_host.dll`
//!   (`NVPW_GPU_PeriodicSampler_*`, ZERO `cuInit()` / ZERO CUDA context, pre-spawn session init).
//! - **Layer B2 (`cupti_pm`)**: Optional CUPTI PM periodic sampler via dynamic `cupti64_*.dll`.
//! - **Layer C (`vk_pmu`)**: Vulkan `VK_KHR_performance_query` discovery/enumeration and native
//!   compute shader benchmark driver (`occam pmu bench`) with GPU timestamps,
//!   `VK_KHR_pipeline_executable_properties`, `VK_EXT_external_memory_host`, and 4 built-in
//!   synthetic hardware proofs (`alu`, `gddr7`, `pcie`, `lmem`).

pub mod cupti_pm;
pub mod diagnose;
pub mod nvml_watch;
pub mod nvperf_pm;
pub mod proc_watch;
pub mod spirv_gen;
pub mod stats;
pub mod timeline;
pub mod vk_pmu;

use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::cupti_pm::{
    CuptiPmReport, PmuBaseMetric, PmuCaptureOptions, PmuStatusKind, PresetValidation,
    list_cupti_base_metrics_and_validate, sample_cupti_pmu,
};
use crate::diagnose::{DiagnoseVerdict, classify_bottleneck_with_context};
use crate::nvml_watch::{NvmlWatchReport, WatchOptions, watch_nvml};
use crate::nvperf_pm::{NvperfSession, list_nvperf_base_metrics_and_validate};
use crate::vk_pmu::{
    BenchOptions, BenchReport, VkDevicePmuCapabilities, probe_vk_pmu_capabilities, run_bench,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PmuBackend {
    Auto,
    Cupti,
    Nvperf,
    Nvml,
}

impl PmuBackend {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "cupti" => Ok(Self::Cupti),
            "nvperf" => Ok(Self::Nvperf),
            "nvml" => Ok(Self::Nvml),
            other => bail!("unknown PMU backend '{other}' (expected auto|cupti|nvperf|nvml)"),
        }
    }
}

#[derive(Clone, Debug)]
pub struct RunPmuOptions {
    pub backend: PmuBackend,
    pub device_index: u32,
    pub delay_ms: u64,
    pub duration_ms: u64,
    pub sample_hz: u32,
    pub nvml_interval_ms: u64,
    pub metrics_spec: String,
    pub pid: Option<u32>,
    pub pid_of_child: Option<u32>,
    pub exe_name: Option<String>,
    pub follow_child: bool,
    pub include_samples: bool,
    pub command: Vec<std::ffi::OsString>,
}

impl Default for RunPmuOptions {
    fn default() -> Self {
        Self {
            backend: PmuBackend::Auto,
            device_index: 0,
            delay_ms: 0,
            duration_ms: 1500,
            sample_hz: 500,
            nvml_interval_ms: 20,
            metrics_spec: "overview".to_string(),
            pid: None,
            pid_of_child: None,
            exe_name: None,
            follow_child: true,
            include_samples: false,
            command: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PmuReport {
    pub backend_requested: String,
    pub backend_active: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub child_exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pmu: Option<CuptiPmReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nvml: Option<NvmlWatchReport>,
    pub verdict: DiagnoseVerdict,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CountersReport {
    pub vulkan_devices: Vec<VkDevicePmuCapabilities>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cupti_chip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cupti_library: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cupti_error: Option<String>,
    pub cupti_base_metric_count: usize,
    pub cupti_base_metrics: Vec<PmuBaseMetric>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub preset_validations: Vec<PresetValidation>,
}

/// Execute unified `occam pmu` capture (optional child command or timed window).
///
/// When using `PmuBackend::Nvperf` (or `PmuBackend::Auto` selecting NvPerf), the hardware
/// Periodic Sampler session (`BeginSession_V2` + `SetConfig`) is initialized **BEFORE**
/// spawning the child Vulkan process so there is zero GR context collision on live submits.
pub fn run_pmu(opts: &RunPmuOptions) -> Result<PmuReport> {
    let pmu_opts = PmuCaptureOptions {
        device_index: opts.device_index,
        delay_ms: opts.delay_ms,
        duration_ms: opts.duration_ms,
        sample_hz: opts.sample_hz,
        metrics_spec: opts.metrics_spec.clone(),
        include_samples: opts.include_samples,
    };

    enum PreparedPmu {
        Nvperf(NvperfSession),
        Cupti,
        PreFailed(Box<CuptiPmReport>),
        None,
    }

    // Phase 1: Prepare NvPerf BEFORE spawning any child Vulkan process!
    let (prepared, pmu_backend_name): (PreparedPmu, &'static str) = match opts.backend {
        PmuBackend::Nvperf => match NvperfSession::prepare(&pmu_opts) {
            Ok(sess) => (PreparedPmu::Nvperf(sess), "nvperf"),
            Err(rep) => {
                bail!(
                    "{}",
                    rep.status_detail
                        .as_deref()
                        .unwrap_or("NvPerf periodic sampler initialization failed")
                );
            }
        },
        PmuBackend::Auto => match NvperfSession::prepare(&pmu_opts) {
            Ok(sess) => (PreparedPmu::Nvperf(sess), "nvperf"),
            Err(rep) if rep.status == PmuStatusKind::LibraryNotFound => {
                (PreparedPmu::Cupti, "cupti")
            }
            Err(rep) => (PreparedPmu::PreFailed(rep), "nvperf"),
        },
        PmuBackend::Cupti => (PreparedPmu::Cupti, "cupti"),
        PmuBackend::Nvml => (PreparedPmu::None, "nvml"),
    };

    let mut child = if !opts.command.is_empty() {
        Some(
            std::process::Command::new(&opts.command[0])
                .args(&opts.command[1..])
                .spawn()
                .with_context(|| format!("failed to spawn {:?}", opts.command[0]))?,
        )
    } else {
        None
    };

    let target_pid = if let Some(ref c) = child {
        Some(c.id())
    } else if opts.pid.is_some() || opts.pid_of_child.is_some() || opts.exe_name.is_some() {
        Some(proc_watch::resolve_target_pid(
            opts.pid,
            opts.pid_of_child,
            opts.exe_name.as_deref(),
        )?)
    } else {
        None
    };
    let stop_flag = Arc::new(AtomicBool::new(false));

    let nvml_opts = WatchOptions {
        device_index: opts.device_index,
        interval_ms: opts.nvml_interval_ms,
        delay_ms: opts.delay_ms,
        duration_ms: opts.duration_ms,
        pid: target_pid,
        follow_child: opts.follow_child,
        exe_name: opts.exe_name.clone(),
        include_samples: opts.include_samples,
    };

    let mut pre_failed_pmu: Option<CuptiPmReport> = None;
    let pmu_thread = match prepared {
        PreparedPmu::Nvperf(sess) => {
            let sf = stop_flag.clone();
            Some(std::thread::spawn(move || sess.capture(Some(sf))))
        }
        PreparedPmu::Cupti => {
            let sf = stop_flag.clone();
            let po = pmu_opts.clone();
            Some(std::thread::spawn(move || sample_cupti_pmu(&po, Some(sf))))
        }
        PreparedPmu::PreFailed(rep) => {
            pre_failed_pmu = Some(*rep);
            None
        }
        PreparedPmu::None => None,
    };

    let nvml_thread = {
        let sf = stop_flag.clone();
        let no = nvml_opts.clone();
        std::thread::spawn(move || watch_nvml(&no, Some(sf)))
    };

    let child_exit_code = if let Some(ref mut ch) = child {
        let status = ch.wait().context("failed waiting for child command")?;
        stop_flag.store(true, Ordering::Relaxed);
        Some(status.code().unwrap_or(-1))
    } else {
        None
    };

    let pmu = match pmu_thread {
        Some(h) => Some(
            h.join()
                .map_err(|_| anyhow::anyhow!("PMU thread panicked"))?,
        ),
        None => pre_failed_pmu,
    };
    let nvml = nvml_thread
        .join()
        .map_err(|_| anyhow::anyhow!("NVML watch thread panicked"))?
        .ok();

    // If user explicitly demanded cupti/nvperf (not auto) and it failed, return explicit actionable error.
    if matches!(opts.backend, PmuBackend::Cupti | PmuBackend::Nvperf)
        && let Some(ref pr) = pmu
        && pr.status != PmuStatusKind::Ok
    {
        bail!(
            "{}",
            pr.status_detail
                .as_deref()
                .unwrap_or("Hardware PMU sampling failed")
        );
    }

    let pmu_ok = pmu.as_ref().is_some_and(|p| p.status == PmuStatusKind::Ok);
    let backend_active = match (pmu_ok, nvml.is_some()) {
        (true, true) => format!("{pmu_backend_name}+nvml"),
        (true, false) => pmu_backend_name.to_string(),
        (false, true) => "nvml".to_string(),
        (false, false) => "none".to_string(),
    };

    let empty_map = std::collections::BTreeMap::new();
    let pmu_metrics = pmu.as_ref().map(|p| &p.metrics).unwrap_or(&empty_map);
    let pmu_derived = pmu.as_ref().map(|p| &p.derived);
    let pmu_idle_gaps = pmu.as_ref().and_then(|p| p.idle_gaps.as_ref());
    let verdict = classify_bottleneck_with_context(
        pmu_metrics,
        pmu_derived,
        pmu_idle_gaps,
        nvml.as_ref(),
        None,
    );

    Ok(PmuReport {
        backend_requested: format!("{:?}", opts.backend).to_ascii_lowercase(),
        backend_active,
        child_exit_code,
        pmu,
        nvml,
        verdict,
    })
}

/// Enumerate both Vulkan `VK_KHR_performance_query` counters and CUPTI PM-sampling base metrics.
pub fn list_counters(device_index: u32, filter: Option<&str>) -> Result<CountersReport> {
    list_counters_with_validation(device_index, filter, false)
}

/// Enumerate counters and optionally validate every named PMU preset against the live chip.
/// Prefers zero-CUDA NvPerf (`nvperf_target.dll` + `nvperf_grfx_host.dll`/`nvperf_host.dll`),
/// falling back to CUPTI if NvPerf DLLs are unavailable.
pub fn list_counters_with_validation(
    device_index: u32,
    filter: Option<&str>,
    verify_presets: bool,
) -> Result<CountersReport> {
    let vulkan_devices = probe_vk_pmu_capabilities(filter).unwrap_or_default();
    let (cupti_chip, cupti_library, cupti_error, cupti_base_metrics, preset_validations) =
        match list_nvperf_base_metrics_and_validate(device_index, filter, verify_presets) {
            Ok((chip, lib, list, validations)) => (Some(chip), Some(lib), None, list, validations),
            Err(nvperf_err) => {
                match list_cupti_base_metrics_and_validate(device_index, filter, verify_presets) {
                    Ok((chip, lib, list, validations)) => (
                        Some(chip),
                        Some(lib.display().to_string()),
                        None,
                        list,
                        validations,
                    ),
                    Err(cupti_err) => (
                        None,
                        None,
                        Some(format!("nvperf: {nvperf_err:#} | cupti: {cupti_err:#}")),
                        Vec::new(),
                        Vec::new(),
                    ),
                }
            }
        };

    Ok(CountersReport {
        vulkan_devices,
        cupti_chip,
        cupti_library,
        cupti_error,
        cupti_base_metric_count: cupti_base_metrics.len(),
        cupti_base_metrics,
        preset_validations,
    })
}

/// Run `occam pmu bench` (custom `.spv` or built-in synthetic proof).
pub fn bench_shader(opts: &BenchOptions) -> Result<BenchReport> {
    run_bench(opts)
}

/// Compact ~12-15 line agent-first summary for `occam pmu`.
pub fn format_pmu_summary(rep: &PmuReport) -> String {
    let mut s = String::new();
    let dev = rep
        .nvml
        .as_ref()
        .map(|n| n.device_name.as_str())
        .unwrap_or("<unknown>");
    let chip = rep
        .pmu
        .as_ref()
        .and_then(|p| p.chip_name.as_deref())
        .unwrap_or("?");
    let _ = writeln!(
        &mut s,
        "OCCAM PMU | {} ({}) | backend={} (req={})",
        dev, chip, rep.backend_active, rep.backend_requested
    );
    let _ = writeln!(&mut s, "VERDICT   | {}", rep.verdict.headline);
    if rep.verdict.profiler_stalled_workload {
        let _ = writeln!(
            &mut s,
            "LIVENESS  | PROFILER STALLED WORKLOAD (captured numbers may reflect a frozen GPU)"
        );
    }
    for w in &rep.verdict.warnings {
        let _ = writeln!(&mut s, "WARNING   | {w}");
    }

    if let Some(ref p) = rep.pmu {
        if p.status == PmuStatusKind::Ok {
            let _ = writeln!(
                &mut s,
                "PMU HW    | preset={} passes={} samples={} (active={}) overflows={} {:.0}ms @ {}Hz",
                p.preset_or_spec,
                p.passes_executed,
                p.total_samples,
                p.active_samples,
                p.hw_buffer_overflows,
                p.duration_ms,
                p.sample_hz
            );
            if let Some(ref g) = p.idle_gaps {
                let src = if rep.backend_active.starts_with("nvperf") {
                    "nvperf"
                } else {
                    "cupti"
                };
                let _ = writeln!(
                    &mut s,
                    "IDLE GAPS | src={src} idle={:.1}% | bubbles={} ({:.1}/s) | longest={:.1}ms mean={:.1}ms",
                    g.idle_pct,
                    g.idle_bubble_count,
                    g.idle_bubbles_per_sec,
                    g.longest_idle_bubble_ms,
                    g.mean_idle_bubble_ms
                );
            }
            let mut stall_pie: Vec<(&str, f64, f64)> = p
                .derived
                .iter()
                .filter_map(|(k, st)| {
                    let short = k.strip_prefix("stall_norm_")?.strip_suffix("_pct")?;
                    (st.count > 0).then_some((short, st.representative(), st.p90))
                })
                .collect();
            if !stall_pie.is_empty() {
                stall_pie.sort_by(|a, b| b.1.total_cmp(&a.1));
                let _ = writeln!(
                    &mut s,
                    "STALL PIE | active-warp-normalized (% of active warps):"
                );
                for (reason, act, p90) in &stall_pie {
                    let bars = ((act / 5.0).round() as usize).min(20);
                    let bar: String = "#".repeat(bars);
                    let _ = writeln!(
                        &mut s,
                        "  [stall]   {:<24} {:>6.1}% (p90={:>5.1}%) {bar}",
                        reason, act, p90
                    );
                }
            }
            for (k, st) in &p.derived {
                if k.starts_with("stall_norm_") {
                    continue;
                }
                let _ = writeln!(
                    &mut s,
                    "  [derived] {:<48} act={:>8.2}  mean={:>8.2}  p90={:>8.2}  max={:>8.2}",
                    k,
                    st.representative(),
                    st.mean,
                    st.p90,
                    st.max
                );
            }
            for (k, st) in &p.metrics {
                let _ = writeln!(
                    &mut s,
                    "  {:<58} act={:>8.2}  mean={:>8.2}  p90={:>8.2}  max={:>8.2}",
                    k,
                    st.representative(),
                    st.mean,
                    st.p90,
                    st.max
                );
            }
        } else {
            let _ = writeln!(
                &mut s,
                "PMU HW    | status={:?} | {}",
                p.status,
                p.status_detail.as_deref().unwrap_or("")
            );
        }
    }

    if let Some(ref n) = rep.nvml {
        append_nvml_lines(&mut s, n);
    }
    s
}

/// Compact summary for `occam gpu watch`.
pub fn format_watch_summary(n: &NvmlWatchReport) -> String {
    let mut s = String::new();
    let link = match (
        n.pcie_curr_gen,
        n.pcie_curr_width,
        n.pcie_max_gen,
        n.pcie_max_width,
    ) {
        (Some(cg), Some(cw), Some(mg), Some(mw)) => format!("PCIe Gen{cg}x{cw} (max Gen{mg}x{mw})"),
        _ => "PCIe ?".to_string(),
    };
    let _ = writeln!(
        &mut s,
        "OCCAM GPU WATCH | {} | driver={} | {} | {} samples over {:.0}ms",
        n.device_name,
        n.driver_version.as_deref().unwrap_or("?"),
        link,
        n.sample_count,
        n.duration_ms
    );
    append_nvml_lines(&mut s, n);
    s
}

fn append_nvml_lines(s: &mut String, n: &NvmlWatchReport) {
    let m = &n.summary;
    let _ = writeln!(
        s,
        "NVML UTIL | SM={:.1}% (p90={:.1} max={:.0}) | MemCtrl={:.1}% (p90={:.1} max={:.0})",
        m.sm_util_pct.representative(),
        m.sm_util_pct.p90,
        m.sm_util_pct.max,
        m.mem_util_pct.representative(),
        m.mem_util_pct.p90,
        m.mem_util_pct.max,
    );
    let _ = writeln!(
        s,
        "NVML PCIe | RX={:.2} GB/s ({:.1}% link, max={:.2}) | TX={:.2} GB/s ({:.1}% link, max={:.2})",
        m.pcie_rx_gb_s.representative(),
        m.pcie_rx_pct_link.representative(),
        m.pcie_rx_gb_s.max,
        m.pcie_tx_gb_s.representative(),
        m.pcie_tx_pct_link.representative(),
        m.pcie_tx_gb_s.max,
    );
    let _ = writeln!(
        s,
        "NVML CLKS | GR={:.0}MHz SM={:.0}MHz MEM={:.0}MHz | Pwr={:.1}/{:.0}W | Temp={:.0}C",
        m.graphics_clock_mhz.p50,
        m.sm_clock_mhz.p50,
        m.memory_clock_mhz.p50,
        m.power_watts.p50,
        n.power_limit_watts.unwrap_or(0.0),
        m.temperature_c.max,
    );
    let pid_vram_note = match (n.pid, m.pid_vram_mib.as_ref()) {
        (Some(pid), Some(pv)) if pv.count > 0 => {
            let nl = m.pid_non_local_mib.as_ref().map(|x| x.max).unwrap_or(0.0);
            format!(" | PID({pid}) Local={:.0}MiB NonLocal={nl:.0}MiB", pv.max)
        }
        _ => String::new(),
    };
    let _ = writeln!(
        s,
        "NVML MEM  | VRAM={:.0}/{:.0}MiB (budget={:.0}MiB) | BAR1={:.0}MiB | SharedDDR5={:.0}MiB{pid_vram_note}",
        m.vram_used_mib.max,
        n.vram_total_mib,
        m.vram_budget_mib.p50,
        m.bar1_used_mib.max,
        m.dxgi_non_local_used_mib.max,
    );
    if let Some(ref g) = m.idle_gaps {
        let _ = writeln!(
            s,
            "IDLE GAPS | src=nvml idle={:.1}% | bubbles={} ({:.1}/s) | longest={:.1}ms mean={:.1}ms",
            g.idle_pct,
            g.idle_bubble_count,
            g.idle_bubbles_per_sec,
            g.longest_idle_bubble_ms,
            g.mean_idle_bubble_ms,
        );
    }
    if let Some(ref p) = m.proc {
        let follow_note = n
            .followed_from_pid
            .map(|parent| format!(" (followed from {parent})"))
            .unwrap_or_default();
        let _ = writeln!(
            s,
            "PROC OS   | pid={}{follow_note} | pf/s={:.0} (p90={:.0} max={:.0} tot={}) | CPU={:.1}% (kern={:.1}% user={:.1}% kshare={:.1}%) | WS={:.0}MiB Commit={:.0}MiB | IO R={:.1} W={:.1} MB/s",
            p.pid,
            p.page_faults_per_sec.mean,
            p.page_faults_per_sec.p90,
            p.page_faults_per_sec.max,
            p.total_page_faults,
            p.total_cpu_pct.mean,
            p.kernel_cpu_pct.mean,
            p.user_cpu_pct.mean,
            p.kernel_share_pct.mean,
            p.working_set_mib.max,
            p.private_commit_mib.max,
            p.io_read_mb_s.mean,
            p.io_write_mb_s.mean,
        );
    }
    if !m.throttle_reason_counts.is_empty() {
        let reasons: Vec<String> = m
            .throttle_reason_counts
            .iter()
            .map(|(k, v)| format!("{k}:{v}"))
            .collect();
        let _ = writeln!(s, "THROTTLE  | {}", reasons.join(", "));
    }
}

pub fn format_counters_summary(rep: &CountersReport) -> String {
    let mut s = String::new();
    let _ = writeln!(
        &mut s,
        "OCCAM PMU COUNTERS | vulkan_devices={} | cupti_chip={} | cupti_base_metrics={}",
        rep.vulkan_devices.len(),
        rep.cupti_chip.as_deref().unwrap_or("<unavailable>"),
        rep.cupti_base_metric_count
    );
    for d in &rep.vulkan_devices {
        let _ = writeln!(
            &mut s,
            "  VK[{}] {} (api {}) | VK_KHR_performance_query={} | pipe_exec={} | ext_host_mem={} | mem_budget={}",
            d.device_index,
            d.device_name,
            d.api_version,
            d.performance_query_supported,
            d.pipeline_executable_properties_supported,
            d.external_memory_host_supported,
            d.memory_budget_supported
        );
        for qf in &d.queue_families {
            if qf.counter_count > 0 {
                let _ = writeln!(
                    &mut s,
                    "    qf[{}] ({}) -> {} Vulkan performance counters",
                    qf.queue_family_index, qf.queue_flags, qf.counter_count
                );
                for c in qf.counters.iter().take(20) {
                    let _ = writeln!(&mut s, "      [{}] {} ({})", c.category, c.name, c.unit);
                }
            }
        }
    }
    if let Some(ref lib) = rep.cupti_library {
        let label = if lib.to_ascii_lowercase().contains("nvperf") {
            "NVPERF DLL"
        } else {
            "CUPTI DLL"
        };
        let _ = writeln!(&mut s, "  {label}: {lib}");
    }
    if let Some(ref err) = rep.cupti_error {
        let _ = writeln!(&mut s, "  CUPTI ERR: {err}");
    }
    if !rep.preset_validations.is_empty() {
        let _ = writeln!(&mut s, "  PRESET VALIDATION:");
        for pv in &rep.preset_validations {
            let total_req: usize = pv.passes.iter().map(|p| p.requested).sum();
            let total_acc: usize = pv.passes.iter().map(|p| p.accepted).sum();
            let total_drop: usize = pv.passes.iter().map(|p| p.dropped.len()).sum();
            let status = if pv.ok { "OK" } else { "PARTIAL" };
            let _ = writeln!(
                &mut s,
                "    [{:<7}] {:<10} slices={} metrics={}/{} dropped={}",
                status,
                pv.preset,
                pv.passes.len(),
                total_acc,
                total_req,
                total_drop
            );
            for p in &pv.passes {
                for d in &p.dropped {
                    let _ = writeln!(&mut s, "      pass[{}] dropped: {d}", p.pass_index);
                }
            }
        }
    }
    for m in rep.cupti_base_metrics.iter().take(40) {
        let _ = writeln!(&mut s, "  [{:<10}] {}", m.kind, m.name);
    }
    if rep.cupti_base_metrics.len() > 40 {
        let _ = writeln!(
            &mut s,
            "  ... ({} more; pass --filter <substr> or --json for full list)",
            rep.cupti_base_metrics.len() - 40
        );
    }
    s
}

pub fn format_bench_summary(rep: &BenchReport) -> String {
    let mut s = String::new();
    let _ = writeln!(
        &mut s,
        "OCCAM PMU BENCH | {} | {} | wg={:?} | backing={}",
        rep.workload, rep.device_name, rep.workgroups, rep.memory_backing
    );
    let bw = rep
        .achieved_effective_gb_s
        .map(|g| format!(" | eff_bw={g:.1} GB/s"))
        .unwrap_or_default();
    let _ = writeln!(
        &mut s,
        "DISPATCH  | n={} | gpu_ms p50={:.3} mean={:.3} p90={:.3} min={:.3}{}",
        rep.dispatches_executed,
        rep.dispatch_gpu_ms.p50,
        rep.dispatch_gpu_ms.mean,
        rep.dispatch_gpu_ms.p90,
        rep.dispatch_gpu_ms.min,
        bw
    );
    let _ = writeln!(
        &mut s,
        "PIPELINE  | regs={:?} lmem_bytes={:?} stack_bytes={:?} smem_bytes={:?}",
        rep.pipeline_stats.registers,
        rep.pipeline_stats.lmem_bytes,
        rep.pipeline_stats.stack_bytes,
        rep.pipeline_stats.smem_bytes
    );
    let _ = writeln!(&mut s, "VERDICT   | {}", rep.verdict.headline);
    for w in &rep.verdict.warnings {
        let _ = writeln!(&mut s, "WARNING   | {w}");
    }

    if let Some(ref p) = rep.pmu {
        if p.status == PmuStatusKind::Ok {
            let _ = writeln!(
                &mut s,
                "PMU HW    | chip={} preset={} passes={} samples={} (active={}) overflows={}",
                p.chip_name.as_deref().unwrap_or("?"),
                p.preset_or_spec,
                p.passes_executed,
                p.total_samples,
                p.active_samples,
                p.hw_buffer_overflows
            );
            if let Some(ref g) = p.idle_gaps {
                let src = if p
                    .library_path
                    .as_deref()
                    .is_some_and(|l| l.to_ascii_lowercase().contains("nvperf"))
                {
                    "nvperf"
                } else {
                    "cupti"
                };
                let _ = writeln!(
                    &mut s,
                    "IDLE GAPS | src={src} idle={:.1}% | bubbles={} ({:.1}/s) | longest={:.1}ms mean={:.1}ms",
                    g.idle_pct,
                    g.idle_bubble_count,
                    g.idle_bubbles_per_sec,
                    g.longest_idle_bubble_ms,
                    g.mean_idle_bubble_ms
                );
            }
            for (k, st) in &p.derived {
                let _ = writeln!(
                    &mut s,
                    "  [derived] {:<48} act={:>8.2}  p90={:>8.2}  max={:>8.2}",
                    k,
                    st.representative(),
                    st.p90,
                    st.max
                );
            }
            for (k, st) in &p.metrics {
                let _ = writeln!(
                    &mut s,
                    "  {:<58} act={:>8.2}  p90={:>8.2}  max={:>8.2}",
                    k,
                    st.representative(),
                    st.p90,
                    st.max
                );
            }
        } else {
            let _ = writeln!(
                &mut s,
                "PMU HW    | status={:?} | {}",
                p.status,
                p.status_detail.as_deref().unwrap_or("")
            );
        }
    }
    if let Some(ref n) = rep.nvml {
        append_nvml_lines(&mut s, n);
    }
    s
}
