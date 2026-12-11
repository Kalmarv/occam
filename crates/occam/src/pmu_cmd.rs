//! `occam pmu` CLI subcommand: native GPU hardware PMU profiling, counter discovery, and compute shader benchmarking.

use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;

use anyhow::{Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use occam_pmu::{
    PmuBackend, RunPmuOptions, bench_shader, format_bench_summary, format_counters_summary,
    format_pmu_summary, list_counters_with_validation, run_pmu,
    vk_pmu::{BenchOptions, SyntheticKind},
};

#[derive(Args)]
pub struct PmuArgs {
    #[command(subcommand)]
    pub command: Option<PmuSubcommand>,

    /// Backend: auto (NvPerf -> CUPTI -> NVML), nvperf (zero-CUDA NVPW), cupti, or nvml.
    #[arg(long, default_value = "auto")]
    pub backend: String,

    /// GPU device index (0-based).
    #[arg(long, default_value_t = 0)]
    pub device: u32,

    /// Delay (ms) before opening the measurement window.
    #[arg(long, default_value_t = 0)]
    pub delay_ms: u64,

    /// Measurement duration (ms).
    #[arg(long, default_value_t = 1500)]
    pub duration_ms: u64,

    /// Hardware PMU periodic sampling rate in Hz (20..4000).
    #[arg(long, default_value_t = 500)]
    pub sample_hz: u32,

    /// NVML/DXGI polling interval in ms.
    #[arg(long, default_value_t = 20)]
    pub interval_ms: u64,

    /// Metric preset (overview|gb20x|memory|stalls|stalls_norm|pcie|aperture|lmem|rt|frontend|wfi|all) or comma-separated metric names.
    #[arg(long, default_value = "overview")]
    pub metrics: String,

    /// Optional target PID for per-process OS telemetry (page faults, CPU %, commit, I/O) + D3DKMT VRAM.
    #[arg(long, conflicts_with = "pid_of_child")]
    pub pid: Option<u32>,

    /// Resolve target as the live child/descendant process of this parent PID (may be combined with --exe-name).
    #[arg(long, alias = "child-of")]
    pub pid_of_child: Option<u32>,

    /// Resolve or filter target descendant by executable name (case-insensitive, with or without `.exe`).
    #[arg(long, alias = "name")]
    pub exe_name: Option<String>,

    /// Follow the GPU-active/heaviest descendant process (enabled by default for `-- <cmd>` and auto-triggers when a child owns VRAM).
    #[arg(long, conflicts_with = "no_follow_child")]
    pub follow_child: bool,

    /// Disable automatic child-process following (track the outer launcher PID directly).
    #[arg(long)]
    pub no_follow_child: bool,

    /// Include raw per-sample time-series in JSON output.
    #[arg(long)]
    pub samples: bool,

    /// Emit compact structured JSON instead of the concise terminal summary.
    #[arg(long)]
    pub json: bool,

    /// Optional child command to launch and profile (`-- <cmd> [args...]`).
    #[arg(last = true)]
    pub application: Vec<OsString>,
}

#[derive(Subcommand)]
pub enum PmuSubcommand {
    /// Enumerate Vulkan VK_KHR_performance_query counters and CUPTI PM-sampling base metrics.
    Counters {
        /// GPU device index (0-based).
        #[arg(long, default_value_t = 0)]
        device: u32,
        /// Filter counter/metric names by case-insensitive substring.
        #[arg(long)]
        filter: Option<String>,
        /// Validate all named CUPTI presets against the live GPU's Profiler Host config builder (zero admin).
        #[arg(long)]
        verify_presets: bool,
        /// Emit full structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Benchmark a SPIR-V compute shader or built-in synthetic hardware proof with GPU timestamps + PMU + NVML.
    Bench {
        /// Path to a compute `.spv` shader (omit when using `--synthetic`).
        spv: Option<PathBuf>,
        /// Built-in synthetic hardware proof workload.
        #[arg(long, value_enum)]
        synthetic: Option<SyntheticArg>,
        /// Compute shader entry point name.
        #[arg(long, default_value = "main")]
        entry: String,
        /// Workgroup dimensions as X,Y,Z (used for custom `.spv`).
        #[arg(long, default_value = "1024,1,1")]
        workgroups: String,
        /// Streaming buffer size in MiB for `gddr7`/`pcie` workloads (power of two).
        #[arg(long, default_value_t = 256)]
        buf_mb: usize,
        /// GPU device index (0-based).
        #[arg(long, default_value_t = 0)]
        device: u32,
        /// Steady-state measurement duration in ms.
        #[arg(long, default_value_t = 1500)]
        duration_ms: u64,
        /// Hardware PMU periodic sampling rate in Hz.
        #[arg(long, default_value_t = 500)]
        sample_hz: u32,
        /// Metric preset (overview|gb20x|memory|stalls|stalls_norm|pcie|aperture|lmem|rt|frontend|wfi|all) or comma-separated metric names.
        #[arg(long, default_value = "overview")]
        metrics: String,
        /// Backend: auto, cupti, nvperf, or nvml.
        #[arg(long, default_value = "auto")]
        backend: String,
        /// Include raw per-sample time-series in JSON output.
        #[arg(long)]
        samples: bool,
        /// Emit full structured JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub enum SyntheticArg {
    Alu,
    Gddr7,
    Pcie,
    Lmem,
}

impl From<SyntheticArg> for SyntheticKind {
    fn from(v: SyntheticArg) -> Self {
        match v {
            SyntheticArg::Alu => Self::Alu,
            SyntheticArg::Gddr7 => Self::Gddr7,
            SyntheticArg::Pcie => Self::Pcie,
            SyntheticArg::Lmem => Self::Lmem,
        }
    }
}

fn parse_workgroups(s: &str) -> Result<[u32; 3]> {
    let parts: Vec<u32> = s
        .split(',')
        .map(|p| p.trim().parse::<u32>())
        .collect::<std::result::Result<_, _>>()?;
    match parts.as_slice() {
        [x] => Ok([*x, 1, 1]),
        [x, y] => Ok([*x, *y, 1]),
        [x, y, z] => Ok([*x, *y, *z]),
        _ => bail!("invalid --workgroups '{s}' (expected X or X,Y,Z)"),
    }
}

pub fn run(args: PmuArgs, out: &mut impl Write) -> Result<()> {
    match args.command {
        Some(PmuSubcommand::Counters {
            device,
            filter,
            verify_presets,
            json,
        }) => {
            let rep = list_counters_with_validation(device, filter.as_deref(), verify_presets)?;
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&rep)?)?;
            } else {
                write!(out, "{}", format_counters_summary(&rep))?;
            }
            Ok(())
        }
        Some(PmuSubcommand::Bench {
            spv,
            synthetic,
            entry,
            workgroups,
            buf_mb,
            device,
            duration_ms,
            sample_hz,
            metrics,
            backend,
            samples,
            json,
        }) => {
            let wg = parse_workgroups(&workgroups)?;
            let bench_opts = BenchOptions {
                device_index: device,
                synthetic: synthetic.map(Into::into),
                spv_path: spv.map(|p| p.display().to_string()),
                entry,
                workgroups: wg,
                buffer_mib: buf_mb,
                duration_ms,
                sample_hz,
                metrics_spec: metrics,
                backend,
                include_samples: samples,
            };
            let rep = bench_shader(&bench_opts)?;
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&rep)?)?;
            } else {
                write!(out, "{}", format_bench_summary(&rep))?;
            }
            Ok(())
        }
        None => {
            let backend = PmuBackend::parse(&args.backend)?;
            let follow_child = !args.no_follow_child;
            let opts = RunPmuOptions {
                backend,
                device_index: args.device,
                delay_ms: args.delay_ms,
                duration_ms: args.duration_ms,
                sample_hz: args.sample_hz,
                nvml_interval_ms: args.interval_ms,
                metrics_spec: args.metrics,
                pid: args.pid,
                pid_of_child: args.pid_of_child,
                exe_name: args.exe_name,
                follow_child,
                include_samples: args.samples,
                command: args.application,
            };
            let rep = run_pmu(&opts)?;
            if args.json {
                writeln!(out, "{}", serde_json::to_string_pretty(&rep)?)?;
            } else {
                write!(out, "{}", format_pmu_summary(&rep))?;
            }
            Ok(())
        }
    }
}
