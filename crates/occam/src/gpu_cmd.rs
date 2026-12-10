//! `occam gpu` and `occam gpu watch` CLI subcommands.

use std::ffi::OsString;
use std::io::Write;

use anyhow::Result;
use clap::{Args, Subcommand};
use occam_gpu::{format_summary, query_gpus};
use occam_pmu::format_watch_summary;
use occam_pmu::nvml_watch::{WatchOptions, watch_command, watch_nvml};

#[derive(Args)]
pub struct GpuArgs {
    #[command(subcommand)]
    pub command: Option<GpuCommand>,

    /// Emit full structured JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Subcommand)]
pub enum GpuCommand {
    /// Continuous native NVML + DXGI telemetry watcher (SM/Mem util, PCIe RX/TX GB/s, clocks, power, VRAM/DDR5).
    Watch {
        /// GPU device index (0-based).
        #[arg(long, default_value_t = 0)]
        device: u32,
        /// Polling cadence in milliseconds.
        #[arg(long, default_value_t = 20)]
        interval_ms: u64,
        /// Delay (ms) before opening the sampling window.
        #[arg(long, default_value_t = 0)]
        delay_ms: u64,
        /// Total capture duration in ms (0 = until child exits).
        #[arg(long, default_value_t = 2000)]
        duration_ms: u64,
        /// Optional target PID for per-process OS telemetry (page faults, CPU %, commit, I/O) + D3DKMT VRAM.
        #[arg(long, conflicts_with = "pid_of_child")]
        pid: Option<u32>,
        /// Resolve target as the live child/descendant process of this parent PID.
        #[arg(long, alias = "child-of")]
        pid_of_child: Option<u32>,
        /// Resolve or filter target descendant by executable name.
        #[arg(long, alias = "name")]
        exe_name: Option<String>,
        /// Follow the GPU-active/heaviest descendant process (default ON for `-- <cmd>`).
        #[arg(long, conflicts_with = "no_follow_child")]
        follow_child: bool,
        /// Disable automatic child-process following.
        #[arg(long)]
        no_follow_child: bool,
        /// Include raw per-sample time-series in JSON output.
        #[arg(long)]
        samples: bool,
        /// Emit compact structured JSON instead of the concise terminal summary.
        #[arg(long)]
        json: bool,
        /// Optional child command to launch and watch (`-- <cmd> [args...]`).
        #[arg(last = true)]
        application: Vec<OsString>,
    },
}

pub fn run(args: GpuArgs, out: &mut impl Write) -> Result<()> {
    match args.command {
        Some(GpuCommand::Watch {
            device,
            interval_ms,
            delay_ms,
            duration_ms,
            pid,
            pid_of_child,
            exe_name,
            follow_child: _,
            no_follow_child,
            samples,
            json,
            application,
        }) => {
            let resolved_pid = if application.is_empty()
                && (pid.is_some() || pid_of_child.is_some() || exe_name.is_some())
            {
                Some(occam_pmu::proc_watch::resolve_target_pid(
                    pid,
                    pid_of_child,
                    exe_name.as_deref(),
                )?)
            } else {
                pid
            };
            let follow = !no_follow_child;
            let opts = WatchOptions {
                device_index: device,
                interval_ms,
                delay_ms,
                duration_ms,
                pid: resolved_pid,
                follow_child: follow,
                exe_name,
                include_samples: samples,
            };
            let rep = if !application.is_empty() {
                let (r, _code) = watch_command(&opts, &application)?;
                r
            } else {
                watch_nvml(&opts, None)?
            };
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&rep)?)?;
            } else {
                write!(out, "{}", format_watch_summary(&rep))?;
            }
            Ok(())
        }
        None => {
            let rep = query_gpus()?;
            if args.json {
                writeln!(out, "{}", serde_json::to_string_pretty(&rep)?)?;
            } else {
                write!(out, "{}", format_summary(&rep))?;
            }
            Ok(())
        }
    }
}
