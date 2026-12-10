mod bin_cmd;
mod dump_cmd;
mod gpu_cmd;
mod mem_cmd;
mod nsys_cmd;
mod pmu_cmd;
mod profile_cmd;
mod record_cmd;
mod spv_cmd;
mod sql_cmd;
mod verdict;
mod vk_cmd;

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::{
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
};

#[derive(Parser)]
#[command(
    name = "occam",
    version,
    about = "Unified GPU, shader, binary, crash, CPU profiler, and memory debugging toolkit."
)]
struct Cli {
    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Record every available producer (CUPTI, NVML, Win32 OS, ETW, CPU profile, Vulkan fault-guard) into one raw-QPC SQLite timeline store.
    Record(record_cmd::RecordArgs),
    /// Execute a bounded read-only SQL query against an occam timeline (or capture) SQLite store.
    Sql(sql_cmd::SqlArgs),
    /// Inspect tables, views, metadata, and producer status of an occam SQLite store.
    Schema(sql_cmd::SchemaArgs),
    /// Run a Vulkan application under zero-bloat GPU fault-guard mode (Aftermath replacement).
    FaultWatch {
        /// Output directory for fault_report.json and active faulting shader SPIR-V.
        #[arg(long, default_value = "occam-fault")]
        out: PathBuf,
        #[arg(long)]
        layer: Option<PathBuf>,
        /// Also emit a compact fault_snapshot.sqlite alongside fault_report.json on fault.
        #[arg(long)]
        sqlite: bool,
        /// Maximum host RAM (MiB) for the deduplicated SPIR-V bytecode cache (default 16).
        #[arg(long)]
        spirv_mem_mb: Option<usize>,
        #[arg(last = true, required = true)]
        application: Vec<std::ffi::OsString>,
    },
    /// Print a concise GPU fault triage summary from a fault_report.json, output directory, or fault_snapshot.sqlite.
    Fault {
        report: PathBuf,
        /// Emit the full fault report as pretty-printed JSON instead of the concise summary.
        #[arg(long)]
        json: bool,
    },
    /// SPIR-V opcode census, VK_KHR_pipeline_executable_properties Register/Stack/LMEM/SMEM/SASS + compile ms, and VK_EXT_memory_budget VRAM-jump scan.
    Spv {
        #[command(subcommand)]
        command: spv_cmd::SpvCommand,
    },
    /// Pure-Rust PE/PDB symbolization, `.pdata`-bounded x64 disassembly, PE inspection, and AOB pattern scanning.
    Bin {
        #[command(subcommand)]
        command: bin_cmd::BinCommand,
    },
    /// Minidump inspection, out-of-process hung-PID diagnostic snapshots/live stacks, and second-chance crash catching.
    #[command(alias = "crash")]
    Dump {
        #[command(subcommand)]
        command: dump_cmd::DumpCommand,
    },
    /// Non-admin Windows CPU sampling profiler (folded stacks, self/inclusive top-N, `--module` charging, `--raw-rva`).
    Profile(profile_cmd::ProfileArgs),
    /// Out-of-process, zero-suspend Windows virtual memory (`map`, `peek`, `inspect`), D3DKMT, and DxgKrnl ETW diagnostics.
    Mem {
        #[command(subcommand)]
        command: mem_cmd::MemCommand,
    },
    /// Nsight Systems (`nsys export --type sqlite`) summary: GPU/DRAM/PCIe %, VRAM histogram, top dispatches/API calls.
    Nsys(nsys_cmd::NsysArgs),
    /// Read-only NVML + DXGI GPU telemetry: snapshot or continuous `watch` (PCIe RX/TX, clocks, power, VRAM/DDR5).
    Gpu(gpu_cmd::GpuArgs),
    /// Native agent-first GPU hardware PMU profiler (CUPTI/NvPerf periodic sampler + NVML/DXGI + Vulkan counter probe & shader bench).
    Pmu(pmu_cmd::PmuArgs),
    /// Native Vulkan capture, inspection, address lookup, replay, and verification.
    Vk {
        #[command(subcommand)]
        command: vk_cmd::VkCommand,
    },
    /// Full Direct3D 11 / 12 capture CLI: info, draws, draw, bindings, constants, descriptors, shaders, export, pixels, diff, verify, replay, conform, dump, and more.
    D3d {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<std::ffi::OsString>,
    },
}

fn run() -> Result<()> {
    let mut out = io::stdout().lock();
    match Cli::parse().command {
        Action::Record(args) => record_cmd::run(args, &mut out)?,
        Action::Sql(args) => sql_cmd::run_sql(args, &mut out)?,
        Action::Schema(args) => sql_cmd::run_schema(args, &mut out)?,
        Action::FaultWatch {
            out: out_dir,
            layer,
            sqlite,
            spirv_mem_mb,
            application,
        } => vk_cmd::fault_watch(
            &out_dir,
            layer.as_deref(),
            sqlite,
            spirv_mem_mb,
            &application,
            &mut out,
        )?,
        Action::Fault {
            report,
            json: as_json,
        } => {
            let is_oom_file = report
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("oom_report.json"))
                || (report.is_dir()
                    && !report.join("fault_report.json").is_file()
                    && !report.join("fault_snapshot.sqlite").is_file()
                    && report.join("oom_report.json").is_file());
            if is_oom_file {
                let loaded = occam_fault::report::load_oom_report(&report)?;
                if as_json {
                    writeln!(out, "{}", serde_json::to_string_pretty(&loaded)?)?;
                } else {
                    write!(out, "{}", occam_fault::format::format_oom_summary(&loaded))?;
                }
            } else {
                let loaded = occam_fault::report::load_report(&report)?;
                if as_json {
                    writeln!(out, "{}", serde_json::to_string_pretty(&loaded)?)?;
                } else {
                    write!(out, "{}", occam_fault::format::format_summary(&loaded))?;
                }
            }
        }
        Action::Spv { command } => spv_cmd::run(command, &mut out)?,
        Action::Bin { command } => bin_cmd::run(command, &mut out)?,
        Action::Dump { command } => dump_cmd::run(command, &mut out)?,
        Action::Profile(args) => profile_cmd::run(args, &mut out)?,
        Action::Mem { command } => {
            mem_cmd::run(command).map_err(|e| anyhow::anyhow!("{e}"))?;
        }
        Action::Nsys(args) => nsys_cmd::run(args, &mut out)?,
        Action::Gpu(args) => gpu_cmd::run(args, &mut out)?,
        Action::Pmu(args) => pmu_cmd::run(args, &mut out)?,
        Action::Vk { command } => vk_cmd::run(command, &mut out)?,
        Action::D3d { args } => {
            let mut full = Vec::with_capacity(args.len() + 1);
            full.push(std::ffi::OsString::from("occam d3d"));
            full.extend(args);
            let code = occam_d3d_cli::run_from_os_args(full);
            if code != ExitCode::SUCCESS {
                std::process::exit(1);
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("occam: {e:#}");
            ExitCode::FAILURE
        }
    }
}
