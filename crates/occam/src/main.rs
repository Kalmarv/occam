mod d3d_cmd;
mod mem_cmd;
mod spv_cmd;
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
    about = "Unified GPU, shader, and memory debugging toolkit (Vulkan fault-guard, SPIR-V profiler, Windows VidMm/ETW memory, Vulkan + Direct3D capture/replay)"
)]
struct Cli {
    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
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
    /// Out-of-process, zero-suspend Windows virtual memory, D3DKMT, and DxgKrnl ETW diagnostics.
    Mem {
        #[command(subcommand)]
        command: mem_cmd::MemCommand,
    },
    /// Native Vulkan capture, inspection, address lookup, replay, and verification.
    Vk {
        #[command(subcommand)]
        command: vk_cmd::VkCommand,
    },
    /// Direct3D 11 / 12 capture database inspection.
    D3d {
        #[command(subcommand)]
        command: d3d_cmd::D3dCommand,
    },
}

fn run() -> Result<()> {
    let mut out = io::stdout().lock();
    match Cli::parse().command {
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
            let loaded = occam_fault::report::load_report(&report)?;
            if as_json {
                writeln!(out, "{}", serde_json::to_string_pretty(&loaded)?)?;
            } else {
                write!(out, "{}", occam_fault::format::format_summary(&loaded))?;
            }
        }
        Action::Spv { command } => spv_cmd::run(command, &mut out)?,
        Action::Mem { command } => {
            mem_cmd::run(command).map_err(|e| anyhow::anyhow!("{e}"))?;
        }
        Action::Vk { command } => vk_cmd::run(command, &mut out)?,
        Action::D3d { command } => d3d_cmd::run(command, &mut out)?,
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
