//! `occam profile` CLI subcommand.

use std::io::Write;
use std::path::PathBuf;

use anyhow::Result;
use clap::Args;
use occam_profile::{ProfileOptions, format_summary, run_sampler};

#[derive(Args)]
pub struct ProfileArgs {
    /// Attach and sample an existing PID.
    #[arg(long)]
    pub pid: Option<u32>,
    /// Sampling duration in seconds (default 5.0).
    #[arg(long, default_value_t = 5.0)]
    pub duration: f64,
    /// Target sampling frequency in Hz (default 200).
    #[arg(long, default_value_t = 200)]
    pub hz: u32,
    /// Sample all threads (wall-clock wait profiling) instead of skipping threads whose cycle counter did not advance.
    #[arg(long)]
    pub all_threads: bool,
    /// Charge self samples to the innermost frame inside this module substring (e.g. `myapp.exe`).
    #[arg(long)]
    pub module: Option<String>,
    /// Skip PDB/export symbolization and emit raw `module+0xRVA` frames.
    #[arg(long)]
    pub raw_rva: bool,
    /// Maximum stack frames per sample.
    #[arg(long, default_value_t = 64)]
    pub max_depth: usize,
    /// Number of top self/inclusive functions to display.
    #[arg(long, default_value_t = 25)]
    pub top: usize,
    /// Additional symbol/binary search directories.
    #[arg(long)]
    pub sym_path: Vec<PathBuf>,
    /// Write flamegraph-compatible folded stacks to this path.
    #[arg(long)]
    pub folded: Option<PathBuf>,
    /// Emit structured JSON report.
    #[arg(long)]
    pub json: bool,
    /// Command to launch and sample (after `--`).
    #[arg(last = true)]
    pub command: Vec<String>,
}

pub fn run(args: ProfileArgs, out: &mut impl Write) -> Result<()> {
    let opts = ProfileOptions {
        pid: args.pid,
        command: args.command,
        duration_secs: args.duration,
        hz: args.hz,
        all_threads: args.all_threads,
        charge_module: args.module,
        raw_rva: args.raw_rva,
        max_depth: args.max_depth,
        top: args.top,
        sym_paths: args.sym_path,
        folded_out: args.folded,
    };
    let report = run_sampler(&opts)?;
    if args.json {
        writeln!(out, "{}", serde_json::to_string_pretty(&report)?)?;
    } else {
        write!(out, "{}", format_summary(&report))?;
    }
    Ok(())
}
