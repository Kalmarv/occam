//! `occam gpu` CLI subcommand.

use std::io::Write;

use anyhow::Result;
use clap::Args;
use occam_gpu::{format_summary, query_gpus};

#[derive(Args)]
pub struct GpuArgs {
    /// Emit full structured JSON.
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: GpuArgs, out: &mut impl Write) -> Result<()> {
    let rep = query_gpus()?;
    if args.json {
        writeln!(out, "{}", serde_json::to_string_pretty(&rep)?)?;
    } else {
        write!(out, "{}", format_summary(&rep))?;
    }
    Ok(())
}
