//! `occam nsys` CLI subcommand.

use std::io::Write;
use std::path::PathBuf;

use anyhow::Result;
use clap::Args;
use occam_nsys::{format_summary, summarize_sqlite};

#[derive(Args)]
pub struct NsysArgs {
    /// Path to an `nsys export --type sqlite` `.sqlite` file.
    pub sqlite: PathBuf,
    /// Maximum rows for top kernels/dispatches/API tables.
    #[arg(long, default_value_t = 20)]
    pub top: usize,
    /// Emit full structured JSON.
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: NsysArgs, out: &mut impl Write) -> Result<()> {
    let rep = summarize_sqlite(&args.sqlite, args.top)?;
    if args.json {
        writeln!(out, "{}", serde_json::to_string_pretty(&rep)?)?;
    } else {
        write!(out, "{}", format_summary(&rep))?;
    }
    Ok(())
}
