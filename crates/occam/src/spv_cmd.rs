//! `occam spv`: SPIR-V opcode census, `VK_KHR_pipeline_executable_properties` stats/SASS,
//! SM120 SASS pattern audit, and `VK_EXT_memory_budget` VRAM-jump scanning.

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use occam_spv::{
    census::{self, SpirvCensus},
    gpu::{
        StatsOptions, VramScanOptions, VulkanShaderProfiler, collect_shader_files,
        format_stats_text, format_vram_scan_text,
    },
    sass::{self, AuditOptions},
};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};

#[derive(Subcommand)]
pub enum SpvCommand {
    /// Pure-CPU SPIR-V opcode census, capabilities, bindings, and register/LMEM/SMEM risk indicators.
    Census(CensusArgs),
    /// Compile SPIR-V on the GPU with VK_KHR_pipeline_executable_properties (Register/Stack/LMEM/SMEM/SASS + compile ms).
    Stats(StatsCmdArgs),
    /// Scan .spv or shader binaries with VK_EXT_memory_budget to measure per-shader VRAM and host-heap jumps.
    VramScan(VramScanCmdArgs),
    /// Audit SM120/SM120a SASS text (cuobjdump -sass, nvdisasm, or `stats --out-sass` files) for the 29 SASS King patterns: spills, scoreboard groups, MUFU slowpaths, uniform transfers, constant pressure, tensor-core chains, and more.
    SassAudit(SassAuditArgs),
}

#[derive(Args)]
pub struct SassAuditArgs {
    /// SASS text files, directories (`*.sass`, `*.txt`), or `-` for stdin.
    #[arg(required = true)]
    inputs: Vec<PathBuf>,
    /// Only run these pattern ids (comma-separated, 1-29).
    #[arg(long, value_delimiter = ',', value_parser = clap::value_parser!(u8).range(1..=29))]
    only: Vec<u8>,
    /// Evidence instructions kept per finding.
    #[arg(long, default_value_t = 3)]
    evidence: usize,
    /// Only report findings that signal a static runtime cost (spills, slowpath calls, ...).
    #[arg(long)]
    cost_only: bool,
    /// Emit structured JSON (`occam.spv.sass-audit`).
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
pub struct CensusArgs {
    /// One or more `.spv` files or directories containing `.spv` files.
    #[arg(required = true)]
    inputs: Vec<PathBuf>,
    /// Number of top opcodes to display per shader in text mode.
    #[arg(long, default_value_t = 12)]
    top: usize,
    /// Emit structured JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
pub struct StatsCmdArgs {
    /// One or more `.spv` files or directories containing `.spv` files.
    #[arg(required = true)]
    inputs: Vec<PathBuf>,
    /// Override entry point name (defaults to first OpEntryPoint in SPIR-V).
    #[arg(long)]
    entry: Option<String>,
    /// Override stage (`auto`, `compute`, `vertex`, `fragment`, `geometry`, `task`, `mesh`).
    #[arg(long, default_value = "auto")]
    stage: String,
    /// Print full SASS / internal representation text in output.
    #[arg(long)]
    sass: bool,
    /// Write extracted SASS / internal representations to this directory.
    #[arg(long)]
    out_sass: Option<PathBuf>,
    /// Run the SM120 SASS pattern audit (as `spv sass-audit`) on SASS text the driver returns.
    #[arg(long)]
    audit: bool,
    /// Emit structured JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
pub struct VramScanCmdArgs {
    /// One or more `.spv` / shader binary files or directories.
    #[arg(required = true)]
    inputs: Vec<PathBuf>,
    /// Use `VK_EXT_shader_object` (`vkCreateShadersEXT`) instead of pipeline creation.
    #[arg(long)]
    shader_object: bool,
    /// Keep compiled shaders/pipelines alive across the scan to measure cumulative VRAM growth.
    #[arg(long)]
    keep_live: bool,
    /// Number of top VRAM-jump shaders to display in text mode.
    #[arg(long, default_value_t = 25)]
    top: usize,
    /// Emit structured JSON.
    #[arg(long)]
    json: bool,
}

pub fn run(cmd: SpvCommand, out: &mut impl Write) -> Result<()> {
    match cmd {
        SpvCommand::Census(args) => {
            let files = collect_shader_files(&args.inputs)?;
            if files.is_empty() {
                bail!("no shader files found in supplied inputs");
            }
            let mut results: Vec<SpirvCensus> = Vec::with_capacity(files.len());
            for f in &files {
                let bytes = fs::read(f).with_context(|| format!("read {}", f.display()))?;
                let c = census::analyze_bytes(&bytes, Some(f.display().to_string()))?;
                results.push(c);
            }
            if args.json {
                let v = serde_json::json!({
                    "schema": "occam.spv.census",
                    "schema_version": 1,
                    "shaders": results,
                });
                writeln!(out, "{}", serde_json::to_string_pretty(&v)?)?;
            } else {
                for c in &results {
                    write!(out, "{}", census::format_census_text(c, args.top))?;
                }
            }
            Ok(())
        }
        SpvCommand::Stats(args) => {
            let files = collect_shader_files(&args.inputs)?;
            if files.is_empty() {
                bail!("no shader files found in supplied inputs");
            }
            let profiler = VulkanShaderProfiler::new(true)?;
            let opts = StatsOptions {
                entry_override: args.entry,
                stage_override: Some(args.stage),
                include_sass_text: args.sass || args.json,
                out_sass_dir: args.out_sass,
                sass_audit: args.audit.then(AuditOptions::default),
            };
            let mut reports = Vec::with_capacity(files.len());
            for f in &files {
                let bytes = fs::read(f).with_context(|| format!("read {}", f.display()))?;
                let rep =
                    profiler.inspect_spirv_bytes(&bytes, Some(f.display().to_string()), &opts)?;
                reports.push(rep);
            }
            if args.json {
                writeln!(out, "{}", serde_json::to_string_pretty(&reports)?)?;
            } else {
                for r in &reports {
                    write!(out, "{}", format_stats_text(r, args.sass, args.audit))?;
                }
            }
            Ok(())
        }
        SpvCommand::VramScan(args) => {
            let files = collect_shader_files(&args.inputs)?;
            if files.is_empty() {
                bail!("no shader files found in supplied inputs");
            }
            let profiler = VulkanShaderProfiler::new(false)?;
            let report = profiler.scan_vram(
                &files,
                &VramScanOptions {
                    use_shader_object: args.shader_object,
                    keep_live: args.keep_live,
                },
            )?;
            if args.json {
                writeln!(out, "{}", serde_json::to_string_pretty(&report)?)?;
            } else {
                write!(out, "{}", format_vram_scan_text(&report, args.top))?;
            }
            Ok(())
        }
        SpvCommand::SassAudit(args) => {
            let opts = AuditOptions {
                evidence: args.evidence,
                only: args.only,
                cost_only: args.cost_only,
            };
            let mut audits = Vec::new();
            for input in collect_sass_inputs(&args.inputs)? {
                let (label, text) = if input.as_os_str() == "-" {
                    let mut t = String::new();
                    std::io::stdin()
                        .read_to_string(&mut t)
                        .context("read SASS from stdin")?;
                    ("<stdin>".to_string(), t)
                } else {
                    let bytes =
                        fs::read(&input).with_context(|| format!("read {}", input.display()))?;
                    (
                        input.display().to_string(),
                        String::from_utf8_lossy(&bytes).into_owned(),
                    )
                };
                audits.push(sass::audit_text(&text, &label, &opts));
            }
            if args.json {
                writeln!(
                    out,
                    "{}",
                    serde_json::to_string_pretty(&sass::audit_json(&audits))?
                )?;
            } else {
                for a in &audits {
                    write!(out, "{}", sass::format_audit_text(a))?;
                }
            }
            Ok(())
        }
    }
}

/// Files as given; directories contribute `*.sass` and `*.txt` (recursively); `-` is stdin.
fn collect_sass_inputs(inputs: &[PathBuf]) -> Result<Vec<PathBuf>> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
        let mut entries: Vec<PathBuf> = fs::read_dir(dir)
            .with_context(|| format!("read dir {}", dir.display()))?
            .map(|e| e.map(|e| e.path()))
            .collect::<std::io::Result<_>>()?;
        entries.sort();
        for p in entries {
            if p.is_dir() {
                walk(&p, out)?;
            } else if p
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("sass") || e.eq_ignore_ascii_case("txt"))
            {
                out.push(p);
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    for p in inputs {
        if p.as_os_str() == "-" || p.is_file() {
            out.push(p.clone());
        } else if p.is_dir() {
            walk(p, &mut out)?;
        } else {
            bail!("path does not exist: {}", p.display());
        }
    }
    if out.is_empty() {
        bail!("no SASS files (*.sass, *.txt) found in supplied inputs");
    }
    Ok(out)
}
