//! `occam dump` / `occam crash` CLI subcommands (`inspect`, `snapshot`, `stacks`, `catch`).

use std::io::Write;
use std::path::PathBuf;

use anyhow::Result;
use clap::Subcommand;
use occam_dump::{InspectOptions, inspect_minidump};

#[derive(Subcommand)]
pub enum DumpCommand {
    /// Inspect a Windows `.dmp` minidump (exception, registers, symbolized thread stacks, modules, handles).
    Inspect {
        /// Path to the `.dmp` file.
        dump: PathBuf,
        /// Additional symbol/binary search directories (repeatable).
        #[arg(long)]
        sym_path: Vec<PathBuf>,
        /// Maximum stack frames per thread.
        #[arg(long, default_value_t = 48)]
        max_frames: usize,
        /// Resolve PDB `file:line` info for frames.
        #[arg(long)]
        lines: bool,
        /// Include module list in text output.
        #[arg(long)]
        modules: bool,
        /// Include handle list in text output.
        #[arg(long)]
        handles: bool,
        /// Emit full structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Out-of-process bounded diagnostic minidump snapshot (`MiniDumpWriteDump(0x21004)`, zero debugger attach).
    Snapshot {
        /// Target PID.
        pid: u32,
        /// Destination `.dmp` path (written atomically via `.part` + MDMP validation).
        #[arg(long, short)]
        out: PathBuf,
        /// Minimum required free disk space in MiB before writing (default 512).
        #[arg(long, default_value_t = 512)]
        min_free_mib: u64,
        /// Emit receipt as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Capture live `~*k` symbolized stacks for all threads of a running/hung PID without attaching a debugger.
    Stacks {
        /// Target PID.
        pid: u32,
        /// Additional symbol/binary search directories (repeatable).
        #[arg(long)]
        sym_path: Vec<PathBuf>,
        /// Maximum stack frames per thread.
        #[arg(long, default_value_t = 48)]
        max_frames: usize,
        /// Resolve PDB `file:line` info.
        #[arg(long)]
        lines: bool,
        /// A PE image mapped without the loader (manual mapping, `RtlAddFunctionTable`), as
        /// `PATH@BASE` (repeatable): unwound with the file's `.pdata` and unwind info (even if
        /// the mapper wiped them in memory) and named like a module.
        #[arg(long, value_name = "PATH@BASE", value_parser = parse_extra_pe)]
        extra_pe: Vec<occam_dump::ExtraImage>,
        /// Emit full structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Second-chance AV/exception catcher (passes all first-chance exceptions back to app).
    Catch {
        /// Attach to an existing PID instead of launching a command.
        #[arg(long)]
        pid: Option<u32>,
        /// Optional `.dmp` output path written on second-chance crash.
        #[arg(long)]
        dump: Option<PathBuf>,
        /// Additional symbol/binary search directories.
        #[arg(long)]
        sym_path: Vec<PathBuf>,
        /// A PE image mapped without the loader, as `PATH@BASE` (repeatable): the crashing
        /// stack is unwound through it with the file's `.pdata`, as in `dump stacks`.
        #[arg(long, value_name = "PATH@BASE", value_parser = parse_extra_pe)]
        extra_pe: Vec<occam_dump::ExtraImage>,
        /// Emit structured JSON report.
        #[arg(long)]
        json: bool,
        /// Command and arguments to launch under the catcher (after `--`).
        #[arg(last = true)]
        command: Vec<String>,
    },
}

pub fn run(cmd: DumpCommand, out: &mut impl Write) -> Result<()> {
    match cmd {
        DumpCommand::Inspect {
            dump,
            sym_path,
            max_frames,
            lines,
            modules,
            handles,
            json,
        } => {
            let rep = inspect_minidump(
                &dump,
                &InspectOptions {
                    sym_paths: sym_path,
                    max_frames,
                    with_lines: lines,
                },
            )?;
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&rep)?)?;
            } else {
                writeln!(
                    out,
                    "OCCAM DUMP | {} | {}B | os={} cpu={} | threads={} modules={} handles={}",
                    rep.path,
                    rep.file_bytes,
                    rep.os.as_deref().unwrap_or("?"),
                    rep.cpu.as_deref().unwrap_or("?"),
                    rep.thread_count,
                    rep.module_count,
                    rep.handle_count
                )?;
                if let Some(ref e) = rep.exception {
                    writeln!(
                        out,
                        "EXCEPTION: tid={} {} ({}) @ {} ({})",
                        e.thread_id,
                        e.code_name,
                        e.code_hex,
                        e.address_hex,
                        e.address_symbol.as_deref().unwrap_or("?")
                    )?;
                    if let (Some(kind), Some(va)) = (&e.access_kind, e.fault_va) {
                        writeln!(out, "  access={kind} fault_va=0x{va:016x}")?;
                    }
                    if let Some(ref r) = e.registers {
                        writeln!(
                            out,
                            "  RIP=0x{:016x} RSP=0x{:016x} RBP=0x{:016x} RAX=0x{:016x} RBX=0x{:016x} RCX=0x{:016x} RDX=0x{:016x}",
                            r.rip, r.rsp, r.rbp, r.rax, r.rbx, r.rcx, r.rdx
                        )?;
                    }
                }
                for t in &rep.threads {
                    let marker = if t.is_crashing_thread {
                        " [CRASHING]"
                    } else {
                        ""
                    };
                    writeln!(
                        out,
                        "\nTHREAD {}{marker} ({} frames):",
                        t.tid,
                        t.frames.len()
                    )?;
                    for (i, f) in t.frames.iter().enumerate() {
                        writeln!(out, "  #{i:02} {}", f.formatted)?;
                    }
                }
                if modules {
                    writeln!(out, "\nMODULES ({}):", rep.modules.len())?;
                    for m in &rep.modules {
                        writeln!(
                            out,
                            "  0x{:016x}..0x{:016x}  {}  ({})",
                            m.base, m.end, m.name, m.path
                        )?;
                    }
                }
                if handles {
                    writeln!(out, "\nHANDLES ({}):", rep.handles.len())?;
                    for h in rep.handles.iter().take(200) {
                        writeln!(
                            out,
                            "  0x{:06x}  {:<16} {}",
                            h.handle, h.type_name, h.object_name
                        )?;
                    }
                }
            }
        }
        DumpCommand::Snapshot {
            pid,
            out: dump_out,
            min_free_mib,
            json,
        } => {
            let mut opts = occam_dump::SnapshotOptions::new(pid, dump_out);
            opts.min_free_bytes = min_free_mib * 1024 * 1024;
            let receipt = occam_dump::snapshot_process(&opts)?;
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&receipt)?)?;
            } else {
                writeln!(
                    out,
                    "SNAPSHOT OK | pid={} | {} ({} bytes in {:.1}ms, debugger_attached=false)",
                    receipt.pid, receipt.output_path, receipt.bytes_written, receipt.elapsed_ms
                )?;
            }
        }
        DumpCommand::Stacks {
            pid,
            sym_path,
            max_frames,
            lines,
            extra_pe,
            json,
        } => {
            let rep = occam_dump::capture_live_stacks(pid, sym_path, max_frames, lines, &extra_pe)?;
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&rep)?)?;
            } else {
                writeln!(
                    out,
                    "LIVE STACKS | pid={} | threads={} modules={}",
                    rep.pid, rep.thread_count, rep.module_count
                )?;
                for t in &rep.threads {
                    writeln!(out, "\nTHREAD {} ({} frames):", t.tid, t.frames.len())?;
                    for (i, f) in t.frames.iter().enumerate() {
                        writeln!(out, "  #{i:02} {}", f.formatted)?;
                    }
                }
            }
        }
        DumpCommand::Catch {
            pid,
            dump,
            sym_path,
            extra_pe,
            json,
            command,
        } => {
            let rep = occam_dump::catch_crash(&occam_dump::CatchOptions {
                command,
                pid,
                dump_out: dump,
                sym_paths: sym_path,
                max_frames: 64,
                with_lines: false,
                extra: extra_pe,
            })?;
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&rep)?)?;
            } else if rep.caught_crash {
                writeln!(
                    out,
                    "CRASH CAUGHT | pid={} tid={} {} ({}) @ 0x{:016x} (1st-chance passed={})",
                    rep.pid,
                    rep.faulting_tid.unwrap_or(0),
                    rep.exception_name.as_deref().unwrap_or("?"),
                    rep.exception_code_hex.as_deref().unwrap_or("?"),
                    rep.exception_address.unwrap_or(0),
                    rep.first_chance_exceptions_passed
                )?;
                if let (Some(kind), Some(va)) = (&rep.access_kind, rep.fault_va) {
                    writeln!(out, "  access={kind} fault_va=0x{va:016x}")?;
                }
                for (i, f) in rep.faulting_stack.iter().enumerate() {
                    writeln!(out, "  #{i:02} {}", f.formatted)?;
                }
                if let Some(ref p) = rep.dump_path {
                    writeln!(out, "DUMP: {p}")?;
                }
            } else {
                writeln!(
                    out,
                    "EXITED CLEANLY | pid={} exit_code={:?} (1st-chance passed={})",
                    rep.pid, rep.exit_code, rep.first_chance_exceptions_passed
                )?;
            }
        }
    }
    Ok(())
}

/// `PATH@BASE` for `--extra-pe` (the base in hex with `0x`, or decimal).
fn parse_extra_pe(s: &str) -> Result<occam_dump::ExtraImage, String> {
    let (path, base) = s
        .rsplit_once('@')
        .ok_or_else(|| format!("expected PATH@BASE, got {s:?}"))?;
    let base = occam_bin::parse_hex_or_dec_u64(base).map_err(|e| e.to_string())?;
    Ok(occam_dump::ExtraImage {
        path: PathBuf::from(path),
        base,
    })
}
