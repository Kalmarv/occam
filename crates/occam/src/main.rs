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
    /// Run a Vulkan application under zero-bloat GPU fault-guard mode (VK_EXT_device_fault + checkpoints + native Aftermath).
    FaultWatch {
        /// Output directory for fault_report.json, active faulting shader SPIR-V, and aftermath/*.nv-gpudmp.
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
        /// Require native NVIDIA Aftermath GPU crash-dump capture (default: auto-enable when GFSDK_Aftermath_Lib.x64.dll is detected).
        #[arg(long, conflicts_with = "no_aftermath")]
        aftermath: bool,
        /// Disable native Aftermath capture completely (zero Aftermath overhead).
        #[arg(long, conflicts_with = "aftermath")]
        no_aftermath: bool,
        /// Explicit path to GFSDK_Aftermath_Lib.x64.dll (implies --aftermath; auto-detected if omitted).
        #[arg(long, conflicts_with = "no_aftermath")]
        aftermath_dll: Option<PathBuf>,
        #[arg(last = true, required = true)]
        application: Vec<std::ffi::OsString>,
    },
    /// Print a GPU fault triage summary from a fault_report.json/oom_report.json/SQLite/directory,
    /// or natively decode an NVIDIA Aftermath `.nv-gpudmp` via `occam fault decode <dump.nv-gpudmp>`.
    #[command(args_conflicts_with_subcommands = true)]
    Fault {
        #[command(subcommand)]
        command: Option<FaultCommand>,
        /// Path to fault_report.json, oom_report.json, output directory, fault_snapshot.sqlite, or .nv-gpudmp file.
        report: Option<PathBuf>,
        /// Emit the full fault report as pretty-printed JSON instead of the concise summary.
        #[arg(long)]
        json: bool,
    },
    /// SPIR-V opcode census, VK_KHR_pipeline_executable_properties Register/Stack/LMEM/SMEM/SASS + compile ms, VK_EXT_memory_budget VRAM-jump scan, and SM120 SASS pattern audit.
    Spv {
        #[command(subcommand)]
        command: spv_cmd::SpvCommand,
    },
    /// Binary reverse engineering: persistent SQLite index (xrefs, strings, RTTI, constants, call graphs, struct access), annotations, and native Ghidra decompilation; plus PDB symbolization, PE inspection and AOB scans.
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
            aftermath,
            no_aftermath,
            aftermath_dll,
            application,
        } => vk_cmd::fault_watch(
            &out_dir,
            layer.as_deref(),
            sqlite,
            spirv_mem_mb,
            &vk_cmd::FaultWatchAftermath {
                require: aftermath,
                disable: no_aftermath,
                dll: aftermath_dll,
            },
            &application,
            &mut out,
        )?,
        Action::Fault {
            command:
                Some(FaultCommand::Decode {
                    dump,
                    spirv_dir,
                    aftermath_dll,
                    json: as_json,
                }),
            ..
        } => {
            let decoded = occam_fault::aftermath::decode_crash_dump_file(
                &dump,
                spirv_dir.as_deref(),
                aftermath_dll.as_deref(),
            )?;
            if as_json {
                writeln!(out, "{}", serde_json::to_string_pretty(&decoded)?)?;
            } else {
                write!(
                    out,
                    "{}",
                    occam_fault::aftermath::format_aftermath_summary(&decoded)
                )?;
            }
        }
        Action::Fault {
            command: None,
            report: Some(report),
            json: as_json,
        } => {
            let is_gpudmp = report
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("nv-gpudmp"));
            if is_gpudmp {
                let decoded = occam_fault::aftermath::decode_crash_dump_file(&report, None, None)?;
                if as_json {
                    writeln!(out, "{}", serde_json::to_string_pretty(&decoded)?)?;
                } else {
                    write!(
                        out,
                        "{}",
                        occam_fault::aftermath::format_aftermath_summary(&decoded)
                    )?;
                }
            } else {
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
        }
        Action::Fault {
            command: None,
            report: None,
            ..
        } => {
            anyhow::bail!("expected a fault report path or `occam fault decode <dump.nv-gpudmp>`");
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

#[derive(Subcommand)]
enum FaultCommand {
    /// Natively decode an NVIDIA Aftermath `.nv-gpudmp` crash dump (device state, page fault, active/faulted warps per GPC/TPC, shader hash + PC, checkpoints, SPIR-V context).
    Decode {
        /// Path to a `.nv-gpudmp` file (or directory containing one).
        dump: PathBuf,
        /// Optional directory containing SPIR-V `.spv` shaders (and/or `shader_index.jsonl` / `nvdbg/`) to resolve shader name, entry point, and SPIR-V context.
        #[arg(long)]
        spirv_dir: Option<PathBuf>,
        /// Optional explicit path to `GFSDK_Aftermath_Lib.x64.dll` (auto-detected if omitted).
        #[arg(long)]
        aftermath_dll: Option<PathBuf>,
        /// Emit the full decoded crash dump as pretty-printed JSON.
        #[arg(long)]
        json: bool,
    },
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Run `f` on a stack as large as the binary's (`build.rs` links 8 MiB for clap's deep
    /// command tree in debug builds; test threads get 2 MiB).
    fn on_cli_stack(f: impl FnOnce() + Send + 'static) {
        std::thread::Builder::new()
            .stack_size(8 << 20)
            .spawn(f)
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn cli_parses_bin_strings_flags() {
        on_cli_stack(cli_parses_bin_strings_flags_body);
    }

    fn cli_parses_bin_strings_flags_body() {
        let parse = |flags: &[&str]| {
            let args = ["occam", "bin", "strings", "app.exe", "text"];
            match Cli::try_parse_from(args.iter().chain(flags))
                .expect("parse bin strings")
                .command
            {
                Action::Bin {
                    command:
                        bin_cmd::BinCommand::Strings {
                            with_xrefs,
                            ignore_case,
                            ..
                        },
                } => (with_xrefs, ignore_case),
                _ => panic!("expected BinCommand::Strings"),
            }
        };
        assert_eq!(parse(&[]), (None, false));
        for flag in ["--refs", "--with-xrefs"] {
            assert_eq!(parse(&[flag]), (Some(5), false));
            assert_eq!(parse(&[flag, "9"]), (Some(9), false));
        }
        for flag in ["-i", "--ignore-case"] {
            assert_eq!(parse(&[flag, "--regex"]), (None, true));
        }
    }

    #[test]
    fn cli_parses_fault_decode_and_report_modes() {
        on_cli_stack(cli_parses_fault_decode_and_report_modes_body);
    }

    fn cli_parses_fault_decode_and_report_modes_body() {
        let parsed = Cli::try_parse_from([
            "occam",
            "fault",
            "decode",
            "crash.nv-gpudmp",
            "--spirv-dir",
            "spv_dir",
            "--json",
        ])
        .expect("parse fault decode");
        match parsed.command {
            Action::Fault {
                command:
                    Some(FaultCommand::Decode {
                        dump,
                        spirv_dir,
                        aftermath_dll,
                        json,
                    }),
                ..
            } => {
                assert_eq!(dump, PathBuf::from("crash.nv-gpudmp"));
                assert_eq!(spirv_dir, Some(PathBuf::from("spv_dir")));
                assert_eq!(aftermath_dll, None);
                assert!(json);
            }
            _ => panic!("expected FaultCommand::Decode"),
        }

        let report_parsed =
            Cli::try_parse_from(["occam", "fault", "occam-fault/fault_report.json", "--json"])
                .expect("parse fault report");
        match report_parsed.command {
            Action::Fault {
                command: None,
                report: Some(p),
                json,
            } => {
                assert_eq!(p, PathBuf::from("occam-fault/fault_report.json"));
                assert!(json);
            }
            _ => panic!("expected Fault report"),
        }

        let watch_parsed = Cli::try_parse_from([
            "occam",
            "fault-watch",
            "--aftermath",
            "--out",
            "out_dir",
            "--",
            "app.exe",
            "--arg",
        ])
        .expect("parse fault-watch");
        match watch_parsed.command {
            Action::FaultWatch {
                aftermath,
                no_aftermath,
                out,
                application,
                ..
            } => {
                assert!(aftermath);
                assert!(!no_aftermath);
                assert_eq!(out, PathBuf::from("out_dir"));
                assert_eq!(application.len(), 2);
            }
            _ => panic!("expected FaultWatch"),
        }
    }
}
