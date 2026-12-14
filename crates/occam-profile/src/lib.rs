//! Non-admin Windows CPU sampling profiler (`occam-profile`).
//!
//! Samples active threads via `QueryThreadCycleTime`, a brief `SuspendThread`, `GetThreadContext`
//! and `StackWalkEx`/`StackWalk64`, symbolizes via `occam-bin` (PDB + PE exports + `rustc-demangle`),
//! and aggregates folded stacks, self/inclusive top-N, `--module` frame charging, and `--raw-rva` mode.

#![allow(unsafe_op_in_unsafe_fn)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[cfg(windows)]
mod win;
#[cfg(windows)]
pub use win::{run_sampler, run_sampler_streaming, run_sampler_with_stop};

#[derive(Clone, Debug)]
pub struct ProfileOptions {
    pub pid: Option<u32>,
    pub command: Vec<String>,
    pub duration_secs: f64,
    pub hz: u32,
    pub all_threads: bool,
    pub charge_module: Option<String>,
    pub raw_rva: bool,
    pub max_depth: usize,
    pub top: usize,
    pub sym_paths: Vec<PathBuf>,
    pub folded_out: Option<PathBuf>,
}

impl Default for ProfileOptions {
    fn default() -> Self {
        Self {
            pid: None,
            command: Vec::new(),
            duration_secs: 5.0,
            hz: 200,
            all_threads: false,
            charge_module: None,
            raw_rva: false,
            max_depth: 64,
            top: 25,
            sym_paths: Vec::new(),
            folded_out: None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RankedFrame {
    pub symbol: String,
    pub samples: u64,
    pub pct: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProfileReport {
    pub pid: u32,
    pub duration_ms: f64,
    pub target_hz: u32,
    pub ticks: u64,
    pub total_samples: u64,
    pub skipped_idle_threads: u64,
    pub all_threads: bool,
    pub raw_rva: bool,
    pub charge_module: Option<String>,
    pub unique_stacks: usize,
    pub top_self: Vec<RankedFrame>,
    pub top_inclusive: Vec<RankedFrame>,
    pub folded: Vec<(String, u64)>,
}

/// A single resolved stack frame from leaf (index 0) toward root.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ResolvedFrame {
    pub module: Option<String>,
    pub label: String,
}

/// One timestamped CPU stack sample on raw Windows QPC time.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SampleRecord {
    pub ts_qpc: i64,
    pub tid: u32,
    pub frames: Vec<ResolvedFrame>,
}

/// Write raw QPC-timestamped CPU stack samples into a unified `occam-timeline` store as `instants`.
pub fn export_samples_to_timeline(
    pid: u32,
    samples: &[SampleRecord],
    writer: &mut occam_timeline::TimelineWriter<'_>,
) -> anyhow::Result<u64> {
    let mut written = 0u64;
    for sample in samples {
        if sample.frames.is_empty() {
            continue;
        }
        let leaf = &sample.frames[0].label;
        let folded = sample
            .frames
            .iter()
            .rev()
            .map(|f| f.label.replace(';', "_"))
            .collect::<Vec<_>>()
            .join(";");
        let frame_labels: Vec<&str> = sample.frames.iter().map(|f| f.label.as_str()).collect();
        let args = serde_json::json!({
            "folded": folded,
            "frames": frame_labels,
            "module": sample.frames[0].module,
        });
        writer.insert_instant(&occam_timeline::InstantEvent {
            producer: "cpu_profile",
            category: "cpu_sample",
            name: leaf,
            pid: Some(pid),
            tid: Some(sample.tid),
            ts_qpc: sample.ts_qpc,
            args: Some(&args),
        })?;
        written += 1;
    }
    Ok(written)
}

/// Pure aggregation function (also unit-tested cross-platform).
pub fn aggregate_samples(
    pid: u32,
    duration_ms: f64,
    opts: &ProfileOptions,
    ticks: u64,
    skipped_idle_threads: u64,
    raw_stacks: &[Vec<ResolvedFrame>],
) -> ProfileReport {
    let total_samples = raw_stacks.len() as u64;
    let charge_lower = opts.charge_module.as_ref().map(|s| s.to_ascii_lowercase());

    let mut self_counts: HashMap<String, u64> = HashMap::new();
    let mut incl_counts: HashMap<String, u64> = HashMap::new();
    let mut folded_counts: BTreeMap<String, u64> = BTreeMap::new();

    for stack in raw_stacks {
        if stack.is_empty() {
            continue;
        }

        // Charge self sample: either leaf frame, or innermost frame matching `--module`.
        let self_frame = if let Some(ref target_mod) = charge_lower {
            stack
                .iter()
                .find(|f| {
                    f.module
                        .as_deref()
                        .is_some_and(|m| m.to_ascii_lowercase().contains(target_mod))
                })
                .unwrap_or(&stack[0])
        } else {
            &stack[0]
        };
        *self_counts.entry(self_frame.label.clone()).or_insert(0) += 1;

        // Inclusive count (deduplicated per stack for recursion safety).
        let mut seen = HashSet::with_capacity(stack.len());
        for frame in stack {
            if seen.insert(frame.label.as_str()) {
                *incl_counts.entry(frame.label.clone()).or_insert(0) += 1;
            }
        }

        // Folded format is root;...;leaf.
        let folded_key = stack
            .iter()
            .rev()
            .map(|f| f.label.replace(';', "_"))
            .collect::<Vec<_>>()
            .join(";");
        *folded_counts.entry(folded_key).or_insert(0) += 1;
    }

    let rank = |counts: HashMap<String, u64>| -> Vec<RankedFrame> {
        let mut v: Vec<(String, u64)> = counts.into_iter().collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        v.truncate(opts.top);
        v.into_iter()
            .map(|(symbol, samples)| RankedFrame {
                symbol,
                samples,
                pct: if total_samples > 0 {
                    (samples as f64 * 100.0) / (total_samples as f64)
                } else {
                    0.0
                },
            })
            .collect()
    };

    let mut folded: Vec<(String, u64)> = folded_counts.into_iter().collect();
    folded.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    ProfileReport {
        pid,
        duration_ms: (duration_ms * 100.0).round() / 100.0,
        target_hz: opts.hz,
        ticks,
        total_samples,
        skipped_idle_threads,
        all_threads: opts.all_threads,
        raw_rva: opts.raw_rva,
        charge_module: opts.charge_module.clone(),
        unique_stacks: folded.len(),
        top_self: rank(self_counts),
        top_inclusive: rank(incl_counts),
        folded,
    }
}

pub fn write_folded(path: &Path, folded: &[(String, u64)]) -> anyhow::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let mut out = String::new();
    for (stack, count) in folded {
        use std::fmt::Write;
        let _ = writeln!(&mut out, "{stack} {count}");
    }
    std::fs::write(path, out)?;
    Ok(())
}

pub fn format_summary(report: &ProfileReport) -> String {
    let mut s = String::new();
    use std::fmt::Write;
    let _ = writeln!(
        &mut s,
        "OCCAM PROFILE | pid={} | duration={:.1}ms | hz={} | ticks={} | samples={} (unique_stacks={}, idle_skipped={})",
        report.pid,
        report.duration_ms,
        report.target_hz,
        report.ticks,
        report.total_samples,
        report.unique_stacks,
        report.skipped_idle_threads
    );
    if let Some(ref m) = report.charge_module {
        let _ = writeln!(&mut s, "CHARGE MODULE: {m}");
    }
    let _ = writeln!(&mut s, "\nTOP SELF:");
    for row in &report.top_self {
        let _ = writeln!(
            &mut s,
            "  {:6.2}%  {:6}  {}",
            row.pct, row.samples, row.symbol
        );
    }
    let _ = writeln!(&mut s, "\nTOP INCLUSIVE:");
    for row in &report.top_inclusive {
        let _ = writeln!(
            &mut s,
            "  {:6.2}%  {:6}  {}",
            row.pct, row.samples, row.symbol
        );
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_charging_attributes_wait_frames_to_target_module() {
        let stacks = vec![
            vec![
                ResolvedFrame {
                    module: Some("ntdll.dll".into()),
                    label: "ntdll.dll!NtWaitForSingleObject".into(),
                },
                ResolvedFrame {
                    module: Some("app.exe".into()),
                    label: "app.exe!render_frame".into(),
                },
                ResolvedFrame {
                    module: Some("app.exe".into()),
                    label: "app.exe!main".into(),
                },
            ],
            vec![
                ResolvedFrame {
                    module: Some("app.exe".into()),
                    label: "app.exe!hot_loop".into(),
                },
                ResolvedFrame {
                    module: Some("app.exe".into()),
                    label: "app.exe!main".into(),
                },
            ],
        ];

        let opts = ProfileOptions {
            charge_module: Some("app.exe".into()),
            top: 10,
            ..Default::default()
        };
        let rep = aggregate_samples(1234, 100.0, &opts, 10, 0, &stacks);
        assert_eq!(rep.total_samples, 2);
        let self_names: Vec<&str> = rep.top_self.iter().map(|r| r.symbol.as_str()).collect();
        assert!(self_names.contains(&"app.exe!render_frame"));
        assert!(self_names.contains(&"app.exe!hot_loop"));
        assert!(!self_names.contains(&"ntdll.dll!NtWaitForSingleObject"));
        assert_eq!(rep.top_inclusive[0].symbol, "app.exe!main");
        assert_eq!(rep.top_inclusive[0].samples, 2);
    }

    #[test]
    fn exports_qpc_profile_samples_to_timeline() {
        let dir = std::env::temp_dir().join(format!("occam_prof_tl_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let db_path = dir.join("prof.sqlite");
        let t0 = occam_timeline::qpc_now();
        let samples = vec![SampleRecord {
            ts_qpc: t0,
            tid: 77,
            frames: vec![
                ResolvedFrame {
                    module: Some("app.exe".into()),
                    label: "app.exe!hot_loop".into(),
                },
                ResolvedFrame {
                    module: Some("app.exe".into()),
                    label: "app.exe!main".into(),
                },
            ],
        }];
        let mut store = occam_timeline::TimelineStore::create(&db_path).unwrap();
        {
            let mut w = store.writer().unwrap();
            let n = export_samples_to_timeline(1234, &samples, &mut w).unwrap();
            assert_eq!(n, 1);
            w.commit().unwrap();
        }
        let page = store
            .query_bounded(
                "SELECT producer, category, name, pid, tid, ts_qpc FROM instants",
                10,
                0,
            )
            .unwrap();
        assert_eq!(page.returned, 1);
        assert_eq!(page.rows[0][0], serde_json::json!("cpu_profile"));
        assert_eq!(page.rows[0][2], serde_json::json!("app.exe!hot_loop"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
