//! Export `occam-pmu` (NVML, Windows OS process telemetry, and CUPTI PMU) data
//! into the unified raw-QPC `occam-timeline` SQLite store.

use anyhow::Result;
use occam_timeline::{CounterEvent, InstantEvent, SliceEvent, TimelineWriter};
use serde_json::json;

use crate::cupti_pm::{CuptiPmReport, PmuSampleRow};
use crate::diagnose::DiagnoseVerdict;
use crate::nvml_watch::{NvmlSample, NvmlWatchReport};

/// Export a single NVML + Windows OS process sample into `writer` (for incremental WAL streaming).
/// Returns `(nvml_events_written, proc_events_written)`.
pub fn export_nvml_sample_to_timeline(
    s: &NvmlSample,
    pid: Option<u32>,
    writer: &mut TimelineWriter<'_>,
) -> Result<(u64, u64)> {
    let mut nvml_written = 0u64;
    let mut proc_written = 0u64;

    let mut push_nvml = |w: &mut TimelineWriter<'_>,
                         ts_qpc: i64,
                         name: &str,
                         val: Option<f64>,
                         unit: &str|
     -> Result<()> {
        if let Some(v) = val
            && v.is_finite()
        {
            w.insert_counter(&CounterEvent {
                producer: "pmu_nvml",
                name,
                pid,
                tid: None,
                ts_qpc,
                value: v,
                unit: Some(unit),
                args: None,
            })?;
            nvml_written += 1;
        }
        Ok(())
    };

    let ts = s.ts_qpc;
    push_nvml(
        writer,
        ts,
        "gpu.sm_util_pct",
        s.sm_util_pct.map(f64::from),
        "%",
    )?;
    push_nvml(
        writer,
        ts,
        "gpu.mem_util_pct",
        s.mem_util_pct.map(f64::from),
        "%",
    )?;
    push_nvml(writer, ts, "gpu.pcie_rx_gb_s", s.pcie_rx_gb_s, "GB/s")?;
    push_nvml(writer, ts, "gpu.pcie_tx_gb_s", s.pcie_tx_gb_s, "GB/s")?;
    push_nvml(
        writer,
        ts,
        "gpu.clock_gr_mhz",
        s.graphics_clock_mhz.map(f64::from),
        "MHz",
    )?;
    push_nvml(
        writer,
        ts,
        "gpu.clock_mem_mhz",
        s.memory_clock_mhz.map(f64::from),
        "MHz",
    )?;
    push_nvml(writer, ts, "gpu.power_w", s.power_watts, "W")?;
    push_nvml(
        writer,
        ts,
        "gpu.temp_c",
        s.temperature_c.map(f64::from),
        "C",
    )?;
    push_nvml(writer, ts, "gpu.vram_used_mib", s.vram_used_mib, "MiB")?;
    push_nvml(writer, ts, "gpu.bar1_used_mib", s.bar1_used_mib, "MiB")?;
    push_nvml(
        writer,
        ts,
        "gpu.shared_ddr5_mib",
        s.dxgi_non_local_used_mib,
        "MiB",
    )?;
    push_nvml(writer, ts, "gpu.pid_vram_mib", s.pid_vram_mib, "MiB")?;
    push_nvml(
        writer,
        ts,
        "gpu.pid_non_local_mib",
        s.pid_non_local_mib,
        "MiB",
    )?;

    if let Some(ref p) = s.proc {
        let pts = if p.ts_qpc != 0 { p.ts_qpc } else { ts };
        let mut push_proc = |name: &str, val: Option<f64>, unit: &str| -> Result<()> {
            if let Some(v) = val
                && v.is_finite()
            {
                writer.insert_counter(&CounterEvent {
                    producer: "proc_os",
                    name,
                    pid,
                    tid: None,
                    ts_qpc: pts,
                    value: v,
                    unit: Some(unit),
                    args: None,
                })?;
                proc_written += 1;
            }
            Ok(())
        };
        push_proc(
            "proc.page_faults_per_sec",
            p.page_faults_per_sec,
            "faults/s",
        )?;
        push_proc("proc.kernel_cpu_pct", p.kernel_cpu_pct, "%")?;
        push_proc("proc.user_cpu_pct", p.user_cpu_pct, "%")?;
        push_proc("proc.total_cpu_pct", p.total_cpu_pct, "%")?;
        push_proc("proc.kernel_share_pct", p.kernel_share_pct, "%")?;
        push_proc("proc.working_set_mib", p.working_set_mib, "MiB")?;
        push_proc("proc.private_commit_mib", p.private_commit_mib, "MiB")?;
        push_proc("proc.io_read_mb_s", p.io_read_mb_s, "MB/s")?;
        push_proc("proc.io_write_mb_s", p.io_write_mb_s, "MB/s")?;
    }

    Ok((nvml_written, proc_written))
}

/// Export NVML GPU telemetry counters (`producer = "pmu_nvml"`) and Windows OS process
/// telemetry counters (`producer = "proc_os"`) into `writer`.
/// Returns `(nvml_events_written, proc_events_written)`.
pub fn export_nvml_and_proc_to_timeline(
    nvml: &NvmlWatchReport,
    pid: Option<u32>,
    writer: &mut TimelineWriter<'_>,
) -> Result<(u64, u64)> {
    let mut nvml_written = 0u64;
    let mut proc_written = 0u64;
    for s in &nvml.samples {
        let (n, p) = export_nvml_sample_to_timeline(s, pid, writer)?;
        nvml_written += n;
        proc_written += p;
    }
    Ok((nvml_written, proc_written))
}

/// Export calibrated CUPTI hardware PMU counter rows (`producer = "pmu_cupti"`) into `writer`.
pub fn export_cupti_rows_to_timeline(
    rows: &[PmuSampleRow],
    pid: Option<u32>,
    writer: &mut TimelineWriter<'_>,
) -> Result<u64> {
    let mut written = 0u64;
    for row in rows {
        let ts = if row.end_qpc != 0 {
            row.end_qpc
        } else {
            row.start_qpc
        };
        let dur_qpc = row.end_qpc.saturating_sub(row.start_qpc).max(0);
        if dur_qpc > 0
            && row
                .values
                .contains_key("gr__cycles_active.avg.pct_of_peak_sustained_elapsed")
        {
            let gr = row.values["gr__cycles_active.avg.pct_of_peak_sustained_elapsed"];
            let args = json!({"gr_active_pct": gr});
            writer.insert_slice(&SliceEvent {
                producer: "pmu_cupti",
                category: "pmu_window",
                name: "cupti_sample",
                pid,
                tid: None,
                track: Some("gpu/cupti"),
                ts_qpc: row.start_qpc,
                dur_qpc,
                args: Some(&args),
            })?;
            written += 1;
        }
        for (metric, &val) in &row.values {
            if !val.is_finite() {
                continue;
            }
            let unit = if metric.contains("pct") {
                Some("%")
            } else if metric.contains("per_second") {
                Some("/s")
            } else {
                None
            };
            writer.insert_counter(&CounterEvent {
                producer: "pmu_cupti",
                name: metric,
                pid,
                tid: None,
                ts_qpc: ts,
                value: val,
                unit,
                args: None,
            })?;
            written += 1;
        }
    }
    Ok(written)
}

/// Export all calibrated CUPTI rows from a `CuptiPmReport` into `writer`.
pub fn export_cupti_to_timeline(
    cupti: &CuptiPmReport,
    pid: Option<u32>,
    writer: &mut TimelineWriter<'_>,
) -> Result<u64> {
    export_cupti_rows_to_timeline(&cupti.samples, pid, writer)
}

/// Record the bottleneck verdict as a summary instant at `ts_qpc`.
pub fn export_verdict_to_timeline(
    verdict: &DiagnoseVerdict,
    pid: Option<u32>,
    ts_qpc: i64,
    writer: &mut TimelineWriter<'_>,
) -> Result<u64> {
    let args = json!({
        "primary": verdict.primary,
        "primary_label": verdict.primary_label,
        "secondary": verdict.secondary,
        "headline": verdict.headline,
        "warnings": verdict.warnings,
        "evidence": verdict.evidence,
    });
    writer.insert_instant(&InstantEvent {
        producer: "pmu_diagnose",
        category: "verdict",
        name: &verdict.primary_label,
        pid,
        tid: None,
        ts_qpc,
        args: Some(&args),
    })?;
    Ok(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nvml_watch::{NvmlSample, NvmlWatchReport};
    use crate::proc_watch::ProcSample;
    use occam_timeline::{TimelineStore, qpc_now};

    #[test]
    fn exports_nvml_and_proc_counters_on_raw_qpc() {
        let dir = std::env::temp_dir().join(format!("occam_pmu_tl_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let db_path = dir.join("pmu.sqlite");
        let t0 = qpc_now();
        let rep = NvmlWatchReport {
            nvml_available: true,
            device_name: "RTX 5070 Ti".into(),
            duration_ms: 20.0,
            sample_interval_ms: 20,
            sample_count: 1,
            samples: vec![NvmlSample {
                ts_qpc: t0,
                elapsed_ms: 0.0,
                sm_util_pct: Some(85),
                mem_util_pct: Some(60),
                pcie_rx_gb_s: Some(12.5),
                pcie_tx_gb_s: Some(1.2),
                pcie_rx_pct_link: Some(40.0),
                pcie_tx_pct_link: Some(4.0),
                graphics_clock_mhz: Some(2850),
                sm_clock_mhz: Some(2850),
                memory_clock_mhz: Some(14001),
                power_watts: Some(180.0),
                temperature_c: Some(55),
                throttle_mask: Some(0),
                vram_used_mib: Some(4096.0),
                vram_budget_mib: Some(15000.0),
                bar1_used_mib: Some(256.0),
                dxgi_non_local_used_mib: Some(128.0),
                pid_vram_mib: Some(2048.0),
                pid_non_local_mib: Some(64.0),
                proc: Some(ProcSample {
                    ts_qpc: t0 + 100,
                    elapsed_ms: 0.01,
                    page_faults_per_sec: Some(500.0),
                    kernel_cpu_pct: Some(15.0),
                    user_cpu_pct: Some(35.0),
                    total_cpu_pct: Some(50.0),
                    kernel_share_pct: Some(30.0),
                    working_set_mib: Some(512.0),
                    private_commit_mib: Some(600.0),
                    io_read_mb_s: Some(5.0),
                    io_write_mb_s: Some(1.0),
                }),
            }],
            ..Default::default()
        };

        let mut store = TimelineStore::create(&db_path).expect("create store");
        {
            let mut w = store.writer().expect("writer");
            let (nvml_n, proc_n) =
                export_nvml_and_proc_to_timeline(&rep, Some(999), &mut w).unwrap();
            assert_eq!(nvml_n, 13);
            assert_eq!(proc_n, 9);
            w.commit().unwrap();
        }
        let page = store
            .query_bounded(
                "SELECT producer, COUNT(*) AS n FROM counters GROUP BY producer ORDER BY producer",
                10,
                0,
            )
            .unwrap();
        assert_eq!(page.returned, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
