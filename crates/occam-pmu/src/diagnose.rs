//! Agent-native hardware bottleneck classifier.
//!
//! Translates raw hardware PMU metrics + NVML/DXGI telemetry (+ optional Vulkan pipeline
//! executable stats) into an explicit primary bottleneck classification with evidence.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::nvml_watch::NvmlWatchReport;
use crate::stats::SeriesStats;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BottleneckKind {
    PcieSysmemBound,
    LmemSpillBound,
    DramBandwidthBound,
    ComputeBound,
    LatencyOccupancyBound,
    StarvedCpuBound,
    PowerOrThermalThrottled,
    Inconclusive,
}

impl BottleneckKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::PcieSysmemBound => "PCIe/Sysmem-bound",
            Self::LmemSpillBound => "LMEM-spill-bound",
            Self::DramBandwidthBound => "GDDR7/DRAM-BW-bound",
            Self::ComputeBound => "Compute/ALU-bound",
            Self::LatencyOccupancyBound => "Latency/Occupancy-bound",
            Self::StarvedCpuBound => "Starved/CPU-bound",
            Self::PowerOrThermalThrottled => "Power/Thermal-throttled",
            Self::Inconclusive => "Inconclusive",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiagnoseVerdict {
    pub primary: BottleneckKind,
    pub primary_label: String,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub secondary: Vec<BottleneckKind>,
    pub headline: String,
    pub evidence: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct PipelineHints {
    pub lmem_bytes: Option<u64>,
    pub stack_bytes: Option<u64>,
    pub registers: Option<u64>,
}

fn pick_metric(metrics: &BTreeMap<String, SeriesStats>, candidates: &[&str]) -> Option<f64> {
    for key in candidates {
        if let Some(s) = metrics.get(*key)
            && s.count > 0
        {
            return Some(s.representative());
        }
    }
    None
}

/// Classify the primary GPU bottleneck from PMU metrics, NVML telemetry, and optional shader hints.
pub fn classify_bottleneck(
    pmu_metrics: &BTreeMap<String, SeriesStats>,
    nvml: Option<&NvmlWatchReport>,
    pipeline: Option<&PipelineHints>,
) -> DiagnoseVerdict {
    let mut evidence = Vec::new();
    let mut secondary = Vec::new();

    // Extract key signals from PMU first, falling back to NVML where applicable.
    let gr_active = pick_metric(
        pmu_metrics,
        &[
            "gr__cycles_active.sum.pct_of_peak_sustained_elapsed",
            "gr__cycles_active.avg.pct_of_peak_sustained_elapsed",
        ],
    )
    .or_else(|| nvml.map(|n| n.summary.sm_util_pct.representative()));

    let sm_active = pick_metric(
        pmu_metrics,
        &[
            "sm__cycles_active.avg.pct_of_peak_sustained_elapsed",
            "sm__throughput.avg.pct_of_peak_sustained_elapsed",
        ],
    );

    let sm_issue = pick_metric(
        pmu_metrics,
        &[
            "sm__inst_executed_realtime.avg.pct_of_peak_sustained_elapsed",
            "sm__inst_executed.avg.pct_of_peak_sustained_elapsed",
        ],
    );

    let fma_pipe = pick_metric(
        pmu_metrics,
        &[
            "sm__inst_executed_pipe_fma_realtime.avg.pct_of_peak_sustained_elapsed",
            "sm__inst_executed_pipe_fma.avg.pct_of_peak_sustained_elapsed",
            "sm__pipe_fma_cycles_active.avg.pct_of_peak_sustained_elapsed",
            "sm__inst_executed_pipe_alu_realtime.avg.pct_of_peak_sustained_elapsed",
        ],
    );

    let dram_rd_pct = pick_metric(
        pmu_metrics,
        &["dram__read_throughput.avg.pct_of_peak_sustained_elapsed"],
    );
    let dram_wr_pct = pick_metric(
        pmu_metrics,
        &["dram__write_throughput.avg.pct_of_peak_sustained_elapsed"],
    );
    let dram_total_pct = pick_metric(
        pmu_metrics,
        &["dram__throughput.avg.pct_of_peak_sustained_elapsed"],
    )
    .or_else(|| match (dram_rd_pct, dram_wr_pct) {
        (Some(r), Some(w)) => Some(r + w),
        (Some(r), None) => Some(r),
        (None, Some(w)) => Some(w),
        (None, None) => None,
    });

    // DRAM GB/s from dram__sectors (.sum.per_second * 32 / 1e9) if collected
    let dram_gb_s = pick_metric(pmu_metrics, &["dram__sectors.sum.per_second"])
        .map(|sec_s| sec_s * 32.0 / 1e9)
        .or_else(|| {
            let r = pick_metric(pmu_metrics, &["dram__sectors_op_read.sum.per_second"]);
            let w = pick_metric(pmu_metrics, &["dram__sectors_op_write.sum.per_second"]);
            match (r, w) {
                (Some(rv), Some(wv)) => Some((rv + wv) * 32.0 / 1e9),
                (Some(rv), None) => Some(rv * 32.0 / 1e9),
                (None, Some(wv)) => Some(wv * 32.0 / 1e9),
                (None, None) => None,
            }
        });

    let pcie_rx_gb_s = pick_metric(pmu_metrics, &["pcie__read_bytes.sum.per_second"])
        .map(|b| b / 1e9)
        .or_else(|| nvml.map(|n| n.summary.pcie_rx_gb_s.representative()));
    let pcie_tx_gb_s = pick_metric(pmu_metrics, &["pcie__write_bytes.sum.per_second"])
        .map(|b| b / 1e9)
        .or_else(|| nvml.map(|n| n.summary.pcie_tx_gb_s.representative()));
    let pcie_rx_pct = pick_metric(
        pmu_metrics,
        &["pcie__read_bytes.avg.pct_of_peak_sustained_elapsed"],
    )
    .or_else(|| nvml.map(|n| n.summary.pcie_rx_pct_link.representative()));

    let lmem_ld = pick_metric(
        pmu_metrics,
        &[
            "l1tex__average_t_sector_pipe_lsu_mem_local_op_ld.ratio",
            "l1tex__average_t_sector_pipe_lsu_mem_local_op_ld.pct",
            "l1tex__t_sectors_pipe_lsu_mem_local_op_ld.sum.per_second",
        ],
    );
    let lmem_st = pick_metric(
        pmu_metrics,
        &[
            "l1tex__average_t_sector_pipe_lsu_mem_local_op_st.ratio",
            "l1tex__average_t_sector_pipe_lsu_mem_local_op_st.pct",
            "l1tex__t_sectors_pipe_lsu_mem_local_op_st.sum.per_second",
        ],
    );
    let l1_lg_throughput = pick_metric(
        pmu_metrics,
        &["l1tex__data_pipe_lsu_wavefronts_mem_lgds.avg.pct_of_peak_sustained_elapsed"],
    );

    let stall_long_sb = pick_metric(
        pmu_metrics,
        &[
            "smsp__warps_issue_stalled_long_scoreboard_pipe_l1tex.avg.pct_of_peak_sustained_elapsed",
            "smsp__warps_issue_stalled_long_scoreboard.avg.pct_of_peak_sustained_elapsed",
            "smsp__warps_issue_stalled_long_scoreboard.avg.pct_of_peak_sustained_active",
            "smsp__warp_issue_stalled_long_scoreboard_per_warp_active.pct",
            "smsp__warps_issue_stalled_long_scoreboard.avg.per_cycle_active",
        ],
    );
    let stall_lg = pick_metric(
        pmu_metrics,
        &[
            "smsp__warps_issue_stalled_lg_throttle.avg.pct_of_peak_sustained_elapsed",
            "smsp__warps_issue_stalled_lg_throttle.avg.pct_of_peak_sustained_active",
            "smsp__warp_issue_stalled_lg_throttle_per_warp_active.pct",
            "smsp__warps_issue_stalled_lg_throttle.avg.per_cycle_active",
        ],
    );

    let l2_hit_pct = pick_metric(
        pmu_metrics,
        &[
            "lts__t_sector_hit_rate.pct",
            "lts__average_t_sector_hit_rate_realtime.pct",
        ],
    );

    let lmem_hint_bytes = pipeline.and_then(|p| p.lmem_bytes).unwrap_or(0);
    let stack_hint_bytes = pipeline.and_then(|p| p.stack_bytes).unwrap_or(0);

    // Check NVML throttling as secondary (or primary if severe)
    let mut throttled_reasons = Vec::new();
    if let Some(n) = nvml {
        for reason in [
            "SwPowerCap",
            "HwThermalSlowdown",
            "SwThermalSlowdown",
            "HwPowerBrakeSlowdown",
        ] {
            if let Some(&cnt) = n.summary.throttle_reason_counts.get(reason)
                && cnt > 0
                && n.sample_count > 0
                && (cnt as f64 / n.sample_count as f64) >= 0.25
            {
                throttled_reasons.push(reason);
            }
        }
    }
    if !throttled_reasons.is_empty() {
        secondary.push(BottleneckKind::PowerOrThermalThrottled);
        evidence.push(format!("NVML clock throttle active: {}", throttled_reasons.join(", ")));
    }

    // Record compact numeric evidence
    if let Some(v) = gr_active {
        evidence.push(format!("GR active={v:.1}%"));
    }
    if let Some(v) = sm_active {
        evidence.push(format!("SM active={v:.1}%"));
    }
    if let Some(v) = sm_issue {
        evidence.push(format!("SM issue={v:.1}%"));
    }
    if let Some(v) = fma_pipe {
        evidence.push(format!("Math/FMA pipe={v:.1}%"));
    }
    if let Some(v) = dram_total_pct {
        if let Some(gb) = dram_gb_s {
            evidence.push(format!("DRAM={v:.1}% ({gb:.1} GB/s)"));
        } else {
            evidence.push(format!("DRAM={v:.1}%"));
        }
    } else if let Some(gb) = dram_gb_s {
        evidence.push(format!("DRAM={gb:.1} GB/s"));
    }
    if let Some(rx) = pcie_rx_gb_s {
        let tx = pcie_tx_gb_s.unwrap_or(0.0);
        if rx >= 0.2 || tx >= 0.2 {
            if let Some(pct) = pcie_rx_pct {
                evidence.push(format!("PCIe RX={rx:.2} GB/s ({pct:.1}%), TX={tx:.2} GB/s"));
            } else {
                evidence.push(format!("PCIe RX={rx:.2} GB/s, TX={tx:.2} GB/s"));
            }
        }
    }
    if let Some(v) = l2_hit_pct {
        evidence.push(format!("L2 hit={v:.1}%"));
    }
    if lmem_hint_bytes > 0 || stack_hint_bytes > 0 {
        evidence.push(format!(
            "Pipeline LMEM={lmem_hint_bytes}B stack={stack_hint_bytes}B"
        ));
    }
    if let Some(v) = lmem_ld
        && v > 0.0
    {
        evidence.push(format!("LMEM ld={v:.2}"));
    }
    if let Some(v) = lmem_st
        && v > 0.0
    {
        evidence.push(format!("LMEM st={v:.2}"));
    }
    if let Some(v) = l1_lg_throughput
        && v >= 5.0
    {
        evidence.push(format!("L1 LSU(L/G)={v:.1}%"));
    }
    if let Some(v) = stall_long_sb
        && v >= 1.0
    {
        evidence.push(format!("long_scoreboard={v:.1}"));
    }
    if let Some(v) = stall_lg
        && v >= 1.0
    {
        evidence.push(format!("lg_throttle={v:.1}"));
    }

    // Priority-ordered hardware classification:
    // 1. Starved / CPU-bound
    let is_starved = gr_active.is_some_and(|g| g < 15.0)
        && sm_active.unwrap_or(0.0) < 15.0
        && pcie_rx_gb_s.unwrap_or(0.0) < 2.0
        && dram_total_pct.unwrap_or(0.0) < 10.0;

    // 2. PCIe / Sysmem-bound (host memory traffic dominating over local VRAM)
    let pcie_peak_traffic = pcie_rx_gb_s.unwrap_or(0.0).max(pcie_tx_gb_s.unwrap_or(0.0));
    let is_pcie_bound = (pcie_peak_traffic >= 8.0 || pcie_rx_pct.unwrap_or(0.0) >= 25.0)
        && dram_total_pct.unwrap_or(0.0) < 40.0;

    // 3. LMEM-spill-bound (explicit LMEM spill traffic or pipeline LMEM + high LSU/DRAM/stalls/MemCtrl)
    let nvml_mem_util = nvml
        .map(|n| n.summary.mem_util_pct.representative())
        .unwrap_or(0.0);
    let has_lmem_hw = lmem_ld.unwrap_or(0.0) > 0.05 || lmem_st.unwrap_or(0.0) > 0.05;
    let is_lmem_bound = (lmem_hint_bytes >= 64
        && (dram_total_pct.unwrap_or(0.0) >= 5.0
            || l1_lg_throughput.unwrap_or(0.0) >= 15.0
            || stall_lg.unwrap_or(0.0) >= 2.0
            || stall_long_sb.unwrap_or(0.0) >= 5.0
            || nvml_mem_util >= 25.0
            || has_lmem_hw))
        || (has_lmem_hw && (stall_lg.unwrap_or(0.0) >= 2.0 || l1_lg_throughput.unwrap_or(0.0) >= 15.0));

    // 4. GDDR7 / DRAM bandwidth-bound
    let is_dram_bound = (dram_total_pct.unwrap_or(0.0) >= 45.0
        || dram_gb_s.unwrap_or(0.0) >= 250.0
        || (pmu_metrics.is_empty() && nvml_mem_util >= 45.0))
        && pcie_peak_traffic < 8.0;

    // 5. Compute / ALU-bound
    let compute_signal = fma_pipe.unwrap_or(0.0).max(sm_issue.unwrap_or(0.0));
    let is_compute_bound = sm_active.or(gr_active).unwrap_or(0.0) >= 60.0
        && (compute_signal >= 40.0
            || (pmu_metrics.is_empty()
                && nvml
                    .map(|n| n.summary.sm_util_pct.representative() >= 70.0 && n.summary.mem_util_pct.representative() < 40.0)
                    .unwrap_or(false)))
        && dram_total_pct.unwrap_or(0.0) < 35.0
        && pcie_peak_traffic < 5.0;

    // 6. Latency / Occupancy-bound (GPU busy, neither BW nor ALU saturated)
    let is_latency_bound = gr_active.or(sm_active).unwrap_or(0.0) >= 35.0;

    let primary = if is_starved {
        BottleneckKind::StarvedCpuBound
    } else if is_pcie_bound {
        BottleneckKind::PcieSysmemBound
    } else if is_lmem_bound {
        BottleneckKind::LmemSpillBound
    } else if is_dram_bound {
        BottleneckKind::DramBandwidthBound
    } else if is_compute_bound {
        BottleneckKind::ComputeBound
    } else if is_latency_bound {
        BottleneckKind::LatencyOccupancyBound
    } else if !throttled_reasons.is_empty() {
        BottleneckKind::PowerOrThermalThrottled
    } else {
        BottleneckKind::Inconclusive
    };

    let headline = format!("{} ({})", primary.label(), evidence.join(" | "));
    DiagnoseVerdict {
        primary,
        primary_label: primary.label().to_string(),
        secondary,
        headline,
        evidence,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stat(v: f64) -> SeriesStats {
        SeriesStats::from_values(&[v, v, v])
    }

    #[test]
    fn classifies_four_hardware_regimes() {
        // 1. ALU
        let mut alu = BTreeMap::new();
        alu.insert("gr__cycles_active.sum.pct_of_peak_sustained_elapsed".into(), stat(98.0));
        alu.insert("sm__cycles_active.avg.pct_of_peak_sustained_elapsed".into(), stat(97.0));
        alu.insert("sm__inst_executed_realtime.avg.pct_of_peak_sustained_elapsed".into(), stat(85.0));
        alu.insert("dram__read_throughput.avg.pct_of_peak_sustained_elapsed".into(), stat(1.0));
        alu.insert("pcie__read_bytes.sum.per_second".into(), stat(0.05e9));
        assert_eq!(classify_bottleneck(&alu, None, None).primary, BottleneckKind::ComputeBound);

        // 2. GDDR7
        let mut dram = BTreeMap::new();
        dram.insert("gr__cycles_active.sum.pct_of_peak_sustained_elapsed".into(), stat(96.0));
        dram.insert("dram__read_throughput.avg.pct_of_peak_sustained_elapsed".into(), stat(82.0));
        dram.insert("dram__sectors_op_read.sum.per_second".into(), stat(22e9));
        dram.insert("pcie__read_bytes.sum.per_second".into(), stat(0.1e9));
        assert_eq!(classify_bottleneck(&dram, None, None).primary, BottleneckKind::DramBandwidthBound);

        // 3. PCIe
        let mut pcie = BTreeMap::new();
        pcie.insert("gr__cycles_active.sum.pct_of_peak_sustained_elapsed".into(), stat(95.0));
        pcie.insert("dram__read_throughput.avg.pct_of_peak_sustained_elapsed".into(), stat(3.0));
        pcie.insert("pcie__read_bytes.sum.per_second".into(), stat(24.0e9));
        assert_eq!(classify_bottleneck(&pcie, None, None).primary, BottleneckKind::PcieSysmemBound);

        // 4. LMEM spill
        let mut lmem = BTreeMap::new();
        lmem.insert("gr__cycles_active.sum.pct_of_peak_sustained_elapsed".into(), stat(95.0));
        lmem.insert("l1tex__data_pipe_lsu_wavefronts_mem_lgds.avg.pct_of_peak_sustained_elapsed".into(), stat(65.0));
        lmem.insert("dram__read_throughput.avg.pct_of_peak_sustained_elapsed".into(), stat(22.0));
        let hints = PipelineHints { lmem_bytes: Some(2048), stack_bytes: Some(0), registers: Some(32) };
        assert_eq!(classify_bottleneck(&lmem, None, Some(&hints)).primary, BottleneckKind::LmemSpillBound);
    }
}
