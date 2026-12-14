//! Agent-native hardware bottleneck classifier.
//!
//! Translates raw hardware PMU metrics, derived aperture-split bandwidths, idle-gap timelines
//! and NVML/DXGI/OS process telemetry (plus optional Vulkan pipeline executable stats) into an
//! explicit primary bottleneck classification with structured evidence and warnings.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::nvml_watch::NvmlWatchReport;
use crate::stats::{IdleGapStats, SeriesStats};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BottleneckKind {
    SysmemReadBound,
    SysmemWriteBound,
    HostBar1UploadHeavy,
    PcieSysmemBound,
    OsPageFaultStorm,
    BarrierDrainStarvation,
    CpuSubmitIdleGapLimited,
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
            Self::SysmemReadBound => "GPU SysMem Read-bound (true L2 misses hitting DDR5)",
            Self::SysmemWriteBound => "GPU SysMem Write-bound (PCIe TX shader stores to host RAM)",
            Self::HostBar1UploadHeavy => "Host->BAR1 / DMA Upload-heavy (GPU SysMem reads low)",
            Self::PcieSysmemBound => "PCIe/Sysmem-bound",
            Self::OsPageFaultStorm => "OS Page-Fault Storm (VEH/#PF overhead)",
            Self::BarrierDrainStarvation => "Barrier/Micro-Dispatch-starvation",
            Self::CpuSubmitIdleGapLimited => "CPU-Submit/Host-Idle-Gap-limited",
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
    #[serde(default)]
    pub profiler_stalled_workload: bool,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub warnings: Vec<String>,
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

fn push_unique(vec: &mut Vec<BottleneckKind>, kind: BottleneckKind) {
    if !vec.contains(&kind) {
        vec.push(kind);
    }
}

/// Classify the primary GPU bottleneck from PMU metrics, NVML telemetry, and optional shader hints.
pub fn classify_bottleneck(
    pmu_metrics: &BTreeMap<String, SeriesStats>,
    nvml: Option<&NvmlWatchReport>,
    pipeline: Option<&PipelineHints>,
) -> DiagnoseVerdict {
    classify_bottleneck_with_context(pmu_metrics, None, None, nvml, pipeline)
}

/// Full v2 bottleneck classifier using raw PMU metrics, per-pass derived aperture-split series,
/// high-rate GPU idle-gap statistics, NVML/DXGI + Windows target-process OS telemetry, and shader hints.
pub fn classify_bottleneck_with_context(
    pmu_metrics: &BTreeMap<String, SeriesStats>,
    pmu_derived: Option<&BTreeMap<String, SeriesStats>>,
    pmu_idle_gaps: Option<&IdleGapStats>,
    nvml: Option<&NvmlWatchReport>,
    pipeline: Option<&PipelineHints>,
) -> DiagnoseVerdict {
    let mut evidence = Vec::new();
    let mut warnings = Vec::new();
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

    // Raw overall mean GR active (including idle samples) to detect CPU-submit bubbles that
    // active_mean filters out!
    let gr_active_mean = pmu_metrics
        .get("gr__cycles_active.sum.pct_of_peak_sustained_elapsed")
        .or_else(|| pmu_metrics.get("gr__cycles_active.avg.pct_of_peak_sustained_elapsed"))
        .filter(|s| s.count > 0)
        .map(|s| s.mean)
        .or_else(|| {
            nvml.filter(|n| n.summary.sm_util_pct.count > 0)
                .map(|n| n.summary.sm_util_pct.mean)
        });

    let sm_active = pick_metric(
        pmu_metrics,
        &[
            "sm__cycles_active.avg.pct_of_peak_sustained_elapsed",
            "sm__throughput.avg.pct_of_peak_sustained_elapsed",
        ],
    );

    let warps_active = pick_metric(
        pmu_metrics,
        &[
            "sm__warps_active_realtime.avg.pct_of_peak_sustained_active",
            "sm__warps_active.avg.pct_of_peak_sustained_active",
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
    .or(match (dram_rd_pct, dram_wr_pct) {
        (Some(r), Some(w)) => Some(r + w),
        (Some(r), None) => Some(r),
        (None, Some(w)) => Some(w),
        (None, None) => None,
    });

    // DRAM GB/s from derived or dram__sectors (.sum.per_second * 32 / 1e9)
    let dram_gb_s = pmu_derived
        .and_then(|d| pick_metric(d, &["dram_total_gb_s"]))
        .or_else(|| {
            pick_metric(pmu_metrics, &["dram__sectors.sum.per_second"])
                .map(|sec_s| sec_s * 32.0 / 1e9)
        })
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

    let pcie_rx_gb_s = pmu_derived
        .and_then(|d| pick_metric(d, &["pcie_rx_gb_s"]))
        .or_else(|| pick_metric(pmu_metrics, &["pcie__read_bytes.sum.per_second"]).map(|b| b / 1e9))
        .or_else(|| nvml.map(|n| n.summary.pcie_rx_gb_s.representative()));
    let pcie_tx_gb_s = pmu_derived
        .and_then(|d| pick_metric(d, &["pcie_tx_gb_s"]))
        .or_else(|| {
            pick_metric(pmu_metrics, &["pcie__write_bytes.sum.per_second"]).map(|b| b / 1e9)
        })
        .or_else(|| nvml.map(|n| n.summary.pcie_tx_gb_s.representative()));
    let pcie_rx_pct = pick_metric(
        pmu_metrics,
        &["pcie__read_bytes.avg.pct_of_peak_sustained_elapsed"],
    )
    .or_else(|| nvml.map(|n| n.summary.pcie_rx_pct_link.representative()));

    // Aperture-split GPU SysMem read/write & non-SysMem PCIe RX (CPU->BAR1 / DMA uploads)
    let gpu_sysmem_read_gb_s = pmu_derived
        .and_then(|d| pick_metric(d, &["gpu_sysmem_read_gb_s"]))
        .or_else(|| {
            pick_metric(
                pmu_metrics,
                &["syslts__t_sectors_op_read_lookup_miss_realtime.sum.per_second"],
            )
            .map(|s| s * 32.0 / 1e9)
        })
        .or_else(|| {
            let l2 = pick_metric(pmu_metrics, &["lts__t_sectors_realtime.sum.per_second"])?;
            let ratio = pick_metric(
                pmu_metrics,
                &["lts__average_t_sector_aperture_sysmem_op_read.ratio"],
            )?;
            Some((l2 * ratio).max(0.0) * 32.0 / 1e9)
        });

    let gpu_sysmem_write_gb_s = pmu_derived
        .and_then(|d| pick_metric(d, &["gpu_sysmem_write_gb_s"]))
        .or_else(|| {
            pick_metric(
                pmu_metrics,
                &[
                    "syslts__t_sectors_op_write_realtime.sum.per_second",
                    "syslts__t_sectors_op_write_lookup_miss_realtime.sum.per_second",
                ],
            )
            .map(|s| s * 32.0 / 1e9)
        })
        .or_else(|| {
            let l2 = pick_metric(pmu_metrics, &["lts__t_sectors_realtime.sum.per_second"])?;
            let ratio = pick_metric(
                pmu_metrics,
                &["lts__average_t_sector_aperture_sysmem_op_write.ratio"],
            )?;
            Some((l2 * ratio).max(0.0) * 32.0 / 1e9)
        });

    let pcie_rx_non_sysmem_gb_s = pmu_derived
        .and_then(|d| pick_metric(d, &["pcie_rx_non_sysmem_gb_s"]))
        .or_else(|| match (pcie_rx_gb_s, gpu_sysmem_read_gb_s) {
            (Some(rx), Some(sys_rd)) => Some((rx - sys_rd).max(0.0)),
            _ => None,
        });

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
        &[
            "l1tex__lsu_writeback_active_mem_lgds.avg.pct_of_peak_sustained_elapsed",
            "l1tex__data_pipe_lsu_wavefronts_mem_lgds.avg.pct_of_peak_sustained_elapsed",
        ],
    );

    // Stall reasons: prefer active-warp-normalized percentages from `pmu_derived` when available,
    // falling back to raw `% of peak sustained elapsed`.
    let stall_long_sb = pmu_derived
        .and_then(|d| pick_metric(d, &["stall_norm_long_scoreboard_pct"]))
        .or_else(|| {
            pick_metric(
                pmu_metrics,
                &[
                    "smsp__warps_issue_stalled_long_scoreboard_pipe_l1tex.avg.pct_of_peak_sustained_elapsed",
                    "smsp__warps_issue_stalled_long_scoreboard.avg.pct_of_peak_sustained_elapsed",
                    "smsp__warps_issue_stalled_long_scoreboard.avg.pct_of_peak_sustained_active",
                    "smsp__warp_issue_stalled_long_scoreboard_per_warp_active.pct",
                    "smsp__warps_issue_stalled_long_scoreboard.avg.per_cycle_active",
                ],
            )
        });
    let stall_short_sb = pmu_derived
        .and_then(|d| pick_metric(d, &["stall_norm_short_scoreboard_pct"]))
        .or_else(|| {
            pick_metric(
                pmu_metrics,
                &[
                    "smsp__warps_issue_stalled_short_scoreboard.avg.pct_of_peak_sustained_elapsed",
                    "smsp__warps_issue_stalled_short_scoreboard.avg.pct_of_peak_sustained_active",
                ],
            )
        });
    let stall_lg = pmu_derived
        .and_then(|d| pick_metric(d, &["stall_norm_lg_throttle_pct"]))
        .or_else(|| {
            pick_metric(
                pmu_metrics,
                &[
                    "smsp__warps_issue_stalled_lg_throttle.avg.pct_of_peak_sustained_elapsed",
                    "smsp__warps_issue_stalled_lg_throttle.avg.pct_of_peak_sustained_active",
                    "smsp__warp_issue_stalled_lg_throttle_per_warp_active.pct",
                    "smsp__warps_issue_stalled_lg_throttle.avg.per_cycle_active",
                ],
            )
        });
    let stall_barrier = pmu_derived
        .and_then(|d| pick_metric(d, &["stall_norm_barrier_pct"]))
        .or_else(|| {
            pick_metric(
                pmu_metrics,
                &[
                    "smsp__warps_issue_stalled_barrier.avg.pct_of_peak_sustained_elapsed",
                    "smsp__warps_issue_stalled_barrier.avg.pct_of_peak_sustained_active",
                ],
            )
        });
    let stall_drain = pmu_derived
        .and_then(|d| pick_metric(d, &["stall_norm_drain_pct"]))
        .or_else(|| {
            pick_metric(
                pmu_metrics,
                &[
                    "smsp__warps_issue_stalled_drain.avg.pct_of_peak_sustained_elapsed",
                    "smsp__warps_issue_stalled_drain.avg.pct_of_peak_sustained_active",
                ],
            )
        });
    let stall_membar = pmu_derived
        .and_then(|d| pick_metric(d, &["stall_norm_membar_pct"]))
        .or_else(|| {
            pick_metric(
                pmu_metrics,
                &[
                    "smsp__warps_issue_stalled_membar.avg.pct_of_peak_sustained_elapsed",
                    "smsp__warps_issue_stalled_membar.avg.pct_of_peak_sustained_active",
                ],
            )
        });
    let stall_wait = pmu_derived
        .and_then(|d| pick_metric(d, &["stall_norm_wait_pct"]))
        .or_else(|| {
            pick_metric(
                pmu_metrics,
                &["smsp__warps_issue_stalled_wait.avg.pct_of_peak_sustained_elapsed"],
            )
        });
    let stall_not_selected = pmu_derived
        .and_then(|d| pick_metric(d, &["stall_norm_not_selected_pct"]))
        .or_else(|| {
            pick_metric(
                pmu_metrics,
                &["smsp__warps_issue_stalled_not_selected.avg.pct_of_peak_sustained_elapsed"],
            )
        });
    let stall_math = pmu_derived
        .and_then(|d| pick_metric(d, &["stall_norm_math_pipe_throttle_pct"]))
        .or_else(|| {
            pick_metric(
                pmu_metrics,
                &["smsp__warps_issue_stalled_math_pipe_throttle.avg.pct_of_peak_sustained_elapsed"],
            )
        });

    let fe_wfi_sync = pick_metric(
        pmu_metrics,
        &[
            "fe__cycles_stalled_cmd_wfi_queue_sync.avg.pct_of_peak_sustained_elapsed",
            "fe__cycles_cmd_wfi.avg.pct_of_peak_sustained_elapsed",
        ],
    );

    let l2_hit_pct = pick_metric(
        pmu_metrics,
        &[
            "lts__t_sector_hit_rate.pct",
            "lts__average_t_sector_hit_rate_realtime.pct",
        ],
    )
    .or_else(|| {
        pick_metric(
            pmu_metrics,
            &["lts__average_t_sector_hit_rate_realtime.ratio"],
        )
        .map(|r| if r <= 1.0 { r * 100.0 } else { r })
    });

    let idle_gaps = pmu_idle_gaps.or_else(|| nvml.and_then(|n| n.summary.idle_gaps.as_ref()));
    let proc_sum = nvml.and_then(|n| n.summary.proc.as_ref());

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
        push_unique(&mut secondary, BottleneckKind::PowerOrThermalThrottled);
        evidence.push(format!(
            "NVML clock throttle active: {}",
            throttled_reasons.join(", ")
        ));
    }

    // Check Windows target-process OS telemetry (page-fault storm + host CPU saturation)
    let mut is_pf_storm = false;
    let mut is_cpu_busy_underutilized = false;
    let effective_gr_for_host = gr_active_mean.or(gr_active);

    if let Some(proc) = proc_sum {
        let pf_mean = proc.page_faults_per_sec.representative();
        let pf_p50 = proc.page_faults_per_sec.p50;
        let pf_p90 = proc.page_faults_per_sec.p90;
        let pf_max = proc.page_faults_per_sec.max;
        let k_cpu = proc.kernel_cpu_pct.representative();
        let u_cpu = proc.user_cpu_pct.representative();
        let tot_cpu = proc.total_cpu_pct.representative();
        let k_share = proc.kernel_share_pct.representative();

        // Distinguish sustained VEH/#PF storms (elevated p50/p90 + kernel share) from a single
        // one-shot startup/DLL-load allocation spike where p90 is near zero.
        let sustained_pf_storm = (pf_p50 >= 5_000.0 && (k_share >= 20.0 || pf_p50 >= 10_000.0))
            || (pf_p90 >= 10_000.0 && pf_mean >= 5_000.0 && k_share >= 20.0);

        if sustained_pf_storm {
            is_pf_storm = true;
            let msg = format!(
                "OS page-fault storm: {:.0} faults/s (p50={:.0}/s, p90={:.0}/s, max={:.0}/s, total={}, kernel_share={:.1}%, kern_cpu={:.1}%)",
                pf_mean, pf_p50, pf_p90, pf_max, proc.total_page_faults, k_share, k_cpu
            );
            warnings.push(msg.clone());
            evidence.push(msg);
        } else if pf_p90 >= 1_000.0 || pf_mean >= 5_000.0 {
            evidence.push(format!(
                "Proc page_faults={:.0}/s (p90={:.0}/s, kern_share={:.1}%)",
                pf_mean, pf_p90, k_share
            ));
        }

        if let Some(gr) = effective_gr_for_host
            && gr < 80.0
            && (tot_cpu >= 50.0 || k_cpu >= 25.0)
        {
            is_cpu_busy_underutilized = true;
            let msg = format!(
                "CPU-submit / host-wait limited: GR active={gr:.1}% while PID {} CPU={tot_cpu:.1}% (kern={k_cpu:.1}%, user={u_cpu:.1}%, kshare={k_share:.1}%)",
                proc.pid
            );
            warnings.push(msg.clone());
            evidence.push(msg);
        } else if tot_cpu >= 10.0 {
            evidence.push(format!(
                "Proc CPU={tot_cpu:.1}% (kern={k_cpu:.1}%, kshare={k_share:.1}%)"
            ));
        }
    }

    // Record compact numeric GPU evidence
    if let Some(v) = gr_active {
        if let Some(mean) = gr_active_mean
            && (v - mean).abs() >= 10.0
        {
            evidence.push(format!("GR active={v:.1}% (mean={mean:.1}%)"));
        } else {
            evidence.push(format!("GR active={v:.1}%"));
        }
    }
    if let Some(v) = sm_active {
        evidence.push(format!("SM active={v:.1}%"));
    }
    if let Some(v) = warps_active {
        evidence.push(format!("Warps active={v:.1}%"));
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
    if gpu_sysmem_read_gb_s.is_some() || gpu_sysmem_write_gb_s.is_some() {
        let srd = gpu_sysmem_read_gb_s.unwrap_or(0.0);
        let swr = gpu_sysmem_write_gb_s.unwrap_or(0.0);
        let non_sys = pcie_rx_non_sysmem_gb_s.unwrap_or(0.0);
        if srd >= 0.2 || swr >= 0.2 || non_sys >= 1.0 {
            evidence.push(format!(
                "Aperture SysMem R={srd:.2} W={swr:.2} GB/s | NonSysMem PCIe RX(BAR1/DMA)={non_sys:.2} GB/s"
            ));
        }
    }
    if let Some(v) = l2_hit_pct {
        evidence.push(format!("L2 hit={v:.1}%"));
    }
    if let Some(gaps) = idle_gaps
        && gaps.idle_pct >= 5.0
    {
        evidence.push(format!(
            "GPU idle={:.1}% (bubbles={} @ {:.1}/s, longest={:.1}ms)",
            gaps.idle_pct,
            gaps.idle_bubble_count,
            gaps.idle_bubbles_per_sec,
            gaps.longest_idle_bubble_ms
        ));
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
        evidence.push(format!("long_scoreboard={v:.1}%"));
    }
    if let Some(v) = stall_short_sb
        && v >= 1.0
    {
        evidence.push(format!("short_scoreboard={v:.1}%"));
    }
    if let Some(v) = stall_barrier
        && v >= 1.0
    {
        evidence.push(format!("barrier={v:.1}%"));
    }
    if let Some(v) = stall_drain
        && v >= 1.0
    {
        evidence.push(format!("drain={v:.1}%"));
    }
    if let Some(v) = stall_membar
        && v >= 1.0
    {
        evidence.push(format!("membar={v:.1}%"));
    }
    if let Some(v) = stall_wait
        && v >= 1.0
    {
        evidence.push(format!("wait={v:.1}%"));
    }
    if let Some(v) = stall_not_selected
        && v >= 1.0
    {
        evidence.push(format!("not_selected={v:.1}%"));
    }
    if let Some(v) = stall_math
        && v >= 1.0
    {
        evidence.push(format!("math_pipe_throttle={v:.1}%"));
    }
    if let Some(v) = stall_lg
        && v >= 1.0
    {
        evidence.push(format!("lg_throttle={v:.1}%"));
    }

    // Priority-ordered hardware + OS classification:
    let pcie_rx = pcie_rx_gb_s.unwrap_or(0.0);
    let pcie_tx = pcie_tx_gb_s.unwrap_or(0.0);
    let pcie_peak_traffic = pcie_rx.max(pcie_tx);
    let dram_pct = dram_total_pct.unwrap_or(0.0);
    let nvml_mem_util = nvml
        .map(|n| n.summary.mem_util_pct.representative())
        .unwrap_or(0.0);

    // A. Idle-gap / host CPU-submit starvation signal
    let has_frequent_idle_bubbles = idle_gaps.is_some_and(|g| {
        g.idle_pct >= 20.0 && (g.idle_bubbles_per_sec >= 2.0 || g.longest_idle_bubble_ms >= 10.0)
    });
    let gpu_underutilized = effective_gr_for_host.is_some_and(|g| g < 80.0);
    let is_idle_gap_limited = gpu_underutilized
        && (is_cpu_busy_underutilized || has_frequent_idle_bubbles)
        && dram_pct < 45.0
        && pcie_peak_traffic < 8.0;

    // B. Deeply starved / idle GPU
    let is_starved = gr_active.is_some_and(|g| g < 15.0)
        && sm_active.unwrap_or(0.0) < 15.0
        && pcie_rx < 2.0
        && dram_pct < 10.0;

    // C. Aperture-split PCIe / SysMem attribution
    let has_aperture_split = gpu_sysmem_read_gb_s.is_some() || gpu_sysmem_write_gb_s.is_some();
    let is_sysmem_read_bound = gpu_sysmem_read_gb_s.is_some_and(|r| r >= 4.0) && dram_pct < 40.0;
    let is_sysmem_write_bound = !is_sysmem_read_bound
        && dram_pct < 40.0
        && (gpu_sysmem_write_gb_s.is_some_and(|w| w >= 4.0)
            || (!has_aperture_split && pcie_tx >= 8.0 && pcie_tx > pcie_rx * 1.5));
    let is_host_bar1_upload = !is_sysmem_read_bound
        && (pcie_rx >= 8.0 || pcie_rx_pct.unwrap_or(0.0) >= 25.0)
        && gpu_sysmem_read_gb_s.is_some_and(|r| r < 2.0)
        && pcie_rx_non_sysmem_gb_s.unwrap_or(0.0) >= 6.0;
    let is_pcie_generic_bound = !has_aperture_split
        && !is_sysmem_write_bound
        && (pcie_peak_traffic >= 8.0 || pcie_rx_pct.unwrap_or(0.0) >= 25.0)
        && dram_pct < 40.0;

    // D. LMEM-spill-bound
    let has_lmem_hw = lmem_ld.unwrap_or(0.0) > 0.05 || lmem_st.unwrap_or(0.0) > 0.05;
    let is_lmem_bound = (lmem_hint_bytes >= 64
        && (dram_pct >= 5.0
            || l1_lg_throughput.unwrap_or(0.0) >= 15.0
            || stall_lg.unwrap_or(0.0) >= 2.0
            || stall_long_sb.unwrap_or(0.0) >= 5.0
            || nvml_mem_util >= 25.0
            || has_lmem_hw))
        || (has_lmem_hw
            && (stall_lg.unwrap_or(0.0) >= 2.0 || l1_lg_throughput.unwrap_or(0.0) >= 15.0));

    // E. GDDR7 / DRAM bandwidth-bound
    let is_dram_bound = (dram_pct >= 45.0
        || dram_gb_s.unwrap_or(0.0) >= 250.0
        || (pmu_metrics.is_empty() && nvml_mem_util >= 45.0))
        && !is_sysmem_read_bound
        && !is_sysmem_write_bound
        && (has_aperture_split || pcie_peak_traffic < 8.0);

    // F. Compute / ALU-bound
    let compute_signal = fma_pipe
        .unwrap_or(0.0)
        .max(sm_issue.unwrap_or(0.0))
        .max(stall_math.unwrap_or(0.0));
    let is_compute_bound = sm_active.or(gr_active).unwrap_or(0.0) >= 60.0
        && (compute_signal >= 40.0
            || (pmu_metrics.is_empty()
                && nvml
                    .map(|n| {
                        n.summary.sm_util_pct.representative() >= 70.0
                            && n.summary.mem_util_pct.representative() < 40.0
                    })
                    .unwrap_or(false)))
        && dram_pct < 35.0
        && !is_sysmem_read_bound
        && !is_sysmem_write_bound
        && (has_aperture_split || pcie_peak_traffic < 5.0);

    // G. Barrier / Micro-Dispatch Starvation
    let barrier_drain_stalls =
        stall_barrier.unwrap_or(0.0) + stall_drain.unwrap_or(0.0) + stall_membar.unwrap_or(0.0);
    let low_bw_traffic = dram_pct < 35.0
        && gpu_sysmem_read_gb_s.unwrap_or(0.0) < 4.0
        && gpu_sysmem_write_gb_s.unwrap_or(0.0) < 4.0
        && pcie_peak_traffic < 8.0;
    let gr_high_sm_starved = gr_active.unwrap_or(0.0) >= 60.0
        && sm_active.is_some_and(|sm| sm < 30.0)
        && warps_active.unwrap_or(0.0) < 25.0;
    let stall_barrier_dominant = gr_active.unwrap_or(0.0) >= 50.0
        && barrier_drain_stalls >= 12.0
        && barrier_drain_stalls >= stall_long_sb.unwrap_or(0.0);
    let is_barrier_drain = low_bw_traffic
        && !is_compute_bound
        && !is_dram_bound
        && !is_lmem_bound
        && (gr_high_sm_starved || stall_barrier_dominant);

    // H. Latency / Occupancy-bound (GPU busy, neither BW nor ALU nor barrier/drain nor idle-gap bound)
    let is_latency_bound = gr_active.or(sm_active).unwrap_or(0.0) >= 35.0;

    // Choose primary bottleneck and populate helpful secondaries.
    // Sustained OS page-fault storm is primary when GPU is starved/underutilized and NOT
    // actively saturated on PCIe/SysMem, DRAM, LMEM, or Compute.
    let gpu_saturated = is_sysmem_read_bound
        || is_sysmem_write_bound
        || is_pcie_generic_bound
        || is_lmem_bound
        || is_dram_bound
        || is_compute_bound;
    let primary = if is_pf_storm && !gpu_saturated && (is_starved || gpu_underutilized) {
        if is_idle_gap_limited {
            push_unique(&mut secondary, BottleneckKind::CpuSubmitIdleGapLimited);
        } else if is_starved {
            push_unique(&mut secondary, BottleneckKind::StarvedCpuBound);
        }
        BottleneckKind::OsPageFaultStorm
    } else if is_starved {
        if is_idle_gap_limited {
            BottleneckKind::CpuSubmitIdleGapLimited
        } else {
            BottleneckKind::StarvedCpuBound
        }
    } else if is_sysmem_read_bound {
        BottleneckKind::SysmemReadBound
    } else if is_sysmem_write_bound {
        BottleneckKind::SysmemWriteBound
    } else if is_host_bar1_upload && dram_pct < 40.0 && !is_compute_bound {
        BottleneckKind::HostBar1UploadHeavy
    } else if is_pcie_generic_bound {
        BottleneckKind::PcieSysmemBound
    } else if is_lmem_bound {
        BottleneckKind::LmemSpillBound
    } else if is_dram_bound {
        BottleneckKind::DramBandwidthBound
    } else if is_compute_bound {
        BottleneckKind::ComputeBound
    } else if is_barrier_drain {
        BottleneckKind::BarrierDrainStarvation
    } else if is_idle_gap_limited {
        BottleneckKind::CpuSubmitIdleGapLimited
    } else if is_latency_bound {
        BottleneckKind::LatencyOccupancyBound
    } else if !throttled_reasons.is_empty() {
        BottleneckKind::PowerOrThermalThrottled
    } else {
        BottleneckKind::Inconclusive
    };

    // Always attach concurrent OS page-fault storm or Host->BAR1 upload as secondary when not primary
    if is_pf_storm && primary != BottleneckKind::OsPageFaultStorm {
        push_unique(&mut secondary, BottleneckKind::OsPageFaultStorm);
    }
    if is_host_bar1_upload && primary != BottleneckKind::HostBar1UploadHeavy {
        push_unique(&mut secondary, BottleneckKind::HostBar1UploadHeavy);
    }
    if is_idle_gap_limited
        && primary != BottleneckKind::CpuSubmitIdleGapLimited
        && primary != BottleneckKind::OsPageFaultStorm
    {
        push_unique(&mut secondary, BottleneckKind::CpuSubmitIdleGapLimited);
    }

    // Profiler-stall liveness guard: detect when an external profiler (e.g. live-attach CUPTI)
    // collides with the active Vulkan/D3D GR context and collapses GPU throughput while pinning
    // GR active at 90-100%.
    let mut profiler_stalled_workload = false;
    let mut stall_reasons = Vec::new();
    if let (Some(gr), Some(dram)) = (gr_active, dram_total_pct)
        && gr >= 90.0
        && dram < 0.5
        && sm_issue.unwrap_or(0.0) < 10.0
    {
        profiler_stalled_workload = true;
        stall_reasons.push(format!("GR active={gr:.1}% while DRAM={dram:.2}% (<0.5%)"));
    }
    if let (Some(gr), Some(wfi)) = (gr_active, fe_wfi_sync)
        && gr >= 90.0
        && wfi >= 80.0
        && dram_total_pct.unwrap_or(0.0) < 1.0
    {
        profiler_stalled_workload = true;
        stall_reasons.push(format!("GR active={gr:.1}% with FE CMD_WFI={wfi:.1}%"));
    }
    if let Some(n) = nvml {
        // Detect sharp PCIe RX collapse during the capture window when NVML peak was high
        // while steady-state p50/mean collapsed >=4x and SM util stayed pinned >=90%.
        let rx_max = n.summary.pcie_rx_gb_s.max;
        let rx_p50 = n.summary.pcie_rx_gb_s.p50;
        let sm_p50 = n.summary.sm_util_pct.p50;
        let mem_p50 = n.summary.mem_util_pct.p50;
        if rx_max >= 3.0
            && rx_p50 > 0.0
            && rx_p50 <= rx_max * 0.25
            && sm_p50 >= 90.0
            && mem_p50 <= 2.0
        {
            profiler_stalled_workload = true;
            stall_reasons.push(format!(
                "NVML PCIe RX collapsed {rx_max:.2}->{rx_p50:.2} GB/s with SM={sm_p50:.0}% MemCtrl={mem_p50:.0}%"
            ));
        }
    }
    if profiler_stalled_workload {
        let msg = format!(
            "PROFILER STALLED WORKLOAD: {} — GPU GR context likely collided with profiler attach; re-run with `--backend nvperf` pre-spawn (`occam pmu --backend nvperf --delay-ms <N> -- <cmd>`).",
            stall_reasons.join("; ")
        );
        warnings.push(msg.clone());
        evidence.push(msg);
    }

    let headline = format!("{} ({})", primary.label(), evidence.join(" | "));
    DiagnoseVerdict {
        primary,
        primary_label: primary.label().to_string(),
        secondary,
        profiler_stalled_workload,
        warnings,
        headline,
        evidence,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nvml_watch::{NvmlSummary, NvmlWatchReport};
    use crate::proc_watch::ProcSummary;

    fn stat(v: f64) -> SeriesStats {
        SeriesStats::from_values(&[v, v, v])
    }

    fn dummy_nvml_with_proc_and_gaps(
        sm_util: f64,
        proc: Option<ProcSummary>,
        idle_gaps: Option<IdleGapStats>,
    ) -> NvmlWatchReport {
        NvmlWatchReport {
            nvml_available: true,
            device_index: 0,
            device_name: "Test GPU".into(),
            driver_version: Some("610.00".into()),
            vram_total_mib: 16384.0,
            bar1_total_mib: Some(16384.0),
            power_limit_watts: Some(300.0),
            pcie_curr_gen: Some(4),
            pcie_curr_width: Some(16),
            pcie_max_gen: Some(5),
            pcie_max_width: Some(16),
            pcie_max_link_gb_s: Some(63.0),
            sample_interval_ms: 20,
            duration_ms: 1000.0,
            sample_count: 50,
            pid: proc.as_ref().map(|p| p.pid),
            followed_from_pid: None,
            summary: NvmlSummary {
                sm_util_pct: stat(sm_util),
                mem_util_pct: stat(5.0),
                pcie_rx_gb_s: stat(0.2),
                pcie_tx_gb_s: stat(0.1),
                pcie_rx_pct_link: stat(0.5),
                pcie_tx_pct_link: stat(0.2),
                graphics_clock_mhz: stat(2500.0),
                sm_clock_mhz: stat(2500.0),
                memory_clock_mhz: stat(14000.0),
                power_watts: stat(100.0),
                temperature_c: stat(55.0),
                vram_used_mib: stat(2000.0),
                vram_budget_mib: stat(14000.0),
                bar1_used_mib: stat(256.0),
                dxgi_non_local_used_mib: stat(100.0),
                pid_vram_mib: None,
                pid_non_local_mib: None,
                idle_gaps,
                proc,
                throttle_reason_counts: BTreeMap::new(),
            },
            samples: Vec::new(),
        }
    }

    #[test]
    fn classifies_four_hardware_regimes() {
        // 1. ALU
        let mut alu = BTreeMap::new();
        alu.insert(
            "gr__cycles_active.sum.pct_of_peak_sustained_elapsed".into(),
            stat(98.0),
        );
        alu.insert(
            "sm__cycles_active.avg.pct_of_peak_sustained_elapsed".into(),
            stat(97.0),
        );
        alu.insert(
            "sm__inst_executed_realtime.avg.pct_of_peak_sustained_elapsed".into(),
            stat(85.0),
        );
        alu.insert(
            "dram__read_throughput.avg.pct_of_peak_sustained_elapsed".into(),
            stat(1.0),
        );
        alu.insert("pcie__read_bytes.sum.per_second".into(), stat(0.05e9));
        assert_eq!(
            classify_bottleneck(&alu, None, None).primary,
            BottleneckKind::ComputeBound
        );

        // 2. GDDR7
        let mut dram = BTreeMap::new();
        dram.insert(
            "gr__cycles_active.sum.pct_of_peak_sustained_elapsed".into(),
            stat(96.0),
        );
        dram.insert(
            "dram__read_throughput.avg.pct_of_peak_sustained_elapsed".into(),
            stat(82.0),
        );
        dram.insert("dram__sectors_op_read.sum.per_second".into(), stat(22e9));
        dram.insert("pcie__read_bytes.sum.per_second".into(), stat(0.1e9));
        assert_eq!(
            classify_bottleneck(&dram, None, None).primary,
            BottleneckKind::DramBandwidthBound
        );

        // 3. PCIe (legacy without aperture split -> PcieSysmemBound)
        let mut pcie = BTreeMap::new();
        pcie.insert(
            "gr__cycles_active.sum.pct_of_peak_sustained_elapsed".into(),
            stat(95.0),
        );
        pcie.insert(
            "dram__read_throughput.avg.pct_of_peak_sustained_elapsed".into(),
            stat(3.0),
        );
        pcie.insert("pcie__read_bytes.sum.per_second".into(), stat(24.0e9));
        assert_eq!(
            classify_bottleneck(&pcie, None, None).primary,
            BottleneckKind::PcieSysmemBound
        );

        // 4. LMEM spill
        let mut lmem = BTreeMap::new();
        lmem.insert(
            "gr__cycles_active.sum.pct_of_peak_sustained_elapsed".into(),
            stat(95.0),
        );
        lmem.insert(
            "l1tex__data_pipe_lsu_wavefronts_mem_lgds.avg.pct_of_peak_sustained_elapsed".into(),
            stat(65.0),
        );
        lmem.insert(
            "dram__read_throughput.avg.pct_of_peak_sustained_elapsed".into(),
            stat(22.0),
        );
        let hints = PipelineHints {
            lmem_bytes: Some(2048),
            stack_bytes: Some(0),
            registers: Some(32),
        };
        assert_eq!(
            classify_bottleneck(&lmem, None, Some(&hints)).primary,
            BottleneckKind::LmemSpillBound
        );
    }

    #[test]
    fn distinguishes_sysmem_read_vs_host_bar1_upload_vs_sysmem_write() {
        // Case A: True GPU SysMem Read-bound (L2 misses hitting DDR5)
        let mut sys_rd = BTreeMap::new();
        sys_rd.insert(
            "gr__cycles_active.sum.pct_of_peak_sustained_elapsed".into(),
            stat(92.0),
        );
        sys_rd.insert(
            "dram__read_throughput.avg.pct_of_peak_sustained_elapsed".into(),
            stat(3.0),
        );
        sys_rd.insert("pcie__read_bytes.sum.per_second".into(), stat(22.0e9));
        sys_rd.insert(
            "syslts__t_sectors_op_read_lookup_miss_realtime.sum.per_second".into(),
            stat(20.0e9 / 32.0),
        );
        let v_rd = classify_bottleneck(&sys_rd, None, None);
        assert_eq!(v_rd.primary, BottleneckKind::SysmemReadBound);

        // Case B: High PCIe RX (22 GB/s) but GPU SysMem reads tiny (0.5 GB/s) => Host->BAR1 / DMA upload!
        let mut bar1 = BTreeMap::new();
        bar1.insert(
            "gr__cycles_active.sum.pct_of_peak_sustained_elapsed".into(),
            stat(85.0),
        );
        bar1.insert(
            "dram__read_throughput.avg.pct_of_peak_sustained_elapsed".into(),
            stat(10.0),
        );
        bar1.insert("pcie__read_bytes.sum.per_second".into(), stat(22.0e9));
        bar1.insert(
            "syslts__t_sectors_op_read_lookup_miss_realtime.sum.per_second".into(),
            stat(0.5e9 / 32.0),
        );
        let v_bar1 = classify_bottleneck(&bar1, None, None);
        assert_eq!(v_bar1.primary, BottleneckKind::HostBar1UploadHeavy);

        // Case C: GPU SysMem Write-bound (shader stores over PCIe TX)
        let mut sys_wr = BTreeMap::new();
        sys_wr.insert(
            "gr__cycles_active.sum.pct_of_peak_sustained_elapsed".into(),
            stat(90.0),
        );
        sys_wr.insert(
            "dram__read_throughput.avg.pct_of_peak_sustained_elapsed".into(),
            stat(4.0),
        );
        sys_wr.insert("pcie__read_bytes.sum.per_second".into(), stat(0.4e9));
        sys_wr.insert("pcie__write_bytes.sum.per_second".into(), stat(14.0e9));
        sys_wr.insert(
            "syslts__t_sectors_op_read_lookup_miss_realtime.sum.per_second".into(),
            stat(0.1e9 / 32.0),
        );
        sys_wr.insert(
            "syslts__t_sectors_op_write_realtime.sum.per_second".into(),
            stat(12.0e9 / 32.0),
        );
        let v_wr = classify_bottleneck(&sys_wr, None, None);
        assert_eq!(v_wr.primary, BottleneckKind::SysmemWriteBound);
    }

    #[test]
    fn distinguishes_barrier_drain_vs_idle_gaps_vs_page_fault_storm() {
        // 1. Barrier / micro-dispatch starvation: GR active high, SM active & warps low, barrier+drain high
        let mut bar = BTreeMap::new();
        bar.insert(
            "gr__cycles_active.sum.pct_of_peak_sustained_elapsed".into(),
            stat(90.0),
        );
        bar.insert(
            "sm__cycles_active.avg.pct_of_peak_sustained_elapsed".into(),
            stat(18.0),
        );
        bar.insert(
            "sm__warps_active_realtime.avg.pct_of_peak_sustained_active".into(),
            stat(12.0),
        );
        bar.insert(
            "smsp__warps_issue_stalled_barrier.avg.pct_of_peak_sustained_elapsed".into(),
            stat(14.0),
        );
        bar.insert(
            "smsp__warps_issue_stalled_drain.avg.pct_of_peak_sustained_elapsed".into(),
            stat(11.0),
        );
        bar.insert(
            "dram__read_throughput.avg.pct_of_peak_sustained_elapsed".into(),
            stat(4.0),
        );
        assert_eq!(
            classify_bottleneck(&bar, None, None).primary,
            BottleneckKind::BarrierDrainStarvation
        );

        // 2. CPU submit / host idle-gap limited (GR low with frequent idle bubbles)
        let gaps = IdleGapStats {
            sample_count: 500,
            idle_threshold_pct: 5.0,
            analyzed_duration_ms: 1000.0,
            idle_pct: 48.0,
            idle_bubble_count: 40,
            idle_bubbles_per_sec: 40.0,
            longest_idle_bubble_ms: 18.0,
            mean_idle_bubble_ms: 12.0,
        };
        let nvml_gap = dummy_nvml_with_proc_and_gaps(52.0, None, Some(gaps.clone()));
        let empty = BTreeMap::new();
        let v_gap =
            classify_bottleneck_with_context(&empty, None, Some(&gaps), Some(&nvml_gap), None);
        assert_eq!(v_gap.primary, BottleneckKind::CpuSubmitIdleGapLimited);

        // 3. OS Page-Fault Storm (20,000 faults/s + elevated kernel share)
        let proc_storm = ProcSummary {
            pid: 9999,
            sample_count: 50,
            total_page_faults: 20_000,
            page_faults_per_sec: stat(20_000.0),
            kernel_cpu_pct: stat(65.0),
            user_cpu_pct: stat(25.0),
            total_cpu_pct: stat(90.0),
            kernel_share_pct: stat(72.2),
            working_set_mib: stat(512.0),
            private_commit_mib: stat(640.0),
            io_read_mb_s: stat(0.0),
            io_write_mb_s: stat(0.0),
        };
        let nvml_pf = dummy_nvml_with_proc_and_gaps(35.0, Some(proc_storm), Some(gaps));
        let v_pf = classify_bottleneck(&empty, Some(&nvml_pf), None);
        assert_eq!(v_pf.primary, BottleneckKind::OsPageFaultStorm);
        assert!(!v_pf.warnings.is_empty());
        assert!(
            v_pf.secondary
                .contains(&BottleneckKind::CpuSubmitIdleGapLimited)
        );

        // 4. One-shot startup DLL-load page-fault spike (high mean, tiny p50/p90) must NOT false-alarm!
        let mut spike_vals = vec![50.0; 19];
        spike_vals.push(500_000.0);
        let one_shot_proc = ProcSummary {
            pid: 1234,
            sample_count: 20,
            total_page_faults: 10_000,
            page_faults_per_sec: SeriesStats::from_values(&spike_vals),
            kernel_cpu_pct: stat(8.0),
            user_cpu_pct: stat(4.0),
            total_cpu_pct: stat(12.0),
            kernel_share_pct: stat(12.0),
            working_set_mib: stat(256.0),
            private_commit_mib: stat(300.0),
            io_read_mb_s: stat(0.0),
            io_write_mb_s: stat(0.0),
        };
        let mut nvml_pcie = dummy_nvml_with_proc_and_gaps(68.0, Some(one_shot_proc), None);
        nvml_pcie.summary.pcie_rx_gb_s = stat(27.0);
        nvml_pcie.summary.pcie_rx_pct_link = stat(86.0);
        let v_spike = classify_bottleneck(&empty, Some(&nvml_pcie), None);
        assert_eq!(v_spike.primary, BottleneckKind::PcieSysmemBound);
        assert!(v_spike.warnings.is_empty());
        assert!(!v_spike.profiler_stalled_workload);
    }

    #[test]
    fn flags_profiler_stalled_workload_on_frozen_cupti_signature() {
        // Exact proven CUPTI/Vulkan freeze signature: GR active=96%, DRAM=0.22%, FE WFI=92%
        let mut frozen = BTreeMap::new();
        frozen.insert(
            "gr__cycles_active.sum.pct_of_peak_sustained_elapsed".into(),
            stat(96.0),
        );
        frozen.insert(
            "dram__throughput.avg.pct_of_peak_sustained_elapsed".into(),
            stat(0.22),
        );
        frozen.insert(
            "fe__cycles_stalled_cmd_wfi_queue_sync.avg.pct_of_peak_sustained_elapsed".into(),
            stat(92.0),
        );
        let v_frozen = classify_bottleneck(&frozen, None, None);
        assert!(v_frozen.profiler_stalled_workload);
        assert!(
            v_frozen
                .warnings
                .iter()
                .any(|w| w.contains("PROFILER STALLED WORKLOAD"))
        );

        // Healthy pure-ALU compute kernel (GR=98%, DRAM=0.1%, SM issue=78%) must NOT trigger!
        let mut alu = BTreeMap::new();
        alu.insert(
            "gr__cycles_active.sum.pct_of_peak_sustained_elapsed".into(),
            stat(98.0),
        );
        alu.insert(
            "sm__inst_executed_realtime.avg.pct_of_peak_sustained_elapsed".into(),
            stat(78.0),
        );
        alu.insert(
            "dram__throughput.avg.pct_of_peak_sustained_elapsed".into(),
            stat(0.1),
        );
        let v_alu = classify_bottleneck(&alu, None, None);
        assert!(!v_alu.profiler_stalled_workload);
    }
}
