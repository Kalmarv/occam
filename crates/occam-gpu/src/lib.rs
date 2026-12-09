//! Read-only NVML + DXGI GPU telemetry (`occam-gpu`).
//!
//! Dynamically loads `nvml.dll` when present and queries DXGI (`IDXGIFactory4` +
//! `IDXGIAdapter3::QueryVideoMemoryInfo`) so VRAM used/budget/total, clocks, utilization,
//! driver version, and per-PID GPU memory work cleanly as JSON without shelling out to `nvidia-smi`.

#![allow(unsafe_op_in_unsafe_fn)]

use serde::{Deserialize, Serialize};

#[cfg(windows)]
mod win;
#[cfg(windows)]
pub use win::query_gpus;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GpuProcessUsage {
    pub pid: u32,
    pub exe_name: Option<String>,
    pub used_vram_bytes: Option<u64>,
    pub kind: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GpuDeviceInfo {
    pub index: u32,
    pub name: String,
    pub vendor_id: Option<u32>,
    pub device_id: Option<u32>,
    pub driver_version: Option<String>,
    pub uuid: Option<String>,
    pub pci_bus_id: Option<String>,
    pub vram_total_bytes: u64,
    pub vram_used_bytes: Option<u64>,
    pub vram_free_bytes: Option<u64>,
    pub vram_budget_bytes: Option<u64>,
    pub dxgi_local_usage_bytes: Option<u64>,
    pub dxgi_non_local_usage_bytes: Option<u64>,
    pub dxgi_non_local_budget_bytes: Option<u64>,
    pub bar1_total_bytes: Option<u64>,
    pub bar1_used_bytes: Option<u64>,
    pub graphics_clock_mhz: Option<u32>,
    pub sm_clock_mhz: Option<u32>,
    pub memory_clock_mhz: Option<u32>,
    pub gpu_util_pct: Option<u32>,
    pub mem_util_pct: Option<u32>,
    pub temperature_c: Option<u32>,
    pub power_watts: Option<f64>,
    pub power_limit_watts: Option<f64>,
    pub processes: Vec<GpuProcessUsage>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GpuReport {
    pub nvml_available: bool,
    pub driver_version: Option<String>,
    pub gpus: Vec<GpuDeviceInfo>,
}

pub fn format_summary(rep: &GpuReport) -> String {
    use std::fmt::Write;
    let mib = |b: u64| b as f64 / (1024.0 * 1024.0);
    let mut s = String::new();
    let _ = writeln!(
        &mut s,
        "OCCAM GPU | nvml={} | driver={} | devices={}",
        rep.nvml_available,
        rep.driver_version.as_deref().unwrap_or("<none>"),
        rep.gpus.len()
    );
    for g in &rep.gpus {
        let used = g
            .vram_used_bytes
            .or(g.dxgi_local_usage_bytes)
            .map(|b| format!("{:.0}MiB", mib(b)))
            .unwrap_or_else(|| "?".to_string());
        let budget = g
            .vram_budget_bytes
            .map(|b| format!(" budget={:.0}MiB", mib(b)))
            .unwrap_or_default();
        let clocks = match (g.graphics_clock_mhz, g.memory_clock_mhz) {
            (Some(gr), Some(mem)) => format!(" clk={gr}/{mem}MHz"),
            _ => String::new(),
        };
        let util = match (g.gpu_util_pct, g.mem_util_pct) {
            (Some(u), Some(m)) => format!(" util={u}%/{m}%"),
            _ => String::new(),
        };
        let temp = g
            .temperature_c
            .map(|t| format!(" temp={t}C"))
            .unwrap_or_default();
        let pwr = match (g.power_watts, g.power_limit_watts) {
            (Some(p), Some(l)) => format!(" pwr={p:.1}/{l:.0}W"),
            (Some(p), None) => format!(" pwr={p:.1}W"),
            _ => String::new(),
        };
        let _ = writeln!(
            &mut s,
            "  [{}] {} | vram={}/{:.0}MiB{}{}{}{}{}",
            g.index,
            g.name,
            used,
            mib(g.vram_total_bytes),
            budget,
            clocks,
            util,
            temp,
            pwr
        );
        if !g.processes.is_empty() {
            for p in &g.processes {
                let mem = p
                    .used_vram_bytes
                    .map(|b| format!("{:.1}MiB", mib(b)))
                    .unwrap_or_else(|| "N/A".to_string());
                let _ = writeln!(
                    &mut s,
                    "      pid={:<7} {:<8} {:>9}  {}",
                    p.pid,
                    p.kind,
                    mem,
                    p.exe_name.as_deref().unwrap_or("<unknown>")
                );
            }
        }
    }
    s
}
