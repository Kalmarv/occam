//! Windows dynamic `nvml.dll` + DXGI `IDXGIAdapter3` implementation.

use std::collections::HashMap;
use std::ffi::{CStr, OsStr, c_char, c_int, c_uint, c_void};
use std::os::windows::ffi::OsStrExt;

use anyhow::Result;
use windows::Wdk::Graphics::Direct3D::{
    D3DKMT_ADAPTERINFO, D3DKMT_CLOSEADAPTER, D3DKMT_ENUMADAPTERS2,
    D3DKMT_MEMORY_SEGMENT_GROUP_LOCAL, D3DKMT_QUERYVIDEOMEMORYINFO, D3DKMTCloseAdapter,
    D3DKMTEnumAdapters2, D3DKMTQueryVideoMemoryInfo,
};
use windows::Win32::Foundation::{CloseHandle, FreeLibrary, HMODULE, LUID};
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, DXGI_ADAPTER_FLAG_SOFTWARE, DXGI_MEMORY_SEGMENT_GROUP_LOCAL,
    DXGI_MEMORY_SEGMENT_GROUP_NON_LOCAL, DXGI_QUERY_VIDEO_MEMORY_INFO, IDXGIAdapter3,
    IDXGIFactory4,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION};
use windows::core::{Interface, PCWSTR};

use crate::{GpuDeviceInfo, GpuProcessUsage, GpuReport};

const NVML_SUCCESS: c_int = 0;
const NVML_ERROR_INSUFFICIENT_SIZE: c_int = 7;
const NVML_CLOCK_GRAPHICS: c_uint = 0;
const NVML_CLOCK_SM: c_uint = 1;
const NVML_CLOCK_MEM: c_uint = 2;
const NVML_TEMPERATURE_GPU: c_uint = 0;
const NVML_VALUE_NOT_AVAILABLE: u64 = u64::MAX;

#[repr(C)]
#[derive(Default)]
struct NvmlMemory {
    total: u64,
    free: u64,
    used: u64,
}

#[repr(C)]
#[derive(Default)]
struct NvmlBar1Memory {
    bar1_total: u64,
    bar1_free: u64,
    bar1_used: u64,
}

#[repr(C)]
#[derive(Default)]
struct NvmlUtilization {
    gpu: c_uint,
    memory: c_uint,
}

#[repr(C)]
struct NvmlPciInfo {
    bus_id_legacy: [c_char; 16],
    domain: c_uint,
    bus: c_uint,
    device: c_uint,
    pci_device_id: c_uint,
    pci_sub_system_id: c_uint,
    bus_id: [c_char; 32],
}

impl Default for NvmlPciInfo {
    fn default() -> Self {
        Self {
            bus_id_legacy: [0; 16],
            domain: 0,
            bus: 0,
            device: 0,
            pci_device_id: 0,
            pci_sub_system_id: 0,
            bus_id: [0; 32],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NvmlProcessInfoV2 {
    pid: c_uint,
    used_gpu_memory: u64,
    gpu_instance_id: c_uint,
    compute_instance_id: c_uint,
}

struct DxgiAdapterRow {
    name: String,
    vendor_id: u32,
    device_id: u32,
    luid: LUID,
    dedicated_vram: u64,
    local_usage: Option<u64>,
    local_budget: Option<u64>,
    non_local_usage: Option<u64>,
    non_local_budget: Option<u64>,
}

pub fn query_gpus() -> Result<GpuReport> {
    let dxgi_rows = query_dxgi_adapters();
    let pid_names = snapshot_process_names();

    if let Some((driver, mut gpus)) = query_nvml_devices(&pid_names) {
        // Enrich NVML devices with WDDM DXGI local/non-local budget & per-PID VRAM when NVML returns N/A.
        for g in &mut gpus {
            if let Some(d) = dxgi_rows.iter().find(|d| {
                d.vendor_id == 0x10DE
                    && (d.name.eq_ignore_ascii_case(&g.name)
                        || g.name.contains(&d.name)
                        || d.name.contains(&g.name))
            }) {
                g.vendor_id = Some(d.vendor_id);
                g.device_id = Some(d.device_id);
                g.vram_budget_bytes = d.local_budget;
                g.dxgi_local_usage_bytes = d.local_usage;
                g.dxgi_non_local_usage_bytes = d.non_local_usage;
                g.dxgi_non_local_budget_bytes = d.non_local_budget;

                // Fill in WDDM per-PID local VRAM via D3DKMT for processes where NVML returned N/A.
                if g.processes.iter().any(|p| p.used_vram_bytes.is_none()) {
                    fill_d3dkmt_per_pid_vram(d.luid, &mut g.processes);
                    g.processes.sort_by(|a, b| {
                        b.used_vram_bytes
                            .unwrap_or(0)
                            .cmp(&a.used_vram_bytes.unwrap_or(0))
                            .then_with(|| a.pid.cmp(&b.pid))
                    });
                }
            }
        }
        return Ok(GpuReport {
            nvml_available: true,
            driver_version: driver,
            gpus,
        });
    }

    // Pure DXGI fallback (AMD/Intel or driver without NVML).
    let gpus = dxgi_rows
        .into_iter()
        .enumerate()
        .map(|(i, d)| GpuDeviceInfo {
            index: i as u32,
            name: d.name,
            vendor_id: Some(d.vendor_id),
            device_id: Some(d.device_id),
            driver_version: None,
            uuid: None,
            pci_bus_id: None,
            vram_total_bytes: d.dedicated_vram,
            vram_used_bytes: d.local_usage,
            vram_free_bytes: d
                .local_usage
                .map(|u| d.dedicated_vram.saturating_sub(u)),
            vram_budget_bytes: d.local_budget,
            dxgi_local_usage_bytes: d.local_usage,
            dxgi_non_local_usage_bytes: d.non_local_usage,
            dxgi_non_local_budget_bytes: d.non_local_budget,
            bar1_total_bytes: None,
            bar1_used_bytes: None,
            graphics_clock_mhz: None,
            sm_clock_mhz: None,
            memory_clock_mhz: None,
            gpu_util_pct: None,
            mem_util_pct: None,
            temperature_c: None,
            power_watts: None,
            power_limit_watts: None,
            processes: Vec::new(),
        })
        .collect();

    Ok(GpuReport {
        nvml_available: false,
        driver_version: None,
        gpus,
    })
}

fn query_dxgi_adapters() -> Vec<DxgiAdapterRow> {
    let mut rows = Vec::new();
    let Ok(factory) = (unsafe { CreateDXGIFactory1::<IDXGIFactory4>() }) else {
        return rows;
    };
    let mut idx = 0u32;
    while let Ok(adapter1) = unsafe { factory.EnumAdapters1(idx) } {
        idx += 1;
        let Ok(desc) = (unsafe { adapter1.GetDesc1() }) else {
            continue;
        };
        if (desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32) != 0 {
            continue;
        }
        let len = desc
            .Description
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(desc.Description.len());
        let name = String::from_utf16_lossy(&desc.Description[..len]);

        let (local_usage, local_budget, non_local_usage, non_local_budget) =
            if let Ok(a3) = adapter1.cast::<IDXGIAdapter3>() {
                let mut local = DXGI_QUERY_VIDEO_MEMORY_INFO::default();
                let mut non_local = DXGI_QUERY_VIDEO_MEMORY_INFO::default();
                let l_ok = unsafe {
                    a3.QueryVideoMemoryInfo(0, DXGI_MEMORY_SEGMENT_GROUP_LOCAL, &mut local)
                        .is_ok()
                };
                let nl_ok = unsafe {
                    a3.QueryVideoMemoryInfo(0, DXGI_MEMORY_SEGMENT_GROUP_NON_LOCAL, &mut non_local)
                        .is_ok()
                };
                (
                    l_ok.then_some(local.CurrentUsage),
                    l_ok.then_some(local.Budget),
                    nl_ok.then_some(non_local.CurrentUsage),
                    nl_ok.then_some(non_local.Budget),
                )
            } else {
                (None, None, None, None)
            };

        rows.push(DxgiAdapterRow {
            name,
            vendor_id: desc.VendorId,
            device_id: desc.DeviceId,
            luid: desc.AdapterLuid,
            dedicated_vram: desc.DedicatedVideoMemory as u64,
            local_usage,
            local_budget,
            non_local_usage,
            non_local_budget,
        });
    }
    rows
}

struct LibGuard(HMODULE);
impl Drop for LibGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = FreeLibrary(self.0);
        }
    }
}

fn load_nvml() -> Option<LibGuard> {
    let candidates = [
        "nvml.dll",
        r"C:\Windows\System32\nvml.dll",
        r"C:\Program Files\NVIDIA Corporation\NVSMI\nvml.dll",
    ];
    for c in candidates {
        let wide: Vec<u16> = OsStr::new(c).encode_wide().chain(std::iter::once(0)).collect();
        if let Ok(h) = unsafe { LoadLibraryW(PCWSTR(wide.as_ptr())) } {
            return Some(LibGuard(h));
        }
    }
    None
}

unsafe fn get_fn<T>(lib: HMODULE, name: &windows::core::PCSTR) -> Option<T> {
    let p = GetProcAddress(lib, *name)?;
    Some(std::mem::transmute_copy(&p))
}

fn query_nvml_devices(
    pid_names: &HashMap<u32, String>,
) -> Option<(Option<String>, Vec<GpuDeviceInfo>)> {
    let lib = load_nvml()?;
    unsafe {
        let init: unsafe extern "C" fn() -> c_int =
            get_fn(lib.0, &windows::core::s!("nvmlInit_v2"))
                .or_else(|| get_fn(lib.0, &windows::core::s!("nvmlInit")))?;
        let shutdown: unsafe extern "C" fn() -> c_int =
            get_fn(lib.0, &windows::core::s!("nvmlShutdown"))?;
        if init() != NVML_SUCCESS {
            return None;
        }

        let driver_ver: Option<String> = get_fn::<unsafe extern "C" fn(*mut c_char, c_uint) -> c_int>(
            lib.0,
            &windows::core::s!("nvmlSystemGetDriverVersion"),
        )
        .and_then(|f| {
            let mut buf = [0u8; 80];
            if f(buf.as_mut_ptr() as *mut c_char, buf.len() as c_uint) == NVML_SUCCESS {
                CStr::from_bytes_until_nul(&buf)
                    .ok()
                    .map(|c| c.to_string_lossy().into_owned())
            } else {
                None
            }
        });

        let get_count: Option<unsafe extern "C" fn(*mut c_uint) -> c_int> =
            get_fn(lib.0, &windows::core::s!("nvmlDeviceGetCount_v2"));
        let get_handle: Option<unsafe extern "C" fn(c_uint, *mut *mut c_void) -> c_int> =
            get_fn(lib.0, &windows::core::s!("nvmlDeviceGetHandleByIndex_v2"));
        let get_name: Option<unsafe extern "C" fn(*mut c_void, *mut c_char, c_uint) -> c_int> =
            get_fn(lib.0, &windows::core::s!("nvmlDeviceGetName"));
        let get_uuid: Option<unsafe extern "C" fn(*mut c_void, *mut c_char, c_uint) -> c_int> =
            get_fn(lib.0, &windows::core::s!("nvmlDeviceGetUUID"));
        let get_pci: Option<unsafe extern "C" fn(*mut c_void, *mut NvmlPciInfo) -> c_int> =
            get_fn(lib.0, &windows::core::s!("nvmlDeviceGetPciInfo_v3"))
                .or_else(|| get_fn(lib.0, &windows::core::s!("nvmlDeviceGetPciInfo_v2")));
        let get_mem: Option<unsafe extern "C" fn(*mut c_void, *mut NvmlMemory) -> c_int> =
            get_fn(lib.0, &windows::core::s!("nvmlDeviceGetMemoryInfo"));
        let get_bar1: Option<unsafe extern "C" fn(*mut c_void, *mut NvmlBar1Memory) -> c_int> =
            get_fn(lib.0, &windows::core::s!("nvmlDeviceGetBAR1MemoryInfo"));
        let get_clk: Option<unsafe extern "C" fn(*mut c_void, c_uint, *mut c_uint) -> c_int> =
            get_fn(lib.0, &windows::core::s!("nvmlDeviceGetClockInfo"));
        let get_util: Option<unsafe extern "C" fn(*mut c_void, *mut NvmlUtilization) -> c_int> =
            get_fn(lib.0, &windows::core::s!("nvmlDeviceGetUtilizationRates"));
        let get_temp: Option<unsafe extern "C" fn(*mut c_void, c_uint, *mut c_uint) -> c_int> =
            get_fn(lib.0, &windows::core::s!("nvmlDeviceGetTemperature"));
        let get_pwr: Option<unsafe extern "C" fn(*mut c_void, *mut c_uint) -> c_int> =
            get_fn(lib.0, &windows::core::s!("nvmlDeviceGetPowerUsage"));
        let get_pwr_lim: Option<unsafe extern "C" fn(*mut c_void, *mut c_uint) -> c_int> =
            get_fn(lib.0, &windows::core::s!("nvmlDeviceGetPowerManagementLimit"));
        let get_comp_procs: Option<
            unsafe extern "C" fn(*mut c_void, *mut c_uint, *mut NvmlProcessInfoV2) -> c_int,
        > = get_fn(
            lib.0,
            &windows::core::s!("nvmlDeviceGetComputeRunningProcesses_v3"),
        )
        .or_else(|| {
            get_fn(
                lib.0,
                &windows::core::s!("nvmlDeviceGetComputeRunningProcesses_v2"),
            )
        });
        let get_gfx_procs: Option<
            unsafe extern "C" fn(*mut c_void, *mut c_uint, *mut NvmlProcessInfoV2) -> c_int,
        > = get_fn(
            lib.0,
            &windows::core::s!("nvmlDeviceGetGraphicsRunningProcesses_v3"),
        )
        .or_else(|| {
            get_fn(
                lib.0,
                &windows::core::s!("nvmlDeviceGetGraphicsRunningProcesses_v2"),
            )
        });

        let mut count = 0u32;
        if let Some(gc) = get_count {
            let _ = gc(&mut count);
        }

        let mut devices = Vec::new();
        for idx in 0..count {
            let mut dev: *mut c_void = std::ptr::null_mut();
            let Some(gh) = get_handle else { break };
            if gh(idx, &mut dev) != NVML_SUCCESS || dev.is_null() {
                continue;
            }

            let name = get_name
                .and_then(|f| {
                    let mut buf = [0u8; 96];
                    (f(dev, buf.as_mut_ptr() as *mut c_char, buf.len() as c_uint) == NVML_SUCCESS)
                        .then(|| {
                            CStr::from_bytes_until_nul(&buf)
                                .ok()
                                .map(|c| c.to_string_lossy().into_owned())
                        })
                        .flatten()
                })
                .unwrap_or_else(|| format!("NVIDIA GPU #{idx}"));

            let uuid = get_uuid.and_then(|f| {
                let mut buf = [0u8; 96];
                (f(dev, buf.as_mut_ptr() as *mut c_char, buf.len() as c_uint) == NVML_SUCCESS)
                    .then(|| {
                        CStr::from_bytes_until_nul(&buf)
                            .ok()
                            .map(|c| c.to_string_lossy().into_owned())
                    })
                    .flatten()
            });

            let pci_bus_id = get_pci.and_then(|f| {
                let mut pci = NvmlPciInfo::default();
                (f(dev, &mut pci) == NVML_SUCCESS).then(|| {
                    let bytes: Vec<u8> = pci.bus_id.iter().map(|&c| c as u8).collect();
                    CStr::from_bytes_until_nul(&bytes)
                        .ok()
                        .map(|c| c.to_string_lossy().into_owned())
                        .unwrap_or_default()
                })
            });

            let mem = get_mem.and_then(|f| {
                let mut m = NvmlMemory::default();
                (f(dev, &mut m) == NVML_SUCCESS).then_some(m)
            });
            let bar1 = get_bar1.and_then(|f| {
                let mut b = NvmlBar1Memory::default();
                (f(dev, &mut b) == NVML_SUCCESS).then_some(b)
            });

            let read_clk = |kind: c_uint| -> Option<u32> {
                get_clk.and_then(|f| {
                    let mut v = 0u32;
                    (f(dev, kind, &mut v) == NVML_SUCCESS).then_some(v)
                })
            };

            let util = get_util.and_then(|f| {
                let mut u = NvmlUtilization::default();
                (f(dev, &mut u) == NVML_SUCCESS).then_some(u)
            });
            let temp = get_temp.and_then(|f| {
                let mut t = 0u32;
                (f(dev, NVML_TEMPERATURE_GPU, &mut t) == NVML_SUCCESS).then_some(t)
            });
            let pwr = get_pwr.and_then(|f| {
                let mut mw = 0u32;
                (f(dev, &mut mw) == NVML_SUCCESS).then_some(mw as f64 / 1000.0)
            });
            let pwr_lim = get_pwr_lim.and_then(|f| {
                let mut mw = 0u32;
                (f(dev, &mut mw) == NVML_SUCCESS).then_some(mw as f64 / 1000.0)
            });

            let mut by_pid: HashMap<u32, GpuProcessUsage> = HashMap::new();
            let mut collect_procs =
                |func: Option<
                    unsafe extern "C" fn(*mut c_void, *mut c_uint, *mut NvmlProcessInfoV2) -> c_int,
                >,
                 kind: &str| {
                    let Some(f) = func else { return };
                    let mut n = 0u32;
                    let rc = f(dev, &mut n, std::ptr::null_mut());
                    if rc == NVML_ERROR_INSUFFICIENT_SIZE && n > 0 {
                        let cap = (n as usize).saturating_add(16);
                        let mut buf = vec![NvmlProcessInfoV2::default(); cap];
                        let mut actual = cap as u32;
                        if f(dev, &mut actual, buf.as_mut_ptr()) == NVML_SUCCESS {
                            for p in buf.into_iter().take(actual as usize) {
                                let mem = (p.used_gpu_memory != NVML_VALUE_NOT_AVAILABLE)
                                    .then_some(p.used_gpu_memory);
                                by_pid
                                    .entry(p.pid)
                                    .and_modify(|e| {
                                        if e.kind != kind && e.kind != "gfx+comp" {
                                            e.kind = "gfx+comp".to_string();
                                        }
                                        if e.used_vram_bytes.is_none() {
                                            e.used_vram_bytes = mem;
                                        }
                                    })
                                    .or_insert_with(|| GpuProcessUsage {
                                        pid: p.pid,
                                        exe_name: pid_names.get(&p.pid).cloned(),
                                        used_vram_bytes: mem,
                                        kind: kind.to_string(),
                                    });
                            }
                        }
                    }
                };
            collect_procs(get_gfx_procs, "graphics");
            collect_procs(get_comp_procs, "compute");
            let mut processes: Vec<GpuProcessUsage> = by_pid.into_values().collect();
            processes.sort_by(|a, b| {
                b.used_vram_bytes
                    .unwrap_or(0)
                    .cmp(&a.used_vram_bytes.unwrap_or(0))
                    .then_with(|| a.pid.cmp(&b.pid))
            });

            devices.push(GpuDeviceInfo {
                index: idx,
                name,
                vendor_id: Some(0x10DE),
                device_id: None,
                driver_version: driver_ver.clone(),
                uuid,
                pci_bus_id,
                vram_total_bytes: mem.as_ref().map(|m| m.total).unwrap_or(0),
                vram_used_bytes: mem.as_ref().map(|m| m.used),
                vram_free_bytes: mem.as_ref().map(|m| m.free),
                vram_budget_bytes: None,
                dxgi_local_usage_bytes: None,
                dxgi_non_local_usage_bytes: None,
                dxgi_non_local_budget_bytes: None,
                bar1_total_bytes: bar1.as_ref().map(|b| b.bar1_total),
                bar1_used_bytes: bar1.as_ref().map(|b| b.bar1_used),
                graphics_clock_mhz: read_clk(NVML_CLOCK_GRAPHICS),
                sm_clock_mhz: read_clk(NVML_CLOCK_SM),
                memory_clock_mhz: read_clk(NVML_CLOCK_MEM),
                gpu_util_pct: util.as_ref().map(|u| u.gpu),
                mem_util_pct: util.as_ref().map(|u| u.memory),
                temperature_c: temp,
                power_watts: pwr,
                power_limit_watts: pwr_lim,
                processes,
            });
        }

        let _ = shutdown();
        Some((driver_ver, devices))
    }
}

fn fill_d3dkmt_per_pid_vram(target_luid: LUID, procs: &mut [GpuProcessUsage]) {
    unsafe {
        let mut enum_info = D3DKMT_ENUMADAPTERS2::default();
        if D3DKMTEnumAdapters2(&mut enum_info).0 != 0 || enum_info.NumAdapters == 0 {
            return;
        }
        let mut adapters = vec![D3DKMT_ADAPTERINFO::default(); enum_info.NumAdapters as usize];
        enum_info.pAdapters = adapters.as_mut_ptr();
        if D3DKMTEnumAdapters2(&mut enum_info).0 != 0 {
            return;
        }
        let mut target_handle = 0u32;
        for a in &adapters {
            if a.AdapterLuid.LowPart == target_luid.LowPart
                && a.AdapterLuid.HighPart == target_luid.HighPart
            {
                target_handle = a.hAdapter;
            } else if a.hAdapter != 0 {
                let _ = D3DKMTCloseAdapter(&D3DKMT_CLOSEADAPTER {
                    hAdapter: a.hAdapter,
                });
            }
        }
        if target_handle == 0 {
            return;
        }
        for p in procs.iter_mut() {
            if p.used_vram_bytes.is_some() {
                continue;
            }
            if let Ok(hproc) = OpenProcess(PROCESS_QUERY_INFORMATION, false, p.pid) {
                let mut q = D3DKMT_QUERYVIDEOMEMORYINFO {
                    hProcess: hproc,
                    hAdapter: target_handle,
                    MemorySegmentGroup: D3DKMT_MEMORY_SEGMENT_GROUP_LOCAL,
                    ..Default::default()
                };
                if D3DKMTQueryVideoMemoryInfo(&mut q).0 == 0 {
                    p.used_vram_bytes = Some(q.CurrentUsage);
                }
                let _ = CloseHandle(hproc);
            }
        }
        let _ = D3DKMTCloseAdapter(&D3DKMT_CLOSEADAPTER {
            hAdapter: target_handle,
        });
    }
}

fn snapshot_process_names() -> HashMap<u32, String> {
    let mut map = HashMap::new();
    let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return map;
    };
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    if unsafe { Process32FirstW(snap, &mut entry).is_ok() } {
        loop {
            let len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
            map.insert(entry.th32ProcessID, name);
            if unsafe { Process32NextW(snap, &mut entry).is_err() } {
                break;
            }
        }
    }
    unsafe {
        let _ = CloseHandle(snap);
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queries_local_gpus_readonly() {
        let rep = query_gpus().unwrap();
        assert!(!rep.gpus.is_empty(), "expected at least one GPU adapter");
        assert!(rep.gpus[0].vram_total_bytes > 0);
    }
}
