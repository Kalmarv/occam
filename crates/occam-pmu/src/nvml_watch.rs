//! Layer A — Native NVML + DXGI continuous GPU telemetry (zero admin, zero external SDK).
//!
//! Dynamically loads `nvml.dll` and DXGI `IDXGIAdapter3` (+ `D3DKMT` for optional per-PID VRAM)
//! directly via Windows C/COM ABIs — zero wrapping of `nvidia-smi`.

#![allow(unsafe_op_in_unsafe_fn)]

use std::collections::BTreeMap;
use std::ffi::{CStr, OsStr, c_char, c_int, c_uint, c_ulonglong, c_void};
use std::os::windows::ffi::OsStrExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use windows::Wdk::Graphics::Direct3D::{
    D3DKMT_ADAPTERINFO, D3DKMT_CLOSEADAPTER, D3DKMT_ENUMADAPTERS2,
    D3DKMT_MEMORY_SEGMENT_GROUP_LOCAL, D3DKMT_MEMORY_SEGMENT_GROUP_NON_LOCAL,
    D3DKMT_QUERYVIDEOMEMORYINFO, D3DKMTCloseAdapter, D3DKMTEnumAdapters2,
    D3DKMTQueryVideoMemoryInfo,
};
use windows::Win32::Foundation::{CloseHandle, FreeLibrary, HMODULE, LUID};
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, DXGI_ADAPTER_FLAG_SOFTWARE, DXGI_MEMORY_SEGMENT_GROUP_LOCAL,
    DXGI_MEMORY_SEGMENT_GROUP_NON_LOCAL, DXGI_QUERY_VIDEO_MEMORY_INFO, IDXGIAdapter3,
    IDXGIFactory4,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION};
use windows::core::{Interface, PCSTR, PCWSTR};

use crate::proc_watch::{ProcSample, ProcSummary, ProcessWatcher, resolve_best_descendant};
use crate::stats::{IdleGapStats, SeriesStats};

const NVML_SUCCESS: c_int = 0;
const NVML_CLOCK_GRAPHICS: c_uint = 0;
const NVML_CLOCK_SM: c_uint = 1;
const NVML_CLOCK_MEM: c_uint = 2;
const NVML_TEMPERATURE_GPU: c_uint = 0;
const NVML_PCIE_UTIL_TX_BYTES: c_uint = 0;
const NVML_PCIE_UTIL_RX_BYTES: c_uint = 1;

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

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WatchOptions {
    pub device_index: u32,
    pub interval_ms: u64,
    pub delay_ms: u64,
    pub duration_ms: u64,
    pub pid: Option<u32>,
    #[serde(default)]
    pub follow_child: bool,
    #[serde(default)]
    pub exe_name: Option<String>,
    pub include_samples: bool,
}

impl Default for WatchOptions {
    fn default() -> Self {
        Self {
            device_index: 0,
            interval_ms: 20,
            delay_ms: 0,
            duration_ms: 2000,
            pid: None,
            follow_child: false,
            exe_name: None,
            include_samples: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NvmlSample {
    pub ts_qpc: i64,
    pub elapsed_ms: f64,
    pub sm_util_pct: Option<u32>,
    pub mem_util_pct: Option<u32>,
    pub pcie_rx_gb_s: Option<f64>,
    pub pcie_tx_gb_s: Option<f64>,
    pub pcie_rx_pct_link: Option<f64>,
    pub pcie_tx_pct_link: Option<f64>,
    pub graphics_clock_mhz: Option<u32>,
    pub sm_clock_mhz: Option<u32>,
    pub memory_clock_mhz: Option<u32>,
    pub power_watts: Option<f64>,
    pub temperature_c: Option<u32>,
    pub throttle_mask: Option<u64>,
    pub vram_used_mib: Option<f64>,
    pub vram_budget_mib: Option<f64>,
    pub bar1_used_mib: Option<f64>,
    pub dxgi_non_local_used_mib: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid_vram_mib: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid_non_local_mib: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proc: Option<ProcSample>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct NvmlSummary {
    pub sm_util_pct: SeriesStats,
    pub mem_util_pct: SeriesStats,
    pub pcie_rx_gb_s: SeriesStats,
    pub pcie_tx_gb_s: SeriesStats,
    pub pcie_rx_pct_link: SeriesStats,
    pub pcie_tx_pct_link: SeriesStats,
    pub graphics_clock_mhz: SeriesStats,
    pub sm_clock_mhz: SeriesStats,
    pub memory_clock_mhz: SeriesStats,
    pub power_watts: SeriesStats,
    pub temperature_c: SeriesStats,
    pub vram_used_mib: SeriesStats,
    pub vram_budget_mib: SeriesStats,
    pub bar1_used_mib: SeriesStats,
    pub dxgi_non_local_used_mib: SeriesStats,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid_vram_mib: Option<SeriesStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid_non_local_mib: Option<SeriesStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle_gaps: Option<IdleGapStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proc: Option<ProcSummary>,
    pub throttle_reason_counts: BTreeMap<String, usize>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct NvmlWatchReport {
    pub nvml_available: bool,
    pub device_index: u32,
    pub device_name: String,
    pub driver_version: Option<String>,
    pub vram_total_mib: f64,
    pub bar1_total_mib: Option<f64>,
    pub power_limit_watts: Option<f64>,
    pub pcie_curr_gen: Option<u32>,
    pub pcie_curr_width: Option<u32>,
    pub pcie_max_gen: Option<u32>,
    pub pcie_max_width: Option<u32>,
    pub pcie_max_link_gb_s: Option<f64>,
    pub sample_interval_ms: u64,
    pub duration_ms: f64,
    pub sample_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub followed_from_pid: Option<u32>,
    pub summary: NvmlSummary,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub samples: Vec<NvmlSample>,
}

/// Theoretical unidirectional PCIe payload bandwidth (GB/s) for a given generation and lane width.
pub fn pcie_theoretical_gb_s(pcie_gen: u32, width: u32) -> Option<f64> {
    if width == 0 {
        return None;
    }
    let per_lane_gb_s = match pcie_gen {
        1 => 0.250,   // 2.5 GT/s * 8/10
        2 => 0.500,   // 5.0 GT/s * 8/10
        3 => 0.9846,  // 8.0 GT/s * 128/130
        4 => 1.9692,  // 16.0 GT/s * 128/130 (~31.508 GB/s @ x16)
        5 => 3.9385,  // 32.0 GT/s * 128/130 (~63.015 GB/s @ x16)
        6 => 7.563,   // 64.0 GT/s PAM4 FLIT
        _ => return None,
    };
    Some(per_lane_gb_s * width as f64)
}

/// Decode NVIDIA `nvmlClocksEventReasons` bitmask into human-readable labels.
pub fn decode_throttle_reasons(mask: u64) -> Vec<&'static str> {
    let mut out = Vec::new();
    let bits: &[(u64, &'static str)] = &[
        (0x0000_0000_0000_0001, "GpuIdle"),
        (0x0000_0000_0000_0002, "ApplicationsClocksSetting"),
        (0x0000_0000_0000_0004, "SwPowerCap"),
        (0x0000_0000_0000_0008, "HwSlowdown"),
        (0x0000_0000_0000_0010, "SyncBoost"),
        (0x0000_0000_0000_0020, "SwThermalSlowdown"),
        (0x0000_0000_0000_0040, "HwThermalSlowdown"),
        (0x0000_0000_0000_0080, "HwPowerBrakeSlowdown"),
        (0x0000_0000_0000_0100, "DisplayClockSetting"),
    ];
    for &(bit, name) in bits {
        if (mask & bit) != 0 {
            out.push(name);
        }
    }
    out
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
    let mut candidates: Vec<String> = vec!["nvml.dll".to_string()];
    if let Ok(sysroot) = std::env::var("SystemRoot") {
        candidates.push(format!(r"{sysroot}\System32\nvml.dll"));
    }
    if let Ok(pf) = std::env::var("ProgramFiles") {
        candidates.push(format!(r"{pf}\NVIDIA Corporation\NVSMI\nvml.dll"));
    }
    for c in candidates {
        let wide: Vec<u16> = OsStr::new(&c)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        if let Ok(h) = unsafe { LoadLibraryW(PCWSTR(wide.as_ptr())) } {
            return Some(LibGuard(h));
        }
    }
    None
}

unsafe fn get_fn<T>(lib: HMODULE, name: PCSTR) -> Option<T> {
    let p = GetProcAddress(lib, name)?;
    Some(std::mem::transmute_copy(&p))
}

struct NvmlHandle {
    _lib: LibGuard,
    shutdown: unsafe extern "C" fn() -> c_int,
    dev: *mut c_void,
    name: String,
    driver_version: Option<String>,
    vram_total_bytes: u64,
    bar1_total_bytes: Option<u64>,
    power_limit_watts: Option<f64>,
    pcie_curr_gen: Option<u32>,
    pcie_curr_width: Option<u32>,
    pcie_max_gen: Option<u32>,
    pcie_max_width: Option<u32>,
    get_mem: Option<unsafe extern "C" fn(*mut c_void, *mut NvmlMemory) -> c_int>,
    get_bar1: Option<unsafe extern "C" fn(*mut c_void, *mut NvmlBar1Memory) -> c_int>,
    get_clk: Option<unsafe extern "C" fn(*mut c_void, c_uint, *mut c_uint) -> c_int>,
    get_util: Option<unsafe extern "C" fn(*mut c_void, *mut NvmlUtilization) -> c_int>,
    get_temp: Option<unsafe extern "C" fn(*mut c_void, c_uint, *mut c_uint) -> c_int>,
    get_pwr: Option<unsafe extern "C" fn(*mut c_void, *mut c_uint) -> c_int>,
    get_pcie: Option<unsafe extern "C" fn(*mut c_void, c_uint, *mut c_uint) -> c_int>,
    get_clocks_reasons:
        Option<unsafe extern "C" fn(*mut c_void, *mut c_ulonglong) -> c_int>,
}

impl Drop for NvmlHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = (self.shutdown)();
        }
    }
}

impl NvmlHandle {
    fn open(device_index: u32) -> Option<Self> {
        let lib = load_nvml()?;
        unsafe {
            let init: unsafe extern "C" fn() -> c_int =
                get_fn(lib.0, windows::core::s!("nvmlInit_v2"))
                    .or_else(|| get_fn(lib.0, windows::core::s!("nvmlInit")))?;
            let shutdown: unsafe extern "C" fn() -> c_int =
                get_fn(lib.0, windows::core::s!("nvmlShutdown"))?;
            if init() != NVML_SUCCESS {
                return None;
            }
            let get_handle: unsafe extern "C" fn(c_uint, *mut *mut c_void) -> c_int =
                match get_fn(lib.0, windows::core::s!("nvmlDeviceGetHandleByIndex_v2")) {
                    Some(f) => f,
                    None => {
                        let _ = shutdown();
                        return None;
                    }
                };
            let mut dev: *mut c_void = std::ptr::null_mut();
            if get_handle(device_index, &mut dev) != NVML_SUCCESS || dev.is_null() {
                let _ = shutdown();
                return None;
            }

            let driver_version = get_fn::<unsafe extern "C" fn(*mut c_char, c_uint) -> c_int>(
                lib.0,
                windows::core::s!("nvmlSystemGetDriverVersion"),
            )
            .and_then(|f| {
                let mut buf = [0u8; 80];
                (f(buf.as_mut_ptr() as *mut c_char, buf.len() as c_uint) == NVML_SUCCESS)
                    .then(|| {
                        CStr::from_bytes_until_nul(&buf)
                            .ok()
                            .map(|c| c.to_string_lossy().into_owned())
                    })
                    .flatten()
            });

            let name = get_fn::<unsafe extern "C" fn(*mut c_void, *mut c_char, c_uint) -> c_int>(
                lib.0,
                windows::core::s!("nvmlDeviceGetName"),
            )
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
            .unwrap_or_else(|| format!("NVIDIA GPU #{device_index}"));

            let get_mem: Option<unsafe extern "C" fn(*mut c_void, *mut NvmlMemory) -> c_int> =
                get_fn(lib.0, windows::core::s!("nvmlDeviceGetMemoryInfo"));
            let get_bar1: Option<
                unsafe extern "C" fn(*mut c_void, *mut NvmlBar1Memory) -> c_int,
            > = get_fn(lib.0, windows::core::s!("nvmlDeviceGetBAR1MemoryInfo"));
            let get_clk: Option<unsafe extern "C" fn(*mut c_void, c_uint, *mut c_uint) -> c_int> =
                get_fn(lib.0, windows::core::s!("nvmlDeviceGetClockInfo"));
            let get_util: Option<
                unsafe extern "C" fn(*mut c_void, *mut NvmlUtilization) -> c_int,
            > = get_fn(lib.0, windows::core::s!("nvmlDeviceGetUtilizationRates"));
            let get_temp: Option<
                unsafe extern "C" fn(*mut c_void, c_uint, *mut c_uint) -> c_int,
            > = get_fn(lib.0, windows::core::s!("nvmlDeviceGetTemperature"));
            let get_pwr: Option<unsafe extern "C" fn(*mut c_void, *mut c_uint) -> c_int> =
                get_fn(lib.0, windows::core::s!("nvmlDeviceGetPowerUsage"));
            let get_pwr_lim: Option<unsafe extern "C" fn(*mut c_void, *mut c_uint) -> c_int> =
                get_fn(lib.0, windows::core::s!("nvmlDeviceGetPowerManagementLimit"));
            let get_pcie: Option<
                unsafe extern "C" fn(*mut c_void, c_uint, *mut c_uint) -> c_int,
            > = get_fn(lib.0, windows::core::s!("nvmlDeviceGetPcieThroughput"));
            let get_clocks_reasons: Option<
                unsafe extern "C" fn(*mut c_void, *mut c_ulonglong) -> c_int,
            > = get_fn(
                lib.0,
                windows::core::s!("nvmlDeviceGetCurrentClocksEventReasons"),
            )
            .or_else(|| {
                get_fn(
                    lib.0,
                    windows::core::s!("nvmlDeviceGetCurrentClocksThrottleReasons"),
                )
            });

            let read_u32 = |sym: PCSTR| -> Option<u32> {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_uint) -> c_int =
                    get_fn(lib.0, sym)?;
                let mut v = 0u32;
                (f(dev, &mut v) == NVML_SUCCESS).then_some(v)
            };

            let vram_total_bytes = get_mem
                .and_then(|f| {
                    let mut m = NvmlMemory::default();
                    (f(dev, &mut m) == NVML_SUCCESS).then_some(m.total)
                })
                .unwrap_or(0);
            let bar1_total_bytes = get_bar1.and_then(|f| {
                let mut b = NvmlBar1Memory::default();
                (f(dev, &mut b) == NVML_SUCCESS).then_some(b.bar1_total)
            });
            let power_limit_watts = get_pwr_lim.and_then(|f| {
                let mut mw = 0u32;
                (f(dev, &mut mw) == NVML_SUCCESS).then_some(mw as f64 / 1000.0)
            });

            let pcie_curr_gen =
                read_u32(windows::core::s!("nvmlDeviceGetCurrPcieLinkGeneration"));
            let pcie_curr_width = read_u32(windows::core::s!("nvmlDeviceGetCurrPcieLinkWidth"));
            let pcie_max_gen = read_u32(windows::core::s!("nvmlDeviceGetMaxPcieLinkGeneration"));
            let pcie_max_width = read_u32(windows::core::s!("nvmlDeviceGetMaxPcieLinkWidth"));

            Some(Self {
                _lib: lib,
                shutdown,
                dev,
                name,
                driver_version,
                vram_total_bytes,
                bar1_total_bytes,
                power_limit_watts,
                pcie_curr_gen,
                pcie_curr_width,
                pcie_max_gen,
                pcie_max_width,
                get_mem,
                get_bar1,
                get_clk,
                get_util,
                get_temp,
                get_pwr,
                get_pcie,
                get_clocks_reasons,
            })
        }
    }
}

struct DxgiAdapterHandle {
    adapter: IDXGIAdapter3,
    name: String,
    luid: LUID,
    dedicated_vram_bytes: u64,
}

fn find_dxgi_adapter(preferred_name: Option<&str>, index: u32) -> Option<DxgiAdapterHandle> {
    let factory = unsafe { CreateDXGIFactory1::<IDXGIFactory4>().ok()? };
    let mut matches = Vec::new();
    let mut idx = 0u32;
    while let Ok(a1) = unsafe { factory.EnumAdapters1(idx) } {
        idx += 1;
        let Ok(desc) = (unsafe { a1.GetDesc1() }) else {
            continue;
        };
        if (desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32) != 0 {
            continue;
        }
        let Ok(a3) = a1.cast::<IDXGIAdapter3>() else {
            continue;
        };
        let len = desc
            .Description
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(desc.Description.len());
        let name = String::from_utf16_lossy(&desc.Description[..len]);
        matches.push(DxgiAdapterHandle {
            adapter: a3,
            name,
            luid: desc.AdapterLuid,
            dedicated_vram_bytes: desc.DedicatedVideoMemory as u64,
        });
    }
    if let Some(target) = preferred_name
        && let Some(pos) = matches.iter().position(|m| {
            m.name.eq_ignore_ascii_case(target)
                || target.contains(&m.name)
                || m.name.contains(target)
        })
    {
        return Some(matches.swap_remove(pos));
    }
    if (index as usize) < matches.len() {
        return Some(matches.swap_remove(index as usize));
    }
    matches.into_iter().next()
}

struct D3dkmtAdapterGuard(u32);
impl Drop for D3dkmtAdapterGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                let _ = D3DKMTCloseAdapter(&D3DKMT_CLOSEADAPTER { hAdapter: self.0 });
            }
        }
    }
}

fn open_d3dkmt_adapter(target_luid: LUID) -> Option<D3dkmtAdapterGuard> {
    unsafe {
        let mut enum_info = D3DKMT_ENUMADAPTERS2::default();
        if D3DKMTEnumAdapters2(&mut enum_info).0 != 0 || enum_info.NumAdapters == 0 {
            return None;
        }
        let mut adapters = vec![D3DKMT_ADAPTERINFO::default(); enum_info.NumAdapters as usize];
        enum_info.pAdapters = adapters.as_mut_ptr();
        if D3DKMTEnumAdapters2(&mut enum_info).0 != 0 {
            return None;
        }
        let mut found = 0u32;
        for a in &adapters {
            if a.AdapterLuid.LowPart == target_luid.LowPart
                && a.AdapterLuid.HighPart == target_luid.HighPart
            {
                found = a.hAdapter;
            } else if a.hAdapter != 0 {
                let _ = D3DKMTCloseAdapter(&D3DKMT_CLOSEADAPTER {
                    hAdapter: a.hAdapter,
                });
            }
        }
        (found != 0).then_some(D3dkmtAdapterGuard(found))
    }
}

fn query_pid_vram_d3dkmt(adapter_handle: u32, pid: u32) -> (Option<f64>, Option<f64>) {
    let mib = |b: u64| b as f64 / (1024.0 * 1024.0);
    unsafe {
        let Ok(hproc) = OpenProcess(PROCESS_QUERY_INFORMATION, false, pid) else {
            return (None, None);
        };
        let mut q_local = D3DKMT_QUERYVIDEOMEMORYINFO {
            hProcess: hproc,
            hAdapter: adapter_handle,
            MemorySegmentGroup: D3DKMT_MEMORY_SEGMENT_GROUP_LOCAL,
            ..Default::default()
        };
        let local = (D3DKMTQueryVideoMemoryInfo(&mut q_local).0 == 0)
            .then(|| mib(q_local.CurrentUsage));

        let mut q_non_local = D3DKMT_QUERYVIDEOMEMORYINFO {
            hProcess: hproc,
            hAdapter: adapter_handle,
            MemorySegmentGroup: D3DKMT_MEMORY_SEGMENT_GROUP_NON_LOCAL,
            ..Default::default()
        };
        let non_local = (D3DKMTQueryVideoMemoryInfo(&mut q_non_local).0 == 0)
            .then(|| mib(q_non_local.CurrentUsage));

        let _ = CloseHandle(hproc);
        (local, non_local)
    }
}

/// Sample NVML + DXGI continuously until `duration_ms` elapses or `stop_flag` becomes `true`.
pub fn watch_nvml(
    opts: &WatchOptions,
    stop_flag: Option<Arc<AtomicBool>>,
) -> Result<NvmlWatchReport> {
    watch_nvml_streaming(opts, stop_flag, None::<fn(&NvmlSample)>)
}

/// Same as [`watch_nvml`], invoking `on_sample` after each 20 ms tick for crash-safe streaming.
pub fn watch_nvml_streaming<F>(
    opts: &WatchOptions,
    stop_flag: Option<Arc<AtomicBool>>,
    mut on_sample: Option<F>,
) -> Result<NvmlWatchReport>
where
    F: FnMut(&NvmlSample),
{
    let nvml = NvmlHandle::open(opts.device_index);
    let dxgi = find_dxgi_adapter(nvml.as_ref().map(|n| n.name.as_str()), opts.device_index);
    if nvml.is_none() && dxgi.is_none() {
        anyhow::bail!("neither nvml.dll nor a hardware DXGI adapter is available");
    }

    let root_pid = opts.pid;
    let d3dkmt = root_pid.and_then(|_| dxgi.as_ref().and_then(|d| open_d3dkmt_adapter(d.luid)));

    if opts.delay_ms > 0 {
        let delay_end = Instant::now() + Duration::from_millis(opts.delay_ms);
        while Instant::now() < delay_end {
            if stop_flag
                .as_ref()
                .is_some_and(|f| f.load(Ordering::Relaxed))
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    let mut active_pid = root_pid;
    let mut followed_from_pid: Option<u32> = None;
    let mut active_switch_sample_idx: usize = 0;

    if opts.follow_child
        && let Some(rpid) = root_pid
    {
        let resolved = resolve_best_descendant(
            rpid,
            opts.exe_name.as_deref(),
            true,
            d3dkmt.as_ref().map(|d| d.0),
        );
        if resolved.pid != rpid {
            active_pid = Some(resolved.pid);
            followed_from_pid = Some(rpid);
        }
    }
    let mut proc_watcher = active_pid.and_then(ProcessWatcher::open);
    let mut last_follow_scan = Instant::now();

    let pcie_max_link_gb_s = nvml.as_ref().and_then(|n| {
        let pcie_gen = n.pcie_max_gen.or(n.pcie_curr_gen)?;
        let width = n.pcie_max_width.or(n.pcie_curr_width)?;
        pcie_theoretical_gb_s(pcie_gen, width)
    });

    let mib = |b: u64| b as f64 / (1024.0 * 1024.0);
    let interval = Duration::from_millis(opts.interval_ms.max(5));
    let qpc_freq = occam_timeline::qpc_freq();
    let start_qpc = occam_timeline::qpc_now();
    let start = Instant::now();
    let deadline = if opts.duration_ms > 0 {
        Some(start + Duration::from_millis(opts.duration_ms))
    } else {
        None
    };

    let mut samples = Vec::new();
    let mut throttle_counts: BTreeMap<String, usize> = BTreeMap::new();

    loop {
        let now = Instant::now();
        let ts_qpc = occam_timeline::qpc_now();
        let elapsed_ms = occam_timeline::qpc_delta_to_ms(ts_qpc - start_qpc, qpc_freq);

        let mut s = NvmlSample {
            ts_qpc,
            elapsed_ms,
            sm_util_pct: None,
            mem_util_pct: None,
            pcie_rx_gb_s: None,
            pcie_tx_gb_s: None,
            pcie_rx_pct_link: None,
            pcie_tx_pct_link: None,
            graphics_clock_mhz: None,
            sm_clock_mhz: None,
            memory_clock_mhz: None,
            power_watts: None,
            temperature_c: None,
            throttle_mask: None,
            vram_used_mib: None,
            vram_budget_mib: None,
            bar1_used_mib: None,
            dxgi_non_local_used_mib: None,
            pid_vram_mib: None,
            pid_non_local_mib: None,
            proc: None,
        };

        if let Some(ref n) = nvml {
            unsafe {
                if let Some(f) = n.get_util {
                    let mut u = NvmlUtilization::default();
                    if f(n.dev, &mut u) == NVML_SUCCESS {
                        s.sm_util_pct = Some(u.gpu);
                        s.mem_util_pct = Some(u.memory);
                    }
                }
                if let Some(f) = n.get_pcie {
                    let mut rx_kb = 0u32;
                    if f(n.dev, NVML_PCIE_UTIL_RX_BYTES, &mut rx_kb) == NVML_SUCCESS {
                        // NVML returns KB/s (1024 B/s -> decimal GB/s = KB * 1024 / 1e9)
                        let gb_s = (rx_kb as f64) * 1024.0 / 1e9;
                        s.pcie_rx_gb_s = Some(gb_s);
                        if let Some(peak) = pcie_max_link_gb_s {
                            s.pcie_rx_pct_link = Some((gb_s / peak) * 100.0);
                        }
                    }
                    let mut tx_kb = 0u32;
                    if f(n.dev, NVML_PCIE_UTIL_TX_BYTES, &mut tx_kb) == NVML_SUCCESS {
                        let gb_s = (tx_kb as f64) * 1024.0 / 1e9;
                        s.pcie_tx_gb_s = Some(gb_s);
                        if let Some(peak) = pcie_max_link_gb_s {
                            s.pcie_tx_pct_link = Some((gb_s / peak) * 100.0);
                        }
                    }
                }
                if let Some(f) = n.get_clk {
                    let mut v = 0u32;
                    if f(n.dev, NVML_CLOCK_GRAPHICS, &mut v) == NVML_SUCCESS {
                        s.graphics_clock_mhz = Some(v);
                    }
                    if f(n.dev, NVML_CLOCK_SM, &mut v) == NVML_SUCCESS {
                        s.sm_clock_mhz = Some(v);
                    }
                    if f(n.dev, NVML_CLOCK_MEM, &mut v) == NVML_SUCCESS {
                        s.memory_clock_mhz = Some(v);
                    }
                }
                if let Some(f) = n.get_pwr {
                    let mut mw = 0u32;
                    if f(n.dev, &mut mw) == NVML_SUCCESS {
                        s.power_watts = Some(mw as f64 / 1000.0);
                    }
                }
                if let Some(f) = n.get_temp {
                    let mut t = 0u32;
                    if f(n.dev, NVML_TEMPERATURE_GPU, &mut t) == NVML_SUCCESS {
                        s.temperature_c = Some(t);
                    }
                }
                if let Some(f) = n.get_clocks_reasons {
                    let mut mask = 0u64;
                    if f(n.dev, &mut mask) == NVML_SUCCESS {
                        s.throttle_mask = Some(mask);
                        for reason in decode_throttle_reasons(mask) {
                            *throttle_counts.entry(reason.to_string()).or_insert(0) += 1;
                        }
                    }
                }
                if let Some(f) = n.get_mem {
                    let mut m = NvmlMemory::default();
                    if f(n.dev, &mut m) == NVML_SUCCESS {
                        s.vram_used_mib = Some(mib(m.used));
                    }
                }
                if let Some(f) = n.get_bar1 {
                    let mut b = NvmlBar1Memory::default();
                    if f(n.dev, &mut b) == NVML_SUCCESS {
                        s.bar1_used_mib = Some(mib(b.bar1_used));
                    }
                }
            }
        }

        if let Some(ref d) = dxgi {
            let mut local = DXGI_QUERY_VIDEO_MEMORY_INFO::default();
            let mut non_local = DXGI_QUERY_VIDEO_MEMORY_INFO::default();
            unsafe {
                if d.adapter
                    .QueryVideoMemoryInfo(0, DXGI_MEMORY_SEGMENT_GROUP_LOCAL, &mut local)
                    .is_ok()
                {
                    s.vram_budget_mib = Some(mib(local.Budget));
                    if s.vram_used_mib.is_none() {
                        s.vram_used_mib = Some(mib(local.CurrentUsage));
                    }
                }
                if d.adapter
                    .QueryVideoMemoryInfo(0, DXGI_MEMORY_SEGMENT_GROUP_NON_LOCAL, &mut non_local)
                    .is_ok()
                {
                    s.dxgi_non_local_used_mib = Some(mib(non_local.CurrentUsage));
                }
            }
        }

        if opts.follow_child
            && let Some(rpid) = root_pid
        {
            let scan_interval = if active_pid == Some(rpid) {
                Duration::from_millis(200)
            } else {
                Duration::from_millis(500)
            };
            if last_follow_scan.elapsed() >= scan_interval {
                last_follow_scan = Instant::now();
                let resolved = resolve_best_descendant(
                    rpid,
                    opts.exe_name.as_deref(),
                    true,
                    d3dkmt.as_ref().map(|d| d.0),
                );
                if resolved.pid != active_pid.unwrap_or(rpid) {
                    active_pid = Some(resolved.pid);
                    followed_from_pid = (resolved.pid != rpid).then_some(rpid);
                    proc_watcher = ProcessWatcher::open(resolved.pid);
                    active_switch_sample_idx = samples.len();
                }
            }
        }

        if let (Some(pid), Some(dk)) = (active_pid, d3dkmt.as_ref()) {
            let (l, nl) = query_pid_vram_d3dkmt(dk.0, pid);
            s.pid_vram_mib = l;
            s.pid_non_local_mib = nl;
        }
        if let Some(ref mut pw) = proc_watcher {
            s.proc = pw.sample(elapsed_ms);
        }

        if let Some(ref mut cb) = on_sample {
            cb(&s);
        }
        samples.push(s);

        if stop_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Relaxed))
        {
            break;
        }
        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            break;
        }

        let next_tick = now + interval;
        let sleep_dur = next_tick.saturating_duration_since(Instant::now());
        if !sleep_dur.is_zero() {
            let capped = deadline
                .map(|dl| sleep_dur.min(dl.saturating_duration_since(Instant::now())))
                .unwrap_or(sleep_dur);
            if !capped.is_zero() {
                std::thread::sleep(capped);
            }
        }
    }

    let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
    let active_mask: Vec<bool> = samples
        .iter()
        .map(|s| s.sm_util_pct.unwrap_or(0) >= 5 || s.pcie_rx_gb_s.unwrap_or(0.0) >= 0.5)
        .collect();
    let has_active = active_mask.iter().any(|&a| a);
    let mask_opt = has_active.then_some(active_mask.as_slice());

    let collect_opt = |f: fn(&NvmlSample) -> Option<f64>| -> SeriesStats {
        let mut vals = Vec::with_capacity(samples.len());
        let mut mask = Vec::with_capacity(samples.len());
        for (i, s) in samples.iter().enumerate() {
            if let Some(v) = f(s) {
                vals.push(v);
                mask.push(active_mask[i]);
            }
        }
        SeriesStats::from_values_with_active(&vals, has_active.then_some(mask.as_slice()))
    };
    let _ = mask_opt;

    let sm_timeline: Vec<(f64, f64)> = samples
        .iter()
        .filter_map(|s| s.sm_util_pct.map(|u| (s.elapsed_ms, u as f64)))
        .collect();
    let idle_gaps =
        IdleGapStats::from_elapsed_timeline(&sm_timeline, opts.interval_ms.max(5) as f64, 5.0);
    let proc_summary = proc_watcher.and_then(ProcessWatcher::finish);

    let collect_pid_opt = |f: fn(&NvmlSample) -> Option<f64>| -> SeriesStats {
        let start_idx = active_switch_sample_idx.min(samples.len());
        let mut vals = Vec::with_capacity(samples.len().saturating_sub(start_idx));
        let mut mask = Vec::with_capacity(samples.len().saturating_sub(start_idx));
        for (i, s) in samples.iter().enumerate().skip(start_idx) {
            if let Some(v) = f(s) {
                vals.push(v);
                mask.push(active_mask[i]);
            }
        }
        SeriesStats::from_values_with_active(&vals, has_active.then_some(mask.as_slice()))
    };

    let summary = NvmlSummary {
        sm_util_pct: collect_opt(|s| s.sm_util_pct.map(|v| v as f64)),
        mem_util_pct: collect_opt(|s| s.mem_util_pct.map(|v| v as f64)),
        pcie_rx_gb_s: collect_opt(|s| s.pcie_rx_gb_s),
        pcie_tx_gb_s: collect_opt(|s| s.pcie_tx_gb_s),
        pcie_rx_pct_link: collect_opt(|s| s.pcie_rx_pct_link),
        pcie_tx_pct_link: collect_opt(|s| s.pcie_tx_pct_link),
        graphics_clock_mhz: collect_opt(|s| s.graphics_clock_mhz.map(|v| v as f64)),
        sm_clock_mhz: collect_opt(|s| s.sm_clock_mhz.map(|v| v as f64)),
        memory_clock_mhz: collect_opt(|s| s.memory_clock_mhz.map(|v| v as f64)),
        power_watts: collect_opt(|s| s.power_watts),
        temperature_c: collect_opt(|s| s.temperature_c.map(|v| v as f64)),
        vram_used_mib: collect_opt(|s| s.vram_used_mib),
        vram_budget_mib: collect_opt(|s| s.vram_budget_mib),
        bar1_used_mib: collect_opt(|s| s.bar1_used_mib),
        dxgi_non_local_used_mib: collect_opt(|s| s.dxgi_non_local_used_mib),
        pid_vram_mib: active_pid.map(|_| collect_pid_opt(|s| s.pid_vram_mib)),
        pid_non_local_mib: active_pid.map(|_| collect_pid_opt(|s| s.pid_non_local_mib)),
        idle_gaps,
        proc: proc_summary,
        throttle_reason_counts: throttle_counts,
    };

    let device_name = nvml
        .as_ref()
        .map(|n| n.name.clone())
        .or_else(|| dxgi.as_ref().map(|d| d.name.clone()))
        .unwrap_or_else(|| format!("GPU #{}", opts.device_index));

    let vram_total_mib = nvml
        .as_ref()
        .map(|n| mib(n.vram_total_bytes))
        .or_else(|| dxgi.as_ref().map(|d| mib(d.dedicated_vram_bytes)))
        .unwrap_or(0.0);

    let report = NvmlWatchReport {
        nvml_available: nvml.is_some(),
        device_index: opts.device_index,
        device_name,
        driver_version: nvml.as_ref().and_then(|n| n.driver_version.clone()),
        vram_total_mib,
        bar1_total_mib: nvml.as_ref().and_then(|n| n.bar1_total_bytes.map(mib)),
        power_limit_watts: nvml.as_ref().and_then(|n| n.power_limit_watts),
        pcie_curr_gen: nvml.as_ref().and_then(|n| n.pcie_curr_gen),
        pcie_curr_width: nvml.as_ref().and_then(|n| n.pcie_curr_width),
        pcie_max_gen: nvml.as_ref().and_then(|n| n.pcie_max_gen),
        pcie_max_width: nvml.as_ref().and_then(|n| n.pcie_max_width),
        pcie_max_link_gb_s,
        sample_interval_ms: opts.interval_ms,
        duration_ms,
        sample_count: samples.len(),
        pid: active_pid,
        followed_from_pid,
        summary,
        samples: if opts.include_samples {
            samples
        } else {
            Vec::new()
        },
    };
    Ok(report)
}

/// Spawn a child command and watch NVML + DXGI while it runs (or up to `duration_ms` if > 0).
pub fn watch_command(
    opts: &WatchOptions,
    cmd: &[std::ffi::OsString],
) -> Result<(NvmlWatchReport, i32)> {
    anyhow::ensure!(!cmd.is_empty(), "empty command");
    let mut child = std::process::Command::new(&cmd[0])
        .args(&cmd[1..])
        .spawn()
        .with_context(|| format!("failed to spawn {:?}", cmd[0]))?;
    let pid = child.id();
    let stop = Arc::new(AtomicBool::new(false));
    let mut watch_opts = opts.clone();
    watch_opts.pid = Some(pid);

    let stop_bg = stop.clone();
    let handle = std::thread::spawn(move || watch_nvml(&watch_opts, Some(stop_bg)));
    let status = child.wait().context("failed to wait on child process")?;
    stop.store(true, Ordering::Relaxed);
    let rep = handle
        .join()
        .map_err(|_| anyhow::anyhow!("nvml watch thread panicked"))??;
    Ok((rep, status.code().unwrap_or(-1)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pcie_peak_math() {
        let g4x16 = pcie_theoretical_gb_s(4, 16).unwrap();
        assert!((g4x16 - 31.5072).abs() < 0.05, "got {g4x16}");
        let g5x16 = pcie_theoretical_gb_s(5, 16).unwrap();
        assert!((g5x16 - 63.016).abs() < 0.05, "got {g5x16}");
    }

    #[test]
    fn decodes_throttle_bits() {
        let r = decode_throttle_reasons(0x0000_0000_0000_0045);
        assert_eq!(r, vec!["GpuIdle", "SwPowerCap", "HwThermalSlowdown"]);
    }
}
