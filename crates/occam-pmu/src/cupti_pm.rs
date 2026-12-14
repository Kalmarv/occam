//! Layer B — Native NVIDIA Hardware PMU Periodic Sampler via dynamic CUPTI (`cupti64_*.dll`).
//!
//! Directly calls `nvcuda.dll` + `cupti64_*.dll` (`cuptiPmSampling*` + `cuptiProfilerHost*`)
//! with ZERO wrapping of `nsys`, `ncu`, or `nvidia-smi`, and ZERO hardcoded user paths.
//!
//! Supports single-pass presets (`overview`, `memory`, `pcie`, `lmem`, `rt`) and automatic
//! time-multiplexed multi-pass sampling (`stalls`, `all`, or custom multi-pass metric lists)
//! with a background decode thread so hardware ring buffers never overflow.

#![allow(unsafe_op_in_unsafe_fn)]

use std::collections::BTreeMap;
use std::ffi::{CStr, CString, OsStr, c_char, c_int, c_uint, c_void};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{FreeLibrary, HMODULE};
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
    LoadLibraryExW, LoadLibraryW,
};
use windows::core::{PCSTR, PCWSTR};

use crate::stats::{IdleGapStats, SeriesStats};

/// Exact equivalent of NVIDIA's C macro `CUPTI_PROFILER_STRUCT_SIZE(type_, lastfield_)`:
/// `offset_of!(T, field) + size_of_field` (excludes trailing struct alignment padding!).
macro_rules! cupti_struct_size {
    ($ty:ty, $field:ident, $field_ty:ty) => {
        std::mem::offset_of!($ty, $field) + std::mem::size_of::<$field_ty>()
    };
}

// CUPTI result codes (from cupti_result.h)
pub const CUPTI_SUCCESS: c_int = 0;
pub const CUPTI_ERROR_INVALID_PARAMETER: c_int = 1;
pub const CUPTI_ERROR_INVALID_OPERATION: c_int = 7;
pub const CUPTI_ERROR_OUT_OF_MEMORY: c_int = 8;
pub const CUPTI_ERROR_HARDWARE: c_int = 9;
pub const CUPTI_ERROR_INVALID_METRIC_NAME: c_int = 17;
pub const CUPTI_ERROR_HARDWARE_BUSY: c_int = 26;
pub const CUPTI_ERROR_NOT_SUPPORTED: c_int = 27;
pub const CUPTI_ERROR_INSUFFICIENT_PRIVILEGES: c_int = 35;

// CUPTI enums
const CUPTI_PROFILER_TYPE_PM_SAMPLING: c_int = 1;
const CUPTI_PM_SAMPLING_TRIGGER_MODE_GPU_SYSCLK_INTERVAL: c_int = 0;
const CUPTI_PM_SAMPLING_TRIGGER_MODE_GPU_TIME_INTERVAL: c_int = 1;
const CUPTI_PM_SAMPLING_HW_APPEND_KEEP_OLDEST: c_int = 0;
const CUPTI_METRIC_TYPE_COUNT: c_int = 3;

#[repr(C)]
struct CuptiProfilerInitParams {
    struct_size: usize,
    p_priv: *mut c_void,
}

#[repr(C)]
struct CuptiDeviceGetChipNameParams {
    struct_size: usize,
    p_priv: *mut c_void,
    device_index: usize,
    p_chip_name: *const c_char,
}

#[repr(C)]
struct CuptiPmSamplingGetCounterAvailabilityParams {
    struct_size: usize,
    p_priv: *mut c_void,
    device_index: usize,
    counter_availability_image_size: usize,
    p_counter_availability_image: *mut u8,
}

#[repr(C)]
struct CuptiProfilerHostInitParams {
    struct_size: usize,
    p_priv: *mut c_void,
    profiler_type: c_int,
    p_chip_name: *const c_char,
    p_counter_availability_image: *const u8,
    p_host_object: *mut c_void,
}

#[repr(C)]
struct CuptiProfilerHostDeinitParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_host_object: *mut c_void,
}

#[repr(C)]
struct CuptiProfilerHostGetBaseMetricsParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_host_object: *mut c_void,
    metric_type: c_int,
    pp_metric_names: *mut *const c_char,
    num_metrics: usize,
}

#[repr(C)]
struct CuptiProfilerHostConfigAddMetricsParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_host_object: *mut c_void,
    pp_metric_names: *const *const c_char,
    num_metrics: usize,
}

#[repr(C)]
struct CuptiProfilerHostGetConfigImageSizeParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_host_object: *mut c_void,
    config_image_size: usize,
}

#[repr(C)]
struct CuptiProfilerHostGetConfigImageParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_host_object: *mut c_void,
    config_image_size: usize,
    p_config_image: *mut u8,
}

#[repr(C)]
struct CuptiProfilerHostGetNumOfPassesParams {
    struct_size: usize,
    p_priv: *mut c_void,
    config_image_size: usize,
    p_config_image: *mut u8,
    num_of_passes: usize,
}

#[repr(C)]
struct CuptiProfilerHostEvaluateToGpuValuesParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_host_object: *mut c_void,
    p_counter_data_image: *const u8,
    counter_data_image_size: usize,
    range_index: usize,
    pp_metric_names: *const *const c_char,
    num_metrics: usize,
    p_metric_values: *mut f64,
}

#[repr(C)]
struct CuptiPmSamplingEnableParams {
    struct_size: usize,
    p_priv: *mut c_void,
    device_index: usize,
    p_pm_sampling_object: *mut c_void,
}

#[repr(C)]
struct CuptiPmSamplingObjectParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_pm_sampling_object: *mut c_void,
}

#[repr(C)]
struct CuptiPmSamplingSetConfigParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_pm_sampling_object: *mut c_void,
    config_size: usize,
    p_config: *const u8,
    hardware_buffer_size: usize,
    sampling_interval: u64,
    trigger_mode: c_int,
    hw_buffer_append_mode: c_int,
}

#[repr(C)]
struct CuptiPmSamplingGetCounterDataSizeParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_pm_sampling_object: *mut c_void,
    p_metric_names: *const *const c_char,
    num_metrics: usize,
    max_samples: u32,
    counter_data_size: usize,
}

#[repr(C)]
struct CuptiPmSamplingCounterDataImageInitParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_pm_sampling_object: *mut c_void,
    counter_data_size: usize,
    p_counter_data: *mut u8,
}

#[repr(C)]
struct CuptiPmSamplingDecodeDataParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_pm_sampling_object: *mut c_void,
    p_counter_data_image: *mut u8,
    counter_data_image_size: usize,
    decode_stop_reason: c_int,
    overflow: u8,
}

#[repr(C)]
struct CuptiPmSamplingGetCounterDataInfoParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_counter_data_image: *const u8,
    counter_data_image_size: usize,
    num_total_samples: usize,
    num_populated_samples: usize,
    num_completed_samples: usize,
}

#[repr(C)]
struct CuptiPmSamplingCounterDataGetSampleInfoParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_pm_sampling_object: *mut c_void,
    p_counter_data_image: *const u8,
    counter_data_image_size: usize,
    sample_index: usize,
    start_timestamp: u64,
    end_timestamp: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PmuCaptureOptions {
    pub device_index: u32,
    pub delay_ms: u64,
    pub duration_ms: u64,
    pub sample_hz: u32,
    pub metrics_spec: String,
    pub include_samples: bool,
}

impl Default for PmuCaptureOptions {
    fn default() -> Self {
        Self {
            device_index: 0,
            delay_ms: 0,
            duration_ms: 1500,
            sample_hz: 500,
            metrics_spec: "overview".to_string(),
            include_samples: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PmuSampleRow {
    #[serde(default)]
    pub start_qpc: i64,
    #[serde(default)]
    pub end_qpc: i64,
    pub start_ns: u64,
    pub end_ns: u64,
    pub values: BTreeMap<String, f64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PmuBaseMetric {
    pub name: String,
    pub kind: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PmuStatusKind {
    Ok,
    InsufficientPrivileges,
    HardwareBusy,
    LibraryNotFound,
    UnsupportedGpu,
    Error,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PresetPassValidation {
    pub pass_index: usize,
    pub requested: usize,
    pub accepted: usize,
    pub passes: usize,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub dropped: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PresetValidation {
    pub preset: String,
    pub ok: bool,
    pub passes: Vec<PresetPassValidation>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CuptiPmReport {
    pub status: PmuStatusKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub library_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chip_name: Option<String>,
    pub preset_or_spec: String,
    pub sample_hz: u32,
    pub passes_executed: usize,
    pub total_samples: usize,
    pub active_samples: usize,
    pub hw_buffer_overflows: usize,
    pub duration_ms: f64,
    /// GPU idle-gap statistics from the high-rate `gr__cycles_active` timeline.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle_gaps: Option<IdleGapStats>,
    /// Raw evaluated metrics (keyed by full CUPTI metric name) with stats.
    pub metrics: BTreeMap<String, SeriesStats>,
    /// Friendly derived metrics (e.g. `dram_read_gb_s`, `gpu_sysmem_read_gb_s`, `pcie_rx_non_sysmem_gb_s`).
    pub derived: BTreeMap<String, SeriesStats>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub dropped_metrics: Vec<String>,
    /// Hardware clock-pair calibration (`cuptiGetTimestamp` <-> QPC) metadata.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clock_calibration: Option<occam_timeline::ClockCalibrationMeta>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub samples: Vec<PmuSampleRow>,
}

struct LibGuard(HMODULE);
impl Drop for LibGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = FreeLibrary(self.0);
        }
    }
}

unsafe fn get_fn<T>(lib: HMODULE, name: PCSTR) -> Option<T> {
    let p = GetProcAddress(lib, name)?;
    Some(std::mem::transmute_copy(&p))
}

/// Dynamically discover candidate CUPTI PM-sampling DLLs across standard NVIDIA directories
/// and `OCCAM_NVPERF_DIR` / `OCCAM_CUPTI_DIR` / `CUDA_PATH` / `PATH` — zero hardcoded user paths.
pub fn discover_cupti_dlls() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut push_dir = |p: PathBuf| {
        if p.is_dir() && !dirs.iter().any(|d| d.eq_ignore_ascii_case(&p)) {
            dirs.push(p);
        }
    };

    // 1. Explicit OCCAM overrides first
    for var in ["OCCAM_NVPERF_DIR", "OCCAM_CUPTI_DIR"] {
        if let Ok(val) = std::env::var(var) {
            for part in std::env::split_paths(&val) {
                if part.is_file() {
                    if let Some(parent) = part.parent() {
                        push_dir(parent.to_path_buf());
                    }
                } else {
                    push_dir(part);
                }
            }
        }
    }

    // 2. CUDA_PATH env var
    if let Ok(cuda_path) = std::env::var("CUDA_PATH") {
        push_dir(
            PathBuf::from(&cuda_path)
                .join("extras")
                .join("CUPTI")
                .join("lib64"),
        );
    }

    // 3. Standard ProgramFiles NVIDIA installs (prefer newest versions!)
    for env_pf in ["ProgramFiles", "ProgramW6432"] {
        if let Ok(pf) = std::env::var(env_pf) {
            let pf = PathBuf::from(pf);
            // Nsight Systems */target-windows-x64 (newest first)
            let nv_corp = pf.join("NVIDIA Corporation");
            if let Ok(entries) = std::fs::read_dir(&nv_corp) {
                let mut ns_dirs: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| {
                        p.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| n.starts_with("Nsight Systems"))
                    })
                    .collect();
                ns_dirs.sort();
                ns_dirs.reverse();
                for d in ns_dirs {
                    push_dir(d.join("target-windows-x64"));
                }
            }
            // CUDA Toolkit v*/extras/CUPTI/lib64 (newest first)
            let cuda_root = pf.join("NVIDIA GPU Computing Toolkit").join("CUDA");
            if let Ok(entries) = std::fs::read_dir(&cuda_root) {
                let mut v_dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
                v_dirs.sort();
                v_dirs.reverse();
                for d in v_dirs {
                    push_dir(d.join("extras").join("CUPTI").join("lib64"));
                }
            }
        }
    }

    // 4. Directories on PATH
    if let Ok(path_var) = std::env::var("PATH") {
        for p in std::env::split_paths(&path_var) {
            push_dir(p);
        }
    }

    // Collect matching cupti64_*.dll files, preferring newer version numbers within each dir
    let mut found: Vec<(u64, PathBuf)> = Vec::new();
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut in_dir: Vec<(u64, PathBuf)> = Vec::new();
        for ent in entries.flatten() {
            let path = ent.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let lower = name.to_ascii_lowercase();
            if lower.starts_with("cupti64_") && lower.ends_with(".dll") {
                let score = cupti_version_score(&lower);
                in_dir.push((score, path));
            }
        }
        // Highest version first within each directory
        in_dir.sort_by_key(|a| std::cmp::Reverse(a.0));
        found.extend(in_dir);
    }

    // Respect explicit OCCAM_NVPERF_DIR ordering first, otherwise prefer highest CUPTI version
    let has_override = std::env::var_os("OCCAM_NVPERF_DIR").is_some()
        || std::env::var_os("OCCAM_CUPTI_DIR").is_some();
    if !has_override {
        found.sort_by_key(|a| std::cmp::Reverse(a.0));
    }

    let mut out = Vec::new();
    for (_, p) in found {
        if !out
            .iter()
            .any(|existing: &PathBuf| existing.eq_ignore_ascii_case(&p))
        {
            out.push(p);
        }
    }
    out
}

/// Score a `cupti64_<ver>.dll` filename so modern Blackwell-capable DLLs sort ahead of legacy CUDA 10/11 ones.
fn cupti_version_score(lower_name: &str) -> u64 {
    let stem = lower_name
        .trim_start_matches("cupti64_")
        .trim_end_matches(".dll");
    // e.g. "2025.1.0" -> 20250100; "135" (CUDA 13.5 / Nsight 2026) -> 20260000 + 135; "129" -> 20255000 + 129; "128" -> 20249000
    if stem.contains('.') {
        let parts: Vec<u64> = stem
            .split('.')
            .filter_map(|p| p.parse::<u64>().ok())
            .collect();
        let major = parts.first().copied().unwrap_or(0);
        let minor = parts.get(1).copied().unwrap_or(0);
        let patch = parts.get(2).copied().unwrap_or(0);
        major * 10_000 + minor * 100 + patch
    } else if let Ok(num) = stem.parse::<u64>() {
        // Nsight Systems ships cupti64_135.dll (newer than 2025.1.0), cupti64_129.dll, cupti64_128.dll, etc.
        if num >= 130 {
            2026_0000 + num
        } else if num >= 129 {
            2025_5000 + num
        } else if num >= 128 {
            2024_9000 + num
        } else {
            num
        }
    } else {
        0
    }
}

trait PathEqIgnoreAscii {
    fn eq_ignore_ascii_case(&self, other: &Path) -> bool;
}
impl PathEqIgnoreAscii for PathBuf {
    fn eq_ignore_ascii_case(&self, other: &Path) -> bool {
        self.to_string_lossy()
            .eq_ignore_ascii_case(&other.to_string_lossy())
    }
}

struct CuptiApi {
    _cuda_lib: LibGuard,
    _cupti_lib: LibGuard,
    library_path: PathBuf,
    profiler_init: unsafe extern "system" fn(*mut CuptiProfilerInitParams) -> c_int,
    profiler_deinit: unsafe extern "system" fn(*mut CuptiProfilerInitParams) -> c_int,
    device_get_chip_name: unsafe extern "system" fn(*mut CuptiDeviceGetChipNameParams) -> c_int,
    get_result_string: Option<unsafe extern "system" fn(c_int, *mut *const c_char) -> c_int>,
    get_timestamp: Option<unsafe extern "system" fn(*mut u64) -> c_int>,
    host_init: unsafe extern "system" fn(*mut CuptiProfilerHostInitParams) -> c_int,
    host_deinit: unsafe extern "system" fn(*mut CuptiProfilerHostDeinitParams) -> c_int,
    host_get_base_metrics:
        unsafe extern "system" fn(*mut CuptiProfilerHostGetBaseMetricsParams) -> c_int,
    host_config_add_metrics:
        unsafe extern "system" fn(*mut CuptiProfilerHostConfigAddMetricsParams) -> c_int,
    host_get_config_image_size:
        unsafe extern "system" fn(*mut CuptiProfilerHostGetConfigImageSizeParams) -> c_int,
    host_get_config_image:
        unsafe extern "system" fn(*mut CuptiProfilerHostGetConfigImageParams) -> c_int,
    host_get_num_of_passes:
        unsafe extern "system" fn(*mut CuptiProfilerHostGetNumOfPassesParams) -> c_int,
    host_evaluate:
        unsafe extern "system" fn(*mut CuptiProfilerHostEvaluateToGpuValuesParams) -> c_int,
    pm_get_counter_availability: Option<
        unsafe extern "system" fn(*mut CuptiPmSamplingGetCounterAvailabilityParams) -> c_int,
    >,
    pm_enable: unsafe extern "system" fn(*mut CuptiPmSamplingEnableParams) -> c_int,
    pm_disable: unsafe extern "system" fn(*mut CuptiPmSamplingObjectParams) -> c_int,
    pm_set_config: unsafe extern "system" fn(*mut CuptiPmSamplingSetConfigParams) -> c_int,
    pm_get_counter_data_size:
        unsafe extern "system" fn(*mut CuptiPmSamplingGetCounterDataSizeParams) -> c_int,
    pm_counter_data_init:
        unsafe extern "system" fn(*mut CuptiPmSamplingCounterDataImageInitParams) -> c_int,
    pm_start: unsafe extern "system" fn(*mut CuptiPmSamplingObjectParams) -> c_int,
    pm_stop: unsafe extern "system" fn(*mut CuptiPmSamplingObjectParams) -> c_int,
    pm_decode: unsafe extern "system" fn(*mut CuptiPmSamplingDecodeDataParams) -> c_int,
    pm_get_counter_data_info:
        unsafe extern "system" fn(*mut CuptiPmSamplingGetCounterDataInfoParams) -> c_int,
    pm_get_sample_info:
        unsafe extern "system" fn(*mut CuptiPmSamplingCounterDataGetSampleInfoParams) -> c_int,
    profiler_initialized: bool,
}

// CUPTI handle is used safely from main + background decode thread while session is active.
unsafe impl Send for CuptiApi {}
unsafe impl Sync for CuptiApi {}

impl Drop for CuptiApi {
    fn drop(&mut self) {
        if self.profiler_initialized {
            let mut p = CuptiProfilerInitParams {
                struct_size: std::mem::size_of::<CuptiProfilerInitParams>(),
                p_priv: std::ptr::null_mut(),
            };
            unsafe {
                let _ = (self.profiler_deinit)(&mut p);
            }
        }
    }
}

impl CuptiApi {
    fn load() -> Result<Self> {
        let cuda_wide: Vec<u16> = OsStr::new("nvcuda.dll")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let cuda_h = unsafe { LoadLibraryW(PCWSTR(cuda_wide.as_ptr())) }.map_err(|e| {
            anyhow::anyhow!("failed to load nvcuda.dll (NVIDIA CUDA driver not present): {e}")
        })?;
        let cuda_lib = LibGuard(cuda_h);

        let cu_init: unsafe extern "system" fn(c_uint) -> c_int =
            unsafe { get_fn(cuda_lib.0, windows::core::s!("cuInit")) }
                .context("cuInit not found in nvcuda.dll")?;
        let rc = unsafe { cu_init(0) };
        if rc != 0 {
            bail!("cuInit(0) failed with CUDA error {rc}");
        }

        let candidates = discover_cupti_dlls();
        if candidates.is_empty() {
            bail!(
                "no cupti64_*.dll with PM sampling found (install CUDA Toolkit 12.8+ / Nsight Systems 2025+, or set OCCAM_NVPERF_DIR)"
            );
        }

        let mut last_err = String::new();
        for path in candidates {
            let wide: Vec<u16> = path
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let h = unsafe {
                LoadLibraryExW(
                    PCWSTR(wide.as_ptr()),
                    None,
                    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
                )
            };
            let Ok(h) = h else {
                last_err = format!("LoadLibraryExW failed for {}", path.display());
                continue;
            };
            let lib = LibGuard(h);

            unsafe {
                let Some(profiler_init) =
                    get_fn(lib.0, windows::core::s!("cuptiProfilerInitialize"))
                else {
                    continue;
                };
                let Some(profiler_deinit) =
                    get_fn(lib.0, windows::core::s!("cuptiProfilerDeInitialize"))
                else {
                    continue;
                };
                let Some(device_get_chip_name) =
                    get_fn(lib.0, windows::core::s!("cuptiDeviceGetChipName"))
                else {
                    continue;
                };
                let Some(host_init) =
                    get_fn(lib.0, windows::core::s!("cuptiProfilerHostInitialize"))
                else {
                    continue;
                };
                let Some(host_deinit) =
                    get_fn(lib.0, windows::core::s!("cuptiProfilerHostDeinitialize"))
                else {
                    continue;
                };
                let Some(host_get_base_metrics) =
                    get_fn(lib.0, windows::core::s!("cuptiProfilerHostGetBaseMetrics"))
                else {
                    continue;
                };
                let Some(host_config_add_metrics) = get_fn(
                    lib.0,
                    windows::core::s!("cuptiProfilerHostConfigAddMetrics"),
                ) else {
                    continue;
                };
                let Some(host_get_config_image_size) = get_fn(
                    lib.0,
                    windows::core::s!("cuptiProfilerHostGetConfigImageSize"),
                ) else {
                    continue;
                };
                let Some(host_get_config_image) =
                    get_fn(lib.0, windows::core::s!("cuptiProfilerHostGetConfigImage"))
                else {
                    continue;
                };
                let Some(host_get_num_of_passes) =
                    get_fn(lib.0, windows::core::s!("cuptiProfilerHostGetNumOfPasses"))
                else {
                    continue;
                };
                let Some(host_evaluate) = get_fn(
                    lib.0,
                    windows::core::s!("cuptiProfilerHostEvaluateToGpuValues"),
                ) else {
                    continue;
                };
                let Some(pm_enable) = get_fn(lib.0, windows::core::s!("cuptiPmSamplingEnable"))
                else {
                    continue;
                };
                let Some(pm_disable) = get_fn(lib.0, windows::core::s!("cuptiPmSamplingDisable"))
                else {
                    continue;
                };
                let Some(pm_set_config) =
                    get_fn(lib.0, windows::core::s!("cuptiPmSamplingSetConfig"))
                else {
                    continue;
                };
                let Some(pm_get_counter_data_size) = get_fn(
                    lib.0,
                    windows::core::s!("cuptiPmSamplingGetCounterDataSize"),
                ) else {
                    continue;
                };
                let Some(pm_counter_data_init) = get_fn(
                    lib.0,
                    windows::core::s!("cuptiPmSamplingCounterDataImageInitialize"),
                ) else {
                    continue;
                };
                let Some(pm_start) = get_fn(lib.0, windows::core::s!("cuptiPmSamplingStart"))
                else {
                    continue;
                };
                let Some(pm_stop) = get_fn(lib.0, windows::core::s!("cuptiPmSamplingStop")) else {
                    continue;
                };
                let Some(pm_decode) = get_fn(lib.0, windows::core::s!("cuptiPmSamplingDecodeData"))
                else {
                    continue;
                };
                let Some(pm_get_counter_data_info) = get_fn(
                    lib.0,
                    windows::core::s!("cuptiPmSamplingGetCounterDataInfo"),
                ) else {
                    continue;
                };
                let Some(pm_get_sample_info) = get_fn(
                    lib.0,
                    windows::core::s!("cuptiPmSamplingCounterDataGetSampleInfo"),
                ) else {
                    continue;
                };
                let get_result_string = get_fn(lib.0, windows::core::s!("cuptiGetResultString"));
                let get_timestamp = get_fn(lib.0, windows::core::s!("cuptiGetTimestamp"));
                let pm_get_counter_availability = get_fn(
                    lib.0,
                    windows::core::s!("cuptiPmSamplingGetCounterAvailability"),
                );

                let mut api = Self {
                    _cuda_lib: cuda_lib,
                    _cupti_lib: lib,
                    library_path: path,
                    profiler_init,
                    profiler_deinit,
                    device_get_chip_name,
                    get_result_string,
                    get_timestamp,
                    host_init,
                    host_deinit,
                    host_get_base_metrics,
                    host_config_add_metrics,
                    host_get_config_image_size,
                    host_get_config_image,
                    host_get_num_of_passes,
                    host_evaluate,
                    pm_get_counter_availability,
                    pm_enable,
                    pm_disable,
                    pm_set_config,
                    pm_get_counter_data_size,
                    pm_counter_data_init,
                    pm_start,
                    pm_stop,
                    pm_decode,
                    pm_get_counter_data_info,
                    pm_get_sample_info,
                    profiler_initialized: false,
                };

                let mut p = CuptiProfilerInitParams {
                    struct_size: std::mem::size_of::<CuptiProfilerInitParams>(),
                    p_priv: std::ptr::null_mut(),
                };
                let rc = (api.profiler_init)(&mut p);
                if rc != CUPTI_SUCCESS {
                    bail!(
                        "cuptiProfilerInitialize failed on {}: {} ({rc})",
                        api.library_path.display(),
                        api.result_str(rc)
                    );
                }
                api.profiler_initialized = true;
                return Ok(api);
            }
        }

        bail!(
            "no compatible CUPTI PM-sampling DLL loaded (need CUDA 12.8+ or Nsight Systems 2025+ cupti64_*.dll; last error: {last_err})"
        )
    }

    fn result_str(&self, rc: c_int) -> String {
        if let Some(f) = self.get_result_string {
            let mut ptr: *const c_char = std::ptr::null();
            if unsafe { f(rc, &mut ptr) } == CUPTI_SUCCESS && !ptr.is_null() {
                return unsafe { CStr::from_ptr(ptr).to_string_lossy().into_owned() };
            }
        }
        format!("CUPTI_ERROR({rc})")
    }

    /// Synchronous hardware timestamp query (`cuptiGetTimestamp`) in the exact same
    /// nanosecond clock domain as CUPTI PM sampling records.
    fn get_timestamp(&self) -> Option<u64> {
        let f = self.get_timestamp?;
        let mut ts = 0u64;
        if unsafe { f(&mut ts) } == CUPTI_SUCCESS && ts > 0 {
            Some(ts)
        } else {
            None
        }
    }

    fn chip_name(&self, device_index: u32) -> Result<String> {
        let mut p = CuptiDeviceGetChipNameParams {
            struct_size: std::mem::size_of::<CuptiDeviceGetChipNameParams>(),
            p_priv: std::ptr::null_mut(),
            device_index: device_index as usize,
            p_chip_name: std::ptr::null(),
        };
        let rc = unsafe { (self.device_get_chip_name)(&mut p) };
        if rc != CUPTI_SUCCESS || p.p_chip_name.is_null() {
            bail!(
                "cuptiDeviceGetChipName(dev={device_index}) failed: {} ({rc})",
                self.result_str(rc)
            );
        }
        Ok(unsafe { CStr::from_ptr(p.p_chip_name).to_string_lossy().into_owned() })
    }

    fn try_counter_availability(&self, device_index: u32) -> Option<Vec<u8>> {
        let f = self.pm_get_counter_availability?;
        let mut p = CuptiPmSamplingGetCounterAvailabilityParams {
            struct_size: std::mem::size_of::<CuptiPmSamplingGetCounterAvailabilityParams>(),
            p_priv: std::ptr::null_mut(),
            device_index: device_index as usize,
            counter_availability_image_size: 0,
            p_counter_availability_image: std::ptr::null_mut(),
        };
        if unsafe { f(&mut p) } != CUPTI_SUCCESS || p.counter_availability_image_size == 0 {
            return None;
        }
        let mut buf = vec![0u8; p.counter_availability_image_size];
        p.p_counter_availability_image = buf.as_mut_ptr();
        if unsafe { f(&mut p) } != CUPTI_SUCCESS {
            return None;
        }
        Some(buf)
    }

    fn create_host(&self, chip: &str, avail: Option<&[u8]>) -> Result<*mut c_void> {
        let chip_c = CString::new(chip)?;
        let mut p = CuptiProfilerHostInitParams {
            struct_size: std::mem::size_of::<CuptiProfilerHostInitParams>(),
            p_priv: std::ptr::null_mut(),
            profiler_type: CUPTI_PROFILER_TYPE_PM_SAMPLING,
            p_chip_name: chip_c.as_ptr(),
            p_counter_availability_image: avail.map(|b| b.as_ptr()).unwrap_or(std::ptr::null()),
            p_host_object: std::ptr::null_mut(),
        };
        let rc = unsafe { (self.host_init)(&mut p) };
        if rc != CUPTI_SUCCESS || p.p_host_object.is_null() {
            bail!(
                "cuptiProfilerHostInitialize(chip={chip}) failed: {} ({rc})",
                self.result_str(rc)
            );
        }
        Ok(p.p_host_object)
    }

    fn destroy_host(&self, host: *mut c_void) {
        if !host.is_null() {
            let mut p = CuptiProfilerHostDeinitParams {
                struct_size: std::mem::size_of::<CuptiProfilerHostDeinitParams>(),
                p_priv: std::ptr::null_mut(),
                p_host_object: host,
            };
            unsafe {
                let _ = (self.host_deinit)(&mut p);
            }
        }
    }

    /// Build a strictly single-pass (`num_of_passes == 1`) host + config image for a candidate list.
    fn build_single_pass_config(
        &self,
        chip: &str,
        avail: Option<&[u8]>,
        candidates: &[String],
    ) -> Result<SinglePassConfig> {
        // Fast path: try all candidates together first
        if let Ok((host, cfg, passes)) = self.try_build_config(chip, avail, candidates) {
            if passes == 1 {
                return Ok((host, cfg, candidates.to_vec(), Vec::new()));
            }
            self.destroy_host(host);
        }

        // Greedy incremental single-pass packing so any unsupported or conflicting metric is dropped cleanly.
        let mut accepted: Vec<String> = Vec::new();
        let mut dropped: Vec<String> = Vec::new();
        for cand in candidates {
            let mut trial = accepted.clone();
            trial.push(cand.clone());
            match self.try_build_config(chip, avail, &trial) {
                Ok((host, _cfg, passes)) => {
                    self.destroy_host(host);
                    if passes == 1 {
                        accepted.push(cand.clone());
                    } else {
                        dropped.push(format!("{cand} (passes={passes})"));
                    }
                }
                Err(e) => {
                    dropped.push(format!("{cand} ({e})"));
                }
            }
        }

        if accepted.is_empty() {
            bail!("none of the requested metrics fit in a 1-pass PM sampling config on {chip}");
        }
        let (host, cfg, passes) = self.try_build_config(chip, avail, &accepted)?;
        if passes != 1 {
            self.destroy_host(host);
            bail!("unexpected multi-pass config ({passes} passes) after greedy packing");
        }
        Ok((host, cfg, accepted, dropped))
    }

    fn try_build_config(
        &self,
        chip: &str,
        avail: Option<&[u8]>,
        metrics: &[String],
    ) -> Result<(*mut c_void, Vec<u8>, usize)> {
        let host = self.create_host(chip, avail)?;
        let c_names: Vec<CString> = metrics
            .iter()
            .map(|m| CString::new(m.as_str()))
            .collect::<std::result::Result<_, _>>()?;
        let ptrs: Vec<*const c_char> = c_names.iter().map(|c| c.as_ptr()).collect();

        let mut add_p = CuptiProfilerHostConfigAddMetricsParams {
            struct_size: std::mem::size_of::<CuptiProfilerHostConfigAddMetricsParams>(),
            p_priv: std::ptr::null_mut(),
            p_host_object: host,
            pp_metric_names: ptrs.as_ptr(),
            num_metrics: ptrs.len(),
        };
        let rc = unsafe { (self.host_config_add_metrics)(&mut add_p) };
        if rc != CUPTI_SUCCESS {
            self.destroy_host(host);
            bail!("AddMetrics failed: {} ({rc})", self.result_str(rc));
        }

        let mut sz_p = CuptiProfilerHostGetConfigImageSizeParams {
            struct_size: std::mem::size_of::<CuptiProfilerHostGetConfigImageSizeParams>(),
            p_priv: std::ptr::null_mut(),
            p_host_object: host,
            config_image_size: 0,
        };
        let rc = unsafe { (self.host_get_config_image_size)(&mut sz_p) };
        if rc != CUPTI_SUCCESS || sz_p.config_image_size == 0 {
            self.destroy_host(host);
            bail!("GetConfigImageSize failed: {} ({rc})", self.result_str(rc));
        }

        let mut cfg = vec![0u8; sz_p.config_image_size];
        let mut img_p = CuptiProfilerHostGetConfigImageParams {
            struct_size: std::mem::size_of::<CuptiProfilerHostGetConfigImageParams>(),
            p_priv: std::ptr::null_mut(),
            p_host_object: host,
            config_image_size: cfg.len(),
            p_config_image: cfg.as_mut_ptr(),
        };
        let rc = unsafe { (self.host_get_config_image)(&mut img_p) };
        if rc != CUPTI_SUCCESS {
            self.destroy_host(host);
            bail!("GetConfigImage failed: {} ({rc})", self.result_str(rc));
        }

        let mut pass_p = CuptiProfilerHostGetNumOfPassesParams {
            struct_size: std::mem::size_of::<CuptiProfilerHostGetNumOfPassesParams>(),
            p_priv: std::ptr::null_mut(),
            config_image_size: cfg.len(),
            p_config_image: cfg.as_mut_ptr(),
            num_of_passes: 0,
        };
        let rc = unsafe { (self.host_get_num_of_passes)(&mut pass_p) };
        if rc != CUPTI_SUCCESS {
            self.destroy_host(host);
            bail!("GetNumOfPasses failed: {} ({rc})", self.result_str(rc));
        }

        Ok((host, cfg, pass_p.num_of_passes))
    }
}

/// Standard named PMU presets supported by `occam pmu --metrics <preset>`.
pub const NAMED_PRESETS: &[&str] = &[
    "overview",
    "gb20x",
    "memory",
    "pcie",
    "aperture",
    "lmem",
    "stalls",
    "stalls_norm",
    "rt",
    "frontend",
    "all",
];

/// Verified Blackwell `GB20x` (and Ada/Ampere/Turing compatible) PMU pass plans.
/// Multi-pass presets (`aperture`, `lmem`, `stalls`, `stalls_norm`, `all`) automatically
/// time-multiplex their 1-pass windows.
pub fn resolve_metric_passes(spec: &str) -> Vec<Vec<String>> {
    let s = |list: &[&str]| -> Vec<String> { list.iter().map(|x| (*x).to_string()).collect() };
    let norm_stall_pass = |stall_metric: &str| -> Vec<String> {
        vec![
            "gr__cycles_active.sum.pct_of_peak_sustained_elapsed".to_string(),
            stall_metric.to_string(),
            "tpc__warps_active_shader_vtg_realtime.avg.pct_of_peak_sustained_elapsed".to_string(),
            "tpc__warps_active_shader_ps_realtime.avg.pct_of_peak_sustained_elapsed".to_string(),
            "tpc__warps_active_shader_cs_realtime.avg.pct_of_peak_sustained_elapsed".to_string(),
        ]
    };
    match spec.trim().to_ascii_lowercase().as_str() {
        "gb20x" => vec![s(&[
            "gpc__cycles_elapsed.avg.per_second",
            "sys__cycles_elapsed.avg.per_second",
            "gpu__engine_cycles_active_any_syncce.avg.pct_of_peak_sustained_elapsed",
            "gpu__scheduler_engine_asyncce0_cycles_active.avg.pct_of_peak_sustained_elapsed",
            "gr__cycles_active.sum.pct_of_peak_sustained_elapsed",
            "sm__cycles_active.avg.pct_of_peak_sustained_elapsed",
            "sm__inst_executed_realtime.avg.pct_of_peak_sustained_elapsed",
            "sm__pipe_tensor_cycles_active_realtime.avg.pct_of_peak_sustained_elapsed",
            "tpc__warps_active_shader_vtg_realtime.avg.pct_of_peak_sustained_elapsed",
            "tpc__warps_active_shader_ps_realtime.avg.pct_of_peak_sustained_elapsed",
            "tpc__warps_active_shader_cs_realtime.avg.pct_of_peak_sustained_elapsed",
            "fe__cycles_cmd_wfi.avg.pct_of_peak_sustained_elapsed",
            "fe__cycles_stalled_cmd_wfi_queue_sync.avg.pct_of_peak_sustained_elapsed",
            "fe__cycles_stalled_cmd_wfi_queue_async.avg.pct_of_peak_sustained_elapsed",
            "dram__read_throughput.avg.pct_of_peak_sustained_elapsed",
            "dram__write_throughput.avg.pct_of_peak_sustained_elapsed",
            "dram__throughput.avg.pct_of_peak_sustained_elapsed",
            "lts__t_sector_throughput.avg.pct_of_peak_sustained_elapsed",
            "lts__average_t_sector_hit_rate_realtime.ratio",
            "l1tex__lsu_writeback_active_mem_lgds.avg.pct_of_peak_sustained_elapsed",
            "pcie__read_bytes.avg.pct_of_peak_sustained_elapsed",
            "pcie__read_bytes.sum.per_second",
            "pcie__write_bytes.avg.pct_of_peak_sustained_elapsed",
            "pcie__write_bytes.sum.per_second",
            "pcie__rx_requests_aperture_bar1_op_read.sum.per_second",
            "pcie__rx_requests_aperture_bar1_op_write.sum.per_second",
        ])],
        "overview" => vec![s(&[
            "gr__cycles_active.sum.pct_of_peak_sustained_elapsed",
            "sm__cycles_active.avg.pct_of_peak_sustained_elapsed",
            "sm__inst_executed_realtime.avg.pct_of_peak_sustained_elapsed",
            "sm__warps_active_realtime.avg.pct_of_peak_sustained_active",
            "dram__read_throughput.avg.pct_of_peak_sustained_elapsed",
            "dram__write_throughput.avg.pct_of_peak_sustained_elapsed",
            "dram__throughput.avg.pct_of_peak_sustained_elapsed",
            "pcie__read_bytes.sum.per_second",
            "pcie__write_bytes.sum.per_second",
            "pcie__throughput.avg.pct_of_peak_sustained_elapsed",
            "lts__t_sector_throughput.avg.pct_of_peak_sustained_elapsed",
            "lts__average_t_sector_hit_rate_realtime.ratio",
        ])],
        "memory" => vec![s(&[
            "gr__cycles_active.sum.pct_of_peak_sustained_elapsed",
            "dram__read_throughput.avg.pct_of_peak_sustained_elapsed",
            "dram__write_throughput.avg.pct_of_peak_sustained_elapsed",
            "dram__throughput.avg.pct_of_peak_sustained_elapsed",
            "lts__t_sector_throughput.avg.pct_of_peak_sustained_elapsed",
            "lts__average_t_sector_hit_rate_realtime.ratio",
            "lts__t_sector_throughput_srcnode_gpc.avg.pct_of_peak_sustained_elapsed",
            "lts__t_sector_throughput_srcnode_hub.avg.pct_of_peak_sustained_elapsed",
            "lts__t_sector_throughput_srcnode_fbp.avg.pct_of_peak_sustained_elapsed",
            "l1tex__t_sector_hit_rate.pct",
            "pcie__read_bytes.sum.per_second",
            "pcie__write_bytes.sum.per_second",
        ])],
        "pcie" => vec![s(&[
            "gr__cycles_active.sum.pct_of_peak_sustained_elapsed",
            "pcie__throughput.avg.pct_of_peak_sustained_elapsed",
            "pcie__read_bytes.avg.pct_of_peak_sustained_elapsed",
            "pcie__read_bytes.sum.per_second",
            "pcie__write_bytes.avg.pct_of_peak_sustained_elapsed",
            "pcie__write_bytes.sum.per_second",
            "pcie__rx_requests_aperture_bar1_op_read.sum.per_second",
            "pcie__rx_requests_aperture_bar1_op_write.sum.per_second",
            "pcie__rx_requests_op_read.sum.per_second",
            "pcie__rx_requests_op_write.sum.per_second",
            "dram__read_throughput.avg.pct_of_peak_sustained_elapsed",
            "dram__write_throughput.avg.pct_of_peak_sustained_elapsed",
            "dram__throughput.avg.pct_of_peak_sustained_elapsed",
        ])],
        "aperture" => vec![
            s(&[
                "gr__cycles_active.sum.pct_of_peak_sustained_elapsed",
                "pcie__read_bytes.sum.per_second",
                "pcie__write_bytes.sum.per_second",
                "pcie__read_bytes.avg.pct_of_peak_sustained_elapsed",
                "pcie__write_bytes.avg.pct_of_peak_sustained_elapsed",
                "pcie__throughput.avg.pct_of_peak_sustained_elapsed",
                "pcie__rx_requests_aperture_bar1_op_read.sum.per_second",
                "pcie__rx_requests_aperture_bar1_op_write.sum.per_second",
                "pcie__rx_requests_op_read.sum.per_second",
                "pcie__rx_requests_op_write.sum.per_second",
                "dram__read_throughput.avg.pct_of_peak_sustained_elapsed",
                "dram__write_throughput.avg.pct_of_peak_sustained_elapsed",
                "dram__throughput.avg.pct_of_peak_sustained_elapsed",
            ]),
            s(&[
                "gr__cycles_active.sum.pct_of_peak_sustained_elapsed",
                "lts__t_sector_throughput.avg.pct_of_peak_sustained_elapsed",
                "lts__t_sector_throughput_srcnode_hub.avg.pct_of_peak_sustained_elapsed",
                "lts__t_sector_throughput_srcnode_gpc.avg.pct_of_peak_sustained_elapsed",
                "lts__t_sector_throughput_srcnode_fbp.avg.pct_of_peak_sustained_elapsed",
                "lts__average_t_sector_hit_rate_realtime.ratio",
            ]),
        ],
        "lmem" => vec![
            s(&[
                "gr__cycles_active.sum.pct_of_peak_sustained_elapsed",
                "sm__cycles_active.avg.pct_of_peak_sustained_elapsed",
                "l1tex__lsu_writeback_active_mem_lgds.avg.pct_of_peak_sustained_elapsed",
                "lts__average_t_sector_hit_rate_realtime.ratio",
                "dram__read_throughput.avg.pct_of_peak_sustained_elapsed",
                "dram__write_throughput.avg.pct_of_peak_sustained_elapsed",
            ]),
            s(&[
                "gr__cycles_active.sum.pct_of_peak_sustained_elapsed",
                "l1tex__average_t_sector_pipe_lsu_mem_local_op_ld.ratio",
            ]),
            s(&[
                "gr__cycles_active.sum.pct_of_peak_sustained_elapsed",
                "l1tex__average_t_sector_pipe_lsu_mem_local_op_st.ratio",
            ]),
            s(&[
                "gr__cycles_active.sum.pct_of_peak_sustained_elapsed",
                "l1tex__t_sector_hit_rate.pct",
            ]),
            s(&[
                "gr__cycles_active.sum.pct_of_peak_sustained_elapsed",
                "smsp__warps_issue_stalled_lg_throttle.avg.pct_of_peak_sustained_elapsed",
            ]),
            s(&[
                "gr__cycles_active.sum.pct_of_peak_sustained_elapsed",
                "smsp__warps_issue_stalled_long_scoreboard_pipe_l1tex.avg.pct_of_peak_sustained_elapsed",
            ]),
        ],
        "stalls" => vec![
            norm_stall_pass(
                "smsp__warps_issue_stalled_long_scoreboard_pipe_l1tex.avg.pct_of_peak_sustained_elapsed",
            ),
            norm_stall_pass(
                "smsp__warps_issue_stalled_short_scoreboard.avg.pct_of_peak_sustained_elapsed",
            ),
            norm_stall_pass("smsp__warps_issue_stalled_barrier.avg.pct_of_peak_sustained_elapsed"),
            norm_stall_pass("smsp__warps_issue_stalled_drain.avg.pct_of_peak_sustained_elapsed"),
            norm_stall_pass("smsp__warps_issue_stalled_membar.avg.pct_of_peak_sustained_elapsed"),
            norm_stall_pass("smsp__warps_issue_stalled_wait.avg.pct_of_peak_sustained_elapsed"),
            norm_stall_pass(
                "smsp__warps_issue_stalled_not_selected.avg.pct_of_peak_sustained_elapsed",
            ),
            norm_stall_pass("smsp__warps_issue_stalled_selected.avg.pct_of_peak_sustained_elapsed"),
            norm_stall_pass(
                "smsp__warps_issue_stalled_math_pipe_throttle.avg.pct_of_peak_sustained_elapsed",
            ),
            norm_stall_pass(
                "smsp__warps_issue_stalled_lg_throttle.avg.pct_of_peak_sustained_elapsed",
            ),
            norm_stall_pass(
                "smsp__warps_issue_stalled_mio_throttle_pipe_mio.avg.pct_of_peak_sustained_elapsed",
            ),
            norm_stall_pass(
                "smsp__warps_issue_stalled_tex_throttle.avg.pct_of_peak_sustained_elapsed",
            ),
            norm_stall_pass(
                "smsp__warps_issue_stalled_branch_resolving.avg.pct_of_peak_sustained_elapsed",
            ),
            norm_stall_pass(
                "smsp__warps_issue_stalled_no_instruction.avg.pct_of_peak_sustained_elapsed",
            ),
        ],
        "stalls_norm" => {
            let mut passes = resolve_metric_passes("gb20x");
            passes.push(s(&[
                "gr__cycles_active.sum.pct_of_peak_sustained_elapsed",
                "l1tex__t_sector_hit_rate.pct",
            ]));
            passes.push(s(&[
                "gr__cycles_active.sum.pct_of_peak_sustained_elapsed",
                "l1tex__average_t_sector_pipe_lsu_mem_local_op_ld.ratio",
            ]));
            passes.push(s(&[
                "gr__cycles_active.sum.pct_of_peak_sustained_elapsed",
                "l1tex__average_t_sector_pipe_lsu_mem_local_op_st.ratio",
            ]));
            passes.extend(resolve_metric_passes("stalls"));
            passes
        }
        "rt" => vec![s(&[
            "gr__cycles_active.sum.pct_of_peak_sustained_elapsed",
            "sm__cycles_active.avg.pct_of_peak_sustained_elapsed",
            "rtcore__cycles_executed.avg.pct_of_peak_sustained_elapsed",
            "rtcore__rays.sum",
        ])],
        "frontend" | "wfi" => vec![
            s(&[
                "fe__cycles_cmd_wfi.avg.pct_of_peak_sustained_elapsed",
                "fe__cycles_stalled_cmd_wfi_queue_sync.avg.pct_of_peak_sustained_elapsed",
                "fe__cycles_stalled_cmd_wfi_queue_async.avg.pct_of_peak_sustained_elapsed",
                "gpu__scheduler_engine_gr_cycles_stalled_cmd_wfi.avg.pct_of_peak_sustained_elapsed",
                "gpu__scheduler_engine_gr_cycles_stalled_cmd_semacquire.avg.pct_of_peak_sustained_elapsed",
                "gr__cycles_active.avg.pct_of_peak_sustained_elapsed",
                "gr__ctas_launched_queue_sync_realtime.sum.per_second",
                "gr__ctas_launched_queue_async_realtime.sum.per_second",
                "sm__warps_active_realtime.avg.pct_of_peak_sustained_active",
            ]),
            s(&[
                "gr__cycles_idle.avg.pct_of_peak_sustained_elapsed",
                "fe__cycles_active.avg.pct_of_peak_sustained_elapsed",
                "sm__cycles_active.avg.pct_of_peak_sustained_elapsed",
            ]),
        ],
        "all" => {
            let mut passes = resolve_metric_passes("overview");
            passes.extend(resolve_metric_passes("frontend"));
            passes.push(s(&[
                "gr__cycles_active.sum.pct_of_peak_sustained_elapsed",
                "pcie__rx_requests_aperture_bar1_op_read.sum.per_second",
                "pcie__rx_requests_aperture_bar1_op_write.sum.per_second",
                "pcie__rx_requests_op_read.sum.per_second",
                "pcie__rx_requests_op_write.sum.per_second",
                "lts__t_sector_throughput_srcnode_hub.avg.pct_of_peak_sustained_elapsed",
                "lts__t_sector_throughput_srcnode_gpc.avg.pct_of_peak_sustained_elapsed",
                "lts__t_sector_throughput_srcnode_fbp.avg.pct_of_peak_sustained_elapsed",
                "l1tex__lsu_writeback_active_mem_lgds.avg.pct_of_peak_sustained_elapsed",
                "rtcore__cycles_executed.avg.pct_of_peak_sustained_elapsed",
            ]));
            passes.push(s(&[
                "gr__cycles_active.sum.pct_of_peak_sustained_elapsed",
                "l1tex__t_sector_hit_rate.pct",
            ]));
            passes.push(s(&[
                "gr__cycles_active.sum.pct_of_peak_sustained_elapsed",
                "l1tex__average_t_sector_pipe_lsu_mem_local_op_ld.ratio",
            ]));
            passes.push(s(&[
                "gr__cycles_active.sum.pct_of_peak_sustained_elapsed",
                "l1tex__average_t_sector_pipe_lsu_mem_local_op_st.ratio",
            ]));
            passes.extend(resolve_metric_passes("stalls"));
            passes
        }
        custom => {
            let list: Vec<String> = custom
                .split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect();
            if list.is_empty() {
                resolve_metric_passes("overview")
            } else {
                vec![list]
            }
        }
    }
}

fn validate_presets_on_api(
    api: &CuptiApi,
    chip: &str,
    avail: Option<&[u8]>,
) -> Vec<PresetValidation> {
    let mut results = Vec::with_capacity(NAMED_PRESETS.len());
    for &preset in NAMED_PRESETS {
        let plans = resolve_metric_passes(preset);
        let mut pass_results = Vec::with_capacity(plans.len());
        let mut preset_ok = true;
        for (idx, plan) in plans.iter().enumerate() {
            match api.try_build_config(chip, avail, plan) {
                Ok((host, _cfg, 1)) => {
                    api.destroy_host(host);
                    pass_results.push(PresetPassValidation {
                        pass_index: idx,
                        requested: plan.len(),
                        accepted: plan.len(),
                        passes: 1,
                        dropped: Vec::new(),
                    });
                }
                Ok((host, _cfg, _passes)) => {
                    api.destroy_host(host);
                    preset_ok = false;
                    match api.build_single_pass_config(chip, avail, plan) {
                        Ok((h2, _cfg2, accepted, dropped)) => {
                            api.destroy_host(h2);
                            pass_results.push(PresetPassValidation {
                                pass_index: idx,
                                requested: plan.len(),
                                accepted: accepted.len(),
                                passes: 1,
                                dropped,
                            });
                        }
                        Err(e) => {
                            pass_results.push(PresetPassValidation {
                                pass_index: idx,
                                requested: plan.len(),
                                accepted: 0,
                                passes: 0,
                                dropped: vec![format!("{e:#}")],
                            });
                        }
                    }
                }
                Err(_) => {
                    preset_ok = false;
                    match api.build_single_pass_config(chip, avail, plan) {
                        Ok((host, _cfg, accepted, dropped)) => {
                            api.destroy_host(host);
                            pass_results.push(PresetPassValidation {
                                pass_index: idx,
                                requested: plan.len(),
                                accepted: accepted.len(),
                                passes: 1,
                                dropped,
                            });
                        }
                        Err(e) => {
                            pass_results.push(PresetPassValidation {
                                pass_index: idx,
                                requested: plan.len(),
                                accepted: 0,
                                passes: 0,
                                dropped: vec![format!("{e:#}")],
                            });
                        }
                    }
                }
            }
        }
        results.push(PresetValidation {
            preset: preset.to_string(),
            ok: preset_ok,
            passes: pass_results,
        });
    }
    results
}

/// Validate all named presets against the live GPU's CUPTI Profiler Host config builder
/// (zero admin required: checks metric name resolution and 1-pass packing per slice).
pub fn validate_cupti_presets(device_index: u32) -> Result<Vec<PresetValidation>> {
    let api = CuptiApi::load()?;
    let chip = api.chip_name(device_index)?;
    let avail = api.try_counter_availability(device_index);
    Ok(validate_presets_on_api(&api, &chip, avail.as_deref()))
}

/// Enumerate all available CUPTI PM-sampling base metrics for the detected NVIDIA chip,
/// and optionally validate all named presets on the same `CuptiApi` session (avoids double
/// `cuptiProfilerInitialize` / DLL reload in the same process).
pub fn list_cupti_base_metrics_and_validate(
    device_index: u32,
    filter: Option<&str>,
    verify_presets: bool,
) -> Result<(String, PathBuf, Vec<PmuBaseMetric>, Vec<PresetValidation>)> {
    let api = CuptiApi::load()?;
    let chip = api.chip_name(device_index)?;
    let avail = api.try_counter_availability(device_index);
    let host = api.create_host(&chip, avail.as_deref())?;

    let mut out = Vec::new();
    let filter_lc = filter.map(|f| f.to_ascii_lowercase());
    for mt in 0..CUPTI_METRIC_TYPE_COUNT {
        let kind = match mt {
            0 => "counter",
            1 => "ratio",
            2 => "throughput",
            _ => "other",
        };
        let mut p = CuptiProfilerHostGetBaseMetricsParams {
            struct_size: std::mem::size_of::<CuptiProfilerHostGetBaseMetricsParams>(),
            p_priv: std::ptr::null_mut(),
            p_host_object: host,
            metric_type: mt,
            pp_metric_names: std::ptr::null_mut(),
            num_metrics: 0,
        };
        let rc = unsafe { (api.host_get_base_metrics)(&mut p) };
        if rc == CUPTI_SUCCESS && !p.pp_metric_names.is_null() {
            for i in 0..p.num_metrics {
                let ptr = unsafe { *p.pp_metric_names.add(i) };
                if ptr.is_null() {
                    continue;
                }
                let name = unsafe { CStr::from_ptr(ptr).to_string_lossy().into_owned() };
                if let Some(ref pat) = filter_lc
                    && !name.to_ascii_lowercase().contains(pat)
                {
                    continue;
                }
                out.push(PmuBaseMetric {
                    name,
                    kind: kind.to_string(),
                });
            }
        }
    }
    api.destroy_host(host);
    out.sort_by(|a, b| a.name.cmp(&b.name));

    let validations = if verify_presets {
        validate_presets_on_api(&api, &chip, avail.as_deref())
    } else {
        Vec::new()
    };

    Ok((chip, api.library_path.clone(), out, validations))
}

/// Enumerate all available CUPTI PM-sampling base metrics for the detected NVIDIA chip.
pub fn list_cupti_base_metrics(
    device_index: u32,
    filter: Option<&str>,
) -> Result<(String, PathBuf, Vec<PmuBaseMetric>)> {
    let (chip, lib, list, _) = list_cupti_base_metrics_and_validate(device_index, filter, false)?;
    Ok((chip, lib, list))
}

/// Run native Blackwell/Ada/Ampere/Turing hardware PMU periodic sampling.
/// If `stop_flag` is `Some`, sampling runs until either `duration_ms` elapses or `stop_flag` is set.
pub fn sample_cupti_pmu(
    opts: &PmuCaptureOptions,
    stop_flag: Option<Arc<AtomicBool>>,
) -> CuptiPmReport {
    sample_cupti_pmu_around(opts, stop_flag, |_pass_idx, pass_ms, ext_stop| {
        let dl = Instant::now() + Duration::from_millis(pass_ms);
        while Instant::now() < dl {
            if ext_stop.as_ref().is_some_and(|f| f.load(Ordering::Relaxed)) {
                break;
            }
            let rem = dl.saturating_duration_since(Instant::now());
            std::thread::sleep(rem.min(Duration::from_millis(10)));
        }
        Ok(())
    })
    .unwrap_or_else(|e| error_report(PmuStatusKind::Error, format!("{e:#}"), None, None, opts))
}

/// `(host_obj, config_image, accepted_metrics, dropped_metrics)` of a single-pass config.
type SinglePassConfig = (*mut c_void, Vec<u8>, Vec<String>, Vec<String>);

pub type CuptiRowCallback = Arc<dyn Fn(&[PmuSampleRow]) + Send + Sync>;

/// Run CUPTI PM sampling across 1 or more passes, invoking `run_window(pass_idx, pass_ms, stop_flag)`
/// strictly AFTER `cuptiPmSamplingStart` and BEFORE `cuptiPmSamplingStop`.
/// This guarantees zero overlap between CUPTI session init/teardown and in-process Vulkan submits.
/// If CUPTI cannot start (e.g., `InsufficientPrivileges` / `HardwareBusy` / missing DLL), CUPTI is
/// cleaned up first and `run_window` is still invoked once so Vulkan/NVML measurements complete cleanly.
pub fn sample_cupti_pmu_around<F>(
    opts: &PmuCaptureOptions,
    stop_flag: Option<Arc<AtomicBool>>,
    run_window: F,
) -> Result<CuptiPmReport>
where
    F: FnMut(usize, u64, &Option<Arc<AtomicBool>>) -> Result<()>,
{
    sample_cupti_pmu_around_streaming(opts, stop_flag, None, run_window)
}

/// Same as [`sample_cupti_pmu_around`], but streams hardware-calibrated [`PmuSampleRow`] batches
/// incrementally via `on_rows` as soon as the background decode thread drains them.
pub fn sample_cupti_pmu_around_streaming<F>(
    opts: &PmuCaptureOptions,
    stop_flag: Option<Arc<AtomicBool>>,
    on_rows: Option<CuptiRowCallback>,
    mut run_window: F,
) -> Result<CuptiPmReport>
where
    F: FnMut(usize, u64, &Option<Arc<AtomicBool>>) -> Result<()>,
{
    let api = match CuptiApi::load() {
        Ok(a) => Arc::new(a),
        Err(e) => {
            run_window(0, opts.duration_ms.max(200), &stop_flag)?;
            return Ok(CuptiPmReport {
                status: PmuStatusKind::LibraryNotFound,
                status_detail: Some(format!("{e:#}")),
                library_path: None,
                chip_name: None,
                preset_or_spec: opts.metrics_spec.clone(),
                sample_hz: opts.sample_hz,
                passes_executed: 0,
                total_samples: 0,
                active_samples: 0,
                hw_buffer_overflows: 0,
                duration_ms: 0.0,
                idle_gaps: None,
                metrics: BTreeMap::new(),
                derived: BTreeMap::new(),
                dropped_metrics: Vec::new(),
                clock_calibration: None,
                samples: Vec::new(),
            });
        }
    };

    let lib_path_str = api.library_path.display().to_string();
    let chip = match api.chip_name(opts.device_index) {
        Ok(c) => c,
        Err(e) => {
            drop(api);
            run_window(0, opts.duration_ms.max(200), &stop_flag)?;
            return Ok(error_report(
                PmuStatusKind::UnsupportedGpu,
                format!("{e:#}"),
                Some(lib_path_str),
                None,
                opts,
            ));
        }
    };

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

    let avail = api.try_counter_availability(opts.device_index);
    let pass_plans = resolve_metric_passes(&opts.metrics_spec);
    let num_passes = pass_plans.len().max(1);
    let total_dur_ms = opts.duration_ms.max(100);
    let per_pass_ms = (total_dur_ms / num_passes as u64).max(120);

    let overall_start = Instant::now();
    let mut all_series: BTreeMap<String, Vec<(f64, bool)>> = BTreeMap::new();
    let mut all_derived: BTreeMap<String, Vec<(f64, bool)>> = BTreeMap::new();
    let mut gr_segments: Vec<Vec<(f64, f64)>> = Vec::new();
    let mut all_samples: Vec<PmuSampleRow> = Vec::new();
    let mut last_clock_cal: Option<occam_timeline::ClockCalibrationMeta> = None;
    let mut dropped_all: Vec<String> = Vec::new();
    let mut total_samples = 0usize;
    let mut active_samples = 0usize;
    let mut total_overflows = 0usize;
    let mut passes_executed = 0usize;

    for (pass_idx, pass_metrics) in pass_plans.iter().enumerate() {
        if stop_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Relaxed))
        {
            break;
        }
        let (host, cfg, accepted, dropped) =
            match api.build_single_pass_config(&chip, avail.as_deref(), pass_metrics) {
                Ok(v) => v,
                Err(e) => {
                    dropped_all.push(format!("pass skipped: {e}"));
                    continue;
                }
            };
        dropped_all.extend(dropped);

        let pass_res = run_single_pass_around(
            &api,
            opts.device_index,
            host,
            &cfg,
            &accepted,
            opts.sample_hz.clamp(20, 4000),
            pass_idx,
            per_pass_ms,
            opts.include_samples,
            on_rows.clone(),
            &stop_flag,
            &mut run_window,
        );
        api.destroy_host(host);

        match pass_res {
            Ok(out) => {
                passes_executed += 1;
                total_samples += out.samples_count;
                active_samples += out.active_count;
                total_overflows += out.overflows;
                if !out.gr_timeline.is_empty() {
                    gr_segments.push(out.gr_timeline);
                }
                let pass_derived = compute_pass_derived_series(&out.per_metric);
                for (k, vals) in pass_derived {
                    all_derived.entry(k).or_default().extend(vals);
                }
                for (k, vals) in out.per_metric {
                    all_series.entry(k).or_default().extend(vals);
                }
                if opts.include_samples {
                    all_samples.extend(out.rows);
                }
                if out.clock_calibration.is_some() {
                    last_clock_cal = out.clock_calibration;
                }
            }
            Err(PassErr::Workload(we)) => return Err(we),
            Err(PassErr::Cupti(status, detail)) => {
                // Clean up CUPTI completely before running fallback workload window!
                drop(api);
                if passes_executed == 0 {
                    run_window(0, total_dur_ms, &stop_flag)?;
                }
                return Ok(error_report(
                    status,
                    detail,
                    Some(lib_path_str),
                    Some(chip),
                    opts,
                ));
            }
        }
    }

    let duration_ms = overall_start.elapsed().as_secs_f64() * 1000.0;
    let mut metrics = BTreeMap::new();
    for (name, pairs) in &all_series {
        let vals: Vec<f64> = pairs.iter().map(|(v, _)| *v).collect();
        let mask: Vec<bool> = pairs.iter().map(|(_, a)| *a).collect();
        let any_active = mask.iter().any(|&a| a);
        metrics.insert(
            name.clone(),
            SeriesStats::from_values_with_active(&vals, any_active.then_some(mask.as_slice())),
        );
    }

    let mut derived = BTreeMap::new();
    for (name, pairs) in &all_derived {
        let vals: Vec<f64> = pairs.iter().map(|(v, _)| *v).collect();
        let mask: Vec<bool> = pairs.iter().map(|(_, a)| *a).collect();
        let any_active = mask.iter().any(|&a| a);
        derived.insert(
            name.clone(),
            SeriesStats::from_values_with_active(&vals, any_active.then_some(mask.as_slice())),
        );
    }
    fill_cross_pass_normalized_stalls(&metrics, &mut derived);
    let idle_gaps = IdleGapStats::from_segments(&gr_segments, 5.0);

    Ok(CuptiPmReport {
        status: PmuStatusKind::Ok,
        status_detail: None,
        library_path: Some(lib_path_str),
        chip_name: Some(chip),
        preset_or_spec: opts.metrics_spec.clone(),
        sample_hz: opts.sample_hz,
        passes_executed,
        total_samples,
        active_samples,
        hw_buffer_overflows: total_overflows,
        duration_ms,
        idle_gaps,
        metrics,
        derived,
        dropped_metrics: dropped_all,
        clock_calibration: last_clock_cal,
        samples: all_samples,
    })
}

/// Compute derived per-sample bandwidth series from a single pass's co-sampled metrics
/// (exact 1:1 sample alignment so per-sample subtractions like `pcie_rx_non_sysmem_gb_s`
/// never misalign across multi-pass windows).
pub fn compute_pass_derived_series(
    series: &BTreeMap<String, Vec<(f64, bool)>>,
) -> BTreeMap<String, Vec<(f64, bool)>> {
    let mut out: BTreeMap<String, Vec<(f64, bool)>> = BTreeMap::new();
    let scale = |src: &str, factor: f64| -> Option<Vec<(f64, bool)>> {
        series
            .get(src)
            .map(|pairs| pairs.iter().map(|&(v, a)| (v * factor, a)).collect())
    };
    let ratio_gb_s = |sectors_key: &str, ratio_key: &str| -> Option<Vec<(f64, bool)>> {
        let secs = series.get(sectors_key)?;
        let ratios = series.get(ratio_key)?;
        let len = secs.len().min(ratios.len());
        Some(
            (0..len)
                .map(|i| {
                    let gb_s = (secs[i].0 * ratios[i].0).max(0.0) * 32.0 / 1e9;
                    (gb_s, secs[i].1 || ratios[i].1)
                })
                .collect(),
        )
    };

    // 1 DRAM/L2 sector = 32 bytes
    if let Some(v) = scale("dram__sectors_op_read.sum.per_second", 32.0 / 1e9) {
        out.insert("dram_read_gb_s".to_string(), v);
    }
    if let Some(v) = scale("dram__sectors_op_write.sum.per_second", 32.0 / 1e9) {
        out.insert("dram_write_gb_s".to_string(), v);
    }
    if let (Some(r), Some(w)) = (
        series.get("dram__sectors_op_read.sum.per_second"),
        series.get("dram__sectors_op_write.sum.per_second"),
    ) {
        let len = r.len().min(w.len());
        let vals = (0..len)
            .map(|i| ((r[i].0 + w[i].0) * 32.0 / 1e9, r[i].1 || w[i].1))
            .collect();
        out.insert("dram_total_gb_s".to_string(), vals);
    }

    let pcie_rx = scale("pcie__read_bytes.sum.per_second", 1.0 / 1e9);
    if let Some(ref v) = pcie_rx {
        out.insert("pcie_rx_gb_s".to_string(), v.clone());
    }
    if let Some(v) = scale("pcie__write_bytes.sum.per_second", 1.0 / 1e9) {
        out.insert("pcie_tx_gb_s".to_string(), v);
    }
    if let Some(v) = scale("lts__t_sectors_realtime.sum.per_second", 32.0 / 1e9) {
        out.insert("l2_total_gb_s".to_string(), v);
    }
    if let Some(v) = scale("l1tex__t_sectors.sum.per_second", 32.0 / 1e9) {
        out.insert("l1_total_gb_s".to_string(), v);
    }
    if let Some(v) = scale(
        "syslts__t_sectors_aperture_sysmem_realtime.sum.per_second",
        32.0 / 1e9,
    ) {
        out.insert("sysmem_l2_gb_s".to_string(), v);
    }
    if let Some(v) = scale(
        "syslts__t_sectors_aperture_sysmem_lookup_miss_realtime.sum.per_second",
        32.0 / 1e9,
    ) {
        out.insert("sysmem_l2_miss_gb_s".to_string(), v);
    }

    // L2 aperture ratios (when `aperture` or `all` preset collects LTS aperture proportions)
    let l2_sysmem_rd = ratio_gb_s(
        "lts__t_sectors_realtime.sum.per_second",
        "lts__average_t_sector_aperture_sysmem_op_read.ratio",
    );
    let l2_sysmem_wr = ratio_gb_s(
        "lts__t_sectors_realtime.sum.per_second",
        "lts__average_t_sector_aperture_sysmem_op_write.ratio",
    );
    let l2_device_rd = ratio_gb_s(
        "lts__t_sectors_realtime.sum.per_second",
        "lts__average_t_sector_aperture_device_op_read.ratio",
    );
    let l2_device_wr = ratio_gb_s(
        "lts__t_sectors_realtime.sum.per_second",
        "lts__average_t_sector_aperture_device_op_write.ratio",
    );
    if let Some(ref v) = l2_sysmem_rd {
        out.insert("l2_aperture_sysmem_read_gb_s".to_string(), v.clone());
    }
    if let Some(ref v) = l2_sysmem_wr {
        out.insert("l2_aperture_sysmem_write_gb_s".to_string(), v.clone());
    }
    if let Some(ref v) = l2_device_rd {
        out.insert("l2_aperture_device_read_gb_s".to_string(), v.clone());
    }
    if let Some(ref v) = l2_device_wr {
        out.insert("l2_aperture_device_write_gb_s".to_string(), v.clone());
    }

    // Actual GPU L2 misses reading SysMem/DDR5 over PCIe
    let gpu_sysmem_rd = scale(
        "syslts__t_sectors_op_read_lookup_miss_realtime.sum.per_second",
        32.0 / 1e9,
    )
    .or_else(|| l2_sysmem_rd.clone());
    if let Some(ref v) = gpu_sysmem_rd {
        out.insert("gpu_sysmem_read_gb_s".to_string(), v.clone());
    }

    // Actual GPU L2 writes targeting SysMem/DDR5 over PCIe
    let gpu_sysmem_wr = scale(
        "syslts__t_sectors_op_write_realtime.sum.per_second",
        32.0 / 1e9,
    )
    .or_else(|| {
        scale(
            "syslts__t_sectors_op_write_lookup_miss_realtime.sum.per_second",
            32.0 / 1e9,
        )
    })
    .or_else(|| l2_sysmem_wr.clone());
    if let Some(v) = gpu_sysmem_wr {
        out.insert("gpu_sysmem_write_gb_s".to_string(), v);
    }

    // Actual GDDR7 device-aperture read/write traffic
    let gpu_vram_rd = scale("dram__sectors_op_read.sum.per_second", 32.0 / 1e9)
        .or_else(|| scale("dram__bytes_op_read.sum.per_second", 1.0 / 1e9))
        .or_else(|| l2_device_rd.clone());
    if let Some(v) = gpu_vram_rd {
        out.insert("gpu_vram_read_gb_s".to_string(), v);
    }
    let gpu_vram_wr = scale("dram__sectors_op_write.sum.per_second", 32.0 / 1e9)
        .or_else(|| scale("dram__bytes_op_write.sum.per_second", 1.0 / 1e9))
        .or_else(|| l2_device_wr.clone());
    if let Some(v) = gpu_vram_wr {
        out.insert("gpu_vram_write_gb_s".to_string(), v);
    }

    // Non-SysMem PCIe RX = max(0, pcie_rx - gpu_sysmem_read): CPU->BAR1 ReBAR writes + DMA copy uploads!
    if let (Some(rx), Some(sys_rd)) = (pcie_rx.as_ref(), gpu_sysmem_rd.as_ref()) {
        let len = rx.len().min(sys_rd.len());
        let non_sys = (0..len)
            .map(|i| ((rx[i].0 - sys_rd[i].0).max(0.0), rx[i].1 || sys_rd[i].1))
            .collect();
        out.insert("pcie_rx_non_sysmem_gb_s".to_string(), non_sys);
    }

    // Friendly clock MHz from gb20x preset
    if let Some(v) = scale("gpc__cycles_elapsed.avg.per_second", 1e-6) {
        out.insert("gpc_clock_mhz".to_string(), v);
    }
    if let Some(v) = scale("sys__cycles_elapsed.avg.per_second", 1e-6) {
        out.insert("sys_clock_mhz".to_string(), v);
    }

    // Total active warps (% of peak warp slots over elapsed cycles), from direct smsp__warps_active
    // OR the exact sum of co-sampled per-stage TPC realtime warp counters (vtg + ps + cs).
    let active_warps_pct: Option<Vec<(f64, bool)>> = series
        .get("smsp__warps_active.avg.pct_of_peak_sustained_elapsed")
        .cloned()
        .or_else(|| {
            let vtg = series
                .get("tpc__warps_active_shader_vtg_realtime.avg.pct_of_peak_sustained_elapsed");
            let ps = series
                .get("tpc__warps_active_shader_ps_realtime.avg.pct_of_peak_sustained_elapsed");
            let cs = series
                .get("tpc__warps_active_shader_cs_realtime.avg.pct_of_peak_sustained_elapsed");
            let present: Vec<&Vec<(f64, bool)>> = [vtg, ps, cs].into_iter().flatten().collect();
            if present.is_empty() {
                return None;
            }
            let len = present.iter().map(|v| v.len()).min().unwrap_or(0);
            Some(
                (0..len)
                    .map(|i| {
                        let sum: f64 = present.iter().map(|v| v[i].0.max(0.0)).sum();
                        let act = present.iter().any(|v| v[i].1);
                        (sum, act)
                    })
                    .collect(),
            )
        });

    if let Some(ref warps_pct) = active_warps_pct {
        out.insert("warps_active_total_pct".to_string(), warps_pct.clone());

        // Normalize every co-sampled `smsp__warps_issue_stalled_*` reason by active warps so
        // low-occupancy shaders (e.g. 128-reg compute/RT shaders at 0.25% slot occupancy) reveal
        // their true stall breakdown (% of active warps) instead of hiding behind ~0.2%.
        const MIN_ACTIVE_WARPS_PCT: f64 = 0.05;
        for (metric_name, stall_series) in series {
            if let Some(short) = normalize_stall_metric_short_name(metric_name) {
                let len = stall_series.len().min(warps_pct.len());
                let mut norm_vals = Vec::with_capacity(len);
                for i in 0..len {
                    let denom = warps_pct[i].0;
                    if denom >= MIN_ACTIVE_WARPS_PCT {
                        let pct = (stall_series[i].0 / denom * 100.0).clamp(0.0, 100.0);
                        norm_vals.push((pct, stall_series[i].1 || warps_pct[i].1));
                    }
                }
                if !norm_vals.is_empty() {
                    out.insert(format!("stall_norm_{short}_pct"), norm_vals);
                }
            }
        }
    }

    out
}

/// Fallback cross-pass normalization: if a pass could not co-sample `tpc__warps_active_shader_*`
/// alongside an SMSP stall metric (e.g. older CUDA 12.8 chip DB), normalize any missing
/// `stall_norm_<reason>_pct` entries using the session-wide active warp slot occupancy.
pub fn fill_cross_pass_normalized_stalls(
    metrics: &BTreeMap<String, SeriesStats>,
    derived: &mut BTreeMap<String, SeriesStats>,
) {
    let denom = derived
        .get("warps_active_total_pct")
        .filter(|s| s.count > 0)
        .map(|s| s.representative())
        .or_else(|| {
            metrics
                .get("smsp__warps_active.avg.pct_of_peak_sustained_elapsed")
                .filter(|s| s.count > 0)
                .map(|s| s.representative())
        });
    let Some(denom) = denom else {
        return;
    };
    if denom < 0.05 {
        return;
    }
    let scale = 100.0 / denom;
    for (metric_name, st) in metrics {
        if st.count == 0 {
            continue;
        }
        let Some(short) = normalize_stall_metric_short_name(metric_name) else {
            continue;
        };
        let key = format!("stall_norm_{short}_pct");
        if derived.contains_key(&key) {
            continue;
        }
        derived.insert(
            key,
            SeriesStats {
                count: st.count,
                mean: (st.mean * scale).clamp(0.0, 100.0),
                active_mean: st.active_mean.map(|v| (v * scale).clamp(0.0, 100.0)),
                min: (st.min * scale).clamp(0.0, 100.0),
                p50: (st.p50 * scale).clamp(0.0, 100.0),
                p90: (st.p90 * scale).clamp(0.0, 100.0),
                p99: (st.p99 * scale).clamp(0.0, 100.0),
                max: (st.max * scale).clamp(0.0, 100.0),
            },
        );
    }
}

fn normalize_stall_metric_short_name(metric: &str) -> Option<&'static str> {
    let base = metric.split('.').next()?;
    match base {
        "smsp__warps_issue_stalled_long_scoreboard"
        | "smsp__warps_issue_stalled_long_scoreboard_pipe_l1tex" => Some("long_scoreboard"),
        "smsp__warps_issue_stalled_short_scoreboard" => Some("short_scoreboard"),
        "smsp__warps_issue_stalled_barrier" => Some("barrier"),
        "smsp__warps_issue_stalled_drain" => Some("drain"),
        "smsp__warps_issue_stalled_membar" => Some("membar"),
        "smsp__warps_issue_stalled_wait" => Some("wait"),
        "smsp__warps_issue_stalled_not_selected" => Some("not_selected"),
        "smsp__warps_issue_stalled_selected" => Some("selected"),
        "smsp__warps_issue_stalled_math_pipe_throttle" => Some("math_pipe_throttle"),
        "smsp__warps_issue_stalled_lg_throttle" => Some("lg_throttle"),
        "smsp__warps_issue_stalled_mio_throttle"
        | "smsp__warps_issue_stalled_mio_throttle_pipe_mio" => Some("mio_throttle"),
        "smsp__warps_issue_stalled_tex_throttle" => Some("tex_throttle"),
        "smsp__warps_issue_stalled_branch_resolving" => Some("branch_resolving"),
        "smsp__warps_issue_stalled_no_instruction" => Some("no_instruction"),
        "smsp__warps_issue_stalled_dispatch_stall" => Some("dispatch_stall"),
        "smsp__warps_issue_stalled_sleeping" => Some("sleeping"),
        "smsp__warps_issue_stalled_misc" => Some("misc"),
        _ => None,
    }
}

struct PassOutput {
    samples_count: usize,
    active_count: usize,
    overflows: usize,
    per_metric: BTreeMap<String, Vec<(f64, bool)>>,
    gr_timeline: Vec<(f64, f64)>,
    rows: Vec<PmuSampleRow>,
    clock_calibration: Option<occam_timeline::ClockCalibrationMeta>,
}

struct SendPtr(*mut c_void);
unsafe impl Send for SendPtr {}
impl SendPtr {
    fn as_ptr(&self) -> *mut c_void {
        self.0
    }
}

enum PassErr {
    Cupti(PmuStatusKind, String),
    Workload(anyhow::Error),
}

#[allow(clippy::too_many_arguments)]
fn run_single_pass_around<F>(
    api: &Arc<CuptiApi>,
    device_index: u32,
    host: *mut c_void,
    cfg: &[u8],
    metrics: &[String],
    sample_hz: u32,
    pass_idx: usize,
    duration_ms: u64,
    include_samples: bool,
    on_rows: Option<CuptiRowCallback>,
    external_stop: &Option<Arc<AtomicBool>>,
    run_window: &mut F,
) -> std::result::Result<PassOutput, PassErr>
where
    F: FnMut(usize, u64, &Option<Arc<AtomicBool>>) -> Result<()>,
{
    let mut en_p = CuptiPmSamplingEnableParams {
        struct_size: std::mem::size_of::<CuptiPmSamplingEnableParams>(),
        p_priv: std::ptr::null_mut(),
        device_index: device_index as usize,
        p_pm_sampling_object: std::ptr::null_mut(),
    };
    let rc = unsafe { (api.pm_enable)(&mut en_p) };
    if rc != CUPTI_SUCCESS || en_p.p_pm_sampling_object.is_null() {
        let (s, d) = classify_cupti_error(api, "cuptiPmSamplingEnable", rc);
        return Err(PassErr::Cupti(s, d));
    }
    let pm_obj = en_p.p_pm_sampling_object;

    // Ensure pm_disable always runs on every exit path
    struct PmDisableGuard<'a> {
        api: &'a CuptiApi,
        pm_obj: *mut c_void,
    }
    impl Drop for PmDisableGuard<'_> {
        fn drop(&mut self) {
            let mut p = CuptiPmSamplingObjectParams {
                struct_size: std::mem::size_of::<CuptiPmSamplingObjectParams>(),
                p_priv: std::ptr::null_mut(),
                p_pm_sampling_object: self.pm_obj,
            };
            unsafe {
                let _ = (self.api.pm_disable)(&mut p);
            }
        }
    }
    let _pm_guard = PmDisableGuard { api, pm_obj };

    let interval_ns = (1_000_000_000u64 / sample_hz as u64).max(100_000); // >= 100 us
    let hw_buf_bytes: usize = 32 * 1024 * 1024; // 32 MiB HW ring buffer

    // Prefer GPU_TIME_INTERVAL (fixed nanoseconds, Ampere+ / Blackwell), fallback to SYSCLK_INTERVAL
    let mut set_p = CuptiPmSamplingSetConfigParams {
        struct_size: std::mem::size_of::<CuptiPmSamplingSetConfigParams>(),
        p_priv: std::ptr::null_mut(),
        p_pm_sampling_object: pm_obj,
        config_size: cfg.len(),
        p_config: cfg.as_ptr(),
        hardware_buffer_size: hw_buf_bytes,
        sampling_interval: interval_ns,
        trigger_mode: CUPTI_PM_SAMPLING_TRIGGER_MODE_GPU_TIME_INTERVAL,
        hw_buffer_append_mode: CUPTI_PM_SAMPLING_HW_APPEND_KEEP_OLDEST,
    };
    let mut rc = unsafe { (api.pm_set_config)(&mut set_p) };
    if rc == CUPTI_ERROR_NOT_SUPPORTED || rc == CUPTI_ERROR_INVALID_PARAMETER {
        set_p.trigger_mode = CUPTI_PM_SAMPLING_TRIGGER_MODE_GPU_SYSCLK_INTERVAL;
        // ~1.5 GHz sysclk fallback estimate
        set_p.sampling_interval = (1_500_000_000u64 / sample_hz as u64).max(100_000);
        rc = unsafe { (api.pm_set_config)(&mut set_p) };
    }
    if rc != CUPTI_SUCCESS {
        let (s, d) = classify_cupti_error(api, "cuptiPmSamplingSetConfig", rc);
        return Err(PassErr::Cupti(s, d));
    }

    let c_names: Vec<CString> = metrics
        .iter()
        .map(|m| CString::new(m.as_str()).unwrap())
        .collect();
    let ptrs: Vec<*const c_char> = c_names.iter().map(|c| c.as_ptr()).collect();
    let max_samples: u32 = 2048;

    let mut cd_sz_p = CuptiPmSamplingGetCounterDataSizeParams {
        struct_size: std::mem::size_of::<CuptiPmSamplingGetCounterDataSizeParams>(),
        p_priv: std::ptr::null_mut(),
        p_pm_sampling_object: pm_obj,
        p_metric_names: ptrs.as_ptr(),
        num_metrics: ptrs.len(),
        max_samples,
        counter_data_size: 0,
    };
    let rc = unsafe { (api.pm_get_counter_data_size)(&mut cd_sz_p) };
    if rc != CUPTI_SUCCESS || cd_sz_p.counter_data_size == 0 {
        let (s, d) = classify_cupti_error(api, "cuptiPmSamplingGetCounterDataSize", rc);
        return Err(PassErr::Cupti(s, d));
    }
    let mut cd_buf = vec![0u8; cd_sz_p.counter_data_size];
    let mut cd_init_p = CuptiPmSamplingCounterDataImageInitParams {
        struct_size: std::mem::size_of::<CuptiPmSamplingCounterDataImageInitParams>(),
        p_priv: std::ptr::null_mut(),
        p_pm_sampling_object: pm_obj,
        counter_data_size: cd_buf.len(),
        p_counter_data: cd_buf.as_mut_ptr(),
    };
    let rc = unsafe { (api.pm_counter_data_init)(&mut cd_init_p) };
    if rc != CUPTI_SUCCESS {
        let (s, d) = classify_cupti_error(api, "cuptiPmSamplingCounterDataImageInitialize", rc);
        return Err(PassErr::Cupti(s, d));
    }

    // Start hardware PM sampling
    let qpc_freq = occam_timeline::qpc_freq();
    let pass_start_qpc = occam_timeline::qpc_now();
    let mut ss_p = CuptiPmSamplingObjectParams {
        struct_size: std::mem::size_of::<CuptiPmSamplingObjectParams>(),
        p_priv: std::ptr::null_mut(),
        p_pm_sampling_object: pm_obj,
    };
    let rc = unsafe { (api.pm_start)(&mut ss_p) };
    if rc != CUPTI_SUCCESS {
        let (s, d) = classify_cupti_error(api, "cuptiPmSamplingStart", rc);
        return Err(PassErr::Cupti(s, d));
    }

    // Tight hardware clock-pair anchor (`cuptiGetTimestamp` <-> `QueryPerformanceCounter`)
    // sampled immediately after `pm_start` so streamed samples have sub-10us QPC calibration.
    let start_pair = occam_timeline::sample_clock_pair(|| api.get_timestamp(), 5);
    let live_cal = start_pair.map(|p| occam_timeline::NsToQpcCalibration::from_pair(p, qpc_freq));
    let capture_rows = include_samples || on_rows.is_some();

    // Background decode thread continuously drains the HW buffer into evaluated metric vectors
    let decode_stop = Arc::new(AtomicBool::new(false));
    let decode_stop_bg = decode_stop.clone();
    let api_bg = api.clone();
    let metrics_bg = metrics.to_vec();
    let pm_ptr = SendPtr(pm_obj);
    let host_ptr = SendPtr(host);
    let on_rows_bg = on_rows;

    let decode_thread = std::thread::spawn(move || -> std::result::Result<PassOutput, String> {
        let pm_obj = pm_ptr.as_ptr();
        let host = host_ptr.as_ptr();
        let c_names: Vec<CString> = metrics_bg
            .iter()
            .map(|m| CString::new(m.as_str()).unwrap())
            .collect();
        let ptrs: Vec<*const c_char> = c_names.iter().map(|c| c.as_ptr()).collect();
        let mut eval_vals = vec![0.0f64; metrics_bg.len()];

        let mut per_metric: BTreeMap<String, Vec<(f64, bool)>> = BTreeMap::new();
        for m in &metrics_bg {
            per_metric.insert(m.clone(), Vec::new());
        }
        let mut rows = Vec::new();
        let mut gr_timeline: Vec<(f64, f64)> = Vec::new();
        let default_dt_ms = 1000.0 / (sample_hz.max(1) as f64);
        let mut samples_count = 0usize;
        let mut active_count = 0usize;
        let mut overflows = 0usize;

        let gr_idx = metrics_bg
            .iter()
            .position(|m| m.starts_with("gr__cycles_active"));

        let mut drain_once = |cd_buf: &mut [u8]| -> std::result::Result<usize, String> {
            let mut dec_p = CuptiPmSamplingDecodeDataParams {
                struct_size: cupti_struct_size!(CuptiPmSamplingDecodeDataParams, overflow, u8),
                p_priv: std::ptr::null_mut(),
                p_pm_sampling_object: pm_obj,
                p_counter_data_image: cd_buf.as_mut_ptr(),
                counter_data_image_size: cd_buf.len(),
                decode_stop_reason: 0,
                overflow: 0,
            };
            let rc = unsafe { (api_bg.pm_decode)(&mut dec_p) };
            if rc != CUPTI_SUCCESS {
                return Err(format!(
                    "cuptiPmSamplingDecodeData failed: {} ({rc})",
                    api_bg.result_str(rc)
                ));
            }
            if dec_p.overflow != 0 {
                overflows += 1;
            }

            let mut info_p = CuptiPmSamplingGetCounterDataInfoParams {
                struct_size: std::mem::size_of::<CuptiPmSamplingGetCounterDataInfoParams>(),
                p_priv: std::ptr::null_mut(),
                p_counter_data_image: cd_buf.as_ptr(),
                counter_data_image_size: cd_buf.len(),
                num_total_samples: 0,
                num_populated_samples: 0,
                num_completed_samples: 0,
            };
            let rc = unsafe { (api_bg.pm_get_counter_data_info)(&mut info_p) };
            if rc != CUPTI_SUCCESS {
                return Err(format!(
                    "cuptiPmSamplingGetCounterDataInfo failed: {} ({rc})",
                    api_bg.result_str(rc)
                ));
            }

            let completed = info_p.num_completed_samples;
            let mut batch_stream: Vec<PmuSampleRow> = if on_rows_bg.is_some() {
                Vec::with_capacity(completed)
            } else {
                Vec::new()
            };
            for idx in 0..completed {
                let mut si_p = CuptiPmSamplingCounterDataGetSampleInfoParams {
                    struct_size: std::mem::size_of::<CuptiPmSamplingCounterDataGetSampleInfoParams>(
                    ),
                    p_priv: std::ptr::null_mut(),
                    p_pm_sampling_object: pm_obj,
                    p_counter_data_image: cd_buf.as_ptr(),
                    counter_data_image_size: cd_buf.len(),
                    sample_index: idx,
                    start_timestamp: 0,
                    end_timestamp: 0,
                };
                let _ = unsafe { (api_bg.pm_get_sample_info)(&mut si_p) };

                let mut ev_p = CuptiProfilerHostEvaluateToGpuValuesParams {
                    struct_size: std::mem::size_of::<CuptiProfilerHostEvaluateToGpuValuesParams>(),
                    p_priv: std::ptr::null_mut(),
                    p_host_object: host,
                    p_counter_data_image: cd_buf.as_ptr(),
                    counter_data_image_size: cd_buf.len(),
                    range_index: idx,
                    pp_metric_names: ptrs.as_ptr(),
                    num_metrics: ptrs.len(),
                    p_metric_values: eval_vals.as_mut_ptr(),
                };
                let rc = unsafe { (api_bg.host_evaluate)(&mut ev_p) };
                if rc != CUPTI_SUCCESS {
                    continue;
                }

                let is_active = gr_idx.map(|gi| eval_vals[gi] >= 1.0).unwrap_or(true);
                if let Some(gi) = gr_idx {
                    let dt_ms = if si_p.end_timestamp > si_p.start_timestamp {
                        (si_p.end_timestamp - si_p.start_timestamp) as f64 / 1e6
                    } else {
                        default_dt_ms
                    };
                    gr_timeline.push((dt_ms, eval_vals[gi]));
                }
                samples_count += 1;
                if is_active {
                    active_count += 1;
                }

                let mut row_map = if capture_rows {
                    Some(BTreeMap::new())
                } else {
                    None
                };
                for (mi, name) in metrics_bg.iter().enumerate() {
                    let v = eval_vals[mi];
                    if let Some(vec) = per_metric.get_mut(name) {
                        vec.push((v, is_active));
                    }
                    if let Some(ref mut rm) = row_map {
                        rm.insert(name.clone(), v);
                    }
                }
                if let Some(rm) = row_map {
                    let (start_qpc, end_qpc) = if let Some(cal) = live_cal {
                        (
                            cal.to_qpc(si_p.start_timestamp),
                            cal.to_qpc(si_p.end_timestamp.max(si_p.start_timestamp)),
                        )
                    } else {
                        (0, 0)
                    };
                    let row = PmuSampleRow {
                        start_qpc,
                        end_qpc,
                        start_ns: si_p.start_timestamp,
                        end_ns: si_p.end_timestamp,
                        values: rm,
                    };
                    if include_samples {
                        rows.push(row.clone());
                    }
                    if on_rows_bg.is_some() {
                        batch_stream.push(row);
                    }
                }
            }

            if !batch_stream.is_empty()
                && let Some(ref cb) = on_rows_bg
            {
                cb(&batch_stream);
            }

            if completed > 0 {
                let mut reset_p = CuptiPmSamplingCounterDataImageInitParams {
                    struct_size: std::mem::size_of::<CuptiPmSamplingCounterDataImageInitParams>(),
                    p_priv: std::ptr::null_mut(),
                    p_pm_sampling_object: pm_obj,
                    counter_data_size: cd_buf.len(),
                    p_counter_data: cd_buf.as_mut_ptr(),
                };
                let _ = unsafe { (api_bg.pm_counter_data_init)(&mut reset_p) };
            }
            Ok(completed)
        };

        while !decode_stop_bg.load(Ordering::Relaxed) {
            let n = drain_once(&mut cd_buf)?;
            if n == 0 {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        // Final drain after stop
        for _ in 0..4 {
            if drain_once(&mut cd_buf)? == 0 {
                break;
            }
        }

        Ok(PassOutput {
            samples_count,
            active_count,
            overflows,
            per_metric,
            gr_timeline,
            rows,
            clock_calibration: None,
        })
    });

    // Execute caller workload strictly inside the active PM sampling window
    let work_res = run_window(pass_idx, duration_ms, external_stop);

    // Sample the closing hardware clock pair strictly before `pm_stop` / teardown.
    let end_pair = occam_timeline::sample_clock_pair(|| api.get_timestamp(), 5);
    let _ = unsafe { (api.pm_stop)(&mut ss_p) };
    decode_stop.store(true, Ordering::Relaxed);

    let mut out = decode_thread
        .join()
        .map_err(|_| {
            PassErr::Cupti(
                PmuStatusKind::Error,
                "PMU decode thread panicked".to_string(),
            )
        })?
        .map_err(|e| PassErr::Cupti(PmuStatusKind::Error, e))?;

    let (cal_opt, method) = match (start_pair, end_pair) {
        (Some(sp), Some(ep)) => {
            let cal = occam_timeline::NsToQpcCalibration::from_pair_endpoints(sp, ep, qpc_freq);
            let m = if cal.two_point {
                "cupti_get_timestamp_2pt"
            } else {
                "cupti_get_timestamp_1pt"
            };
            (Some(cal), m)
        }
        (Some(sp), None) => (
            Some(occam_timeline::NsToQpcCalibration::from_pair(sp, qpc_freq)),
            "cupti_get_timestamp_1pt",
        ),
        (None, Some(ep)) => (
            Some(occam_timeline::NsToQpcCalibration::from_pair(ep, qpc_freq)),
            "cupti_get_timestamp_1pt",
        ),
        (None, None) => {
            let first_ns = out.rows.first().map(|r| r.start_ns).unwrap_or(0);
            if first_ns > 0 {
                (
                    Some(occam_timeline::NsToQpcCalibration::from_start_fallback(
                        pass_start_qpc,
                        first_ns,
                        qpc_freq,
                    )),
                    "uncalibrated_start_fallback",
                )
            } else {
                (None, "none")
            }
        }
    };

    if let Some(cal) = cal_opt {
        out.clock_calibration = Some(cal.meta(method));
        for row in &mut out.rows {
            row.start_qpc = cal.to_qpc(row.start_ns);
            row.end_qpc = cal.to_qpc(row.end_ns.max(row.start_ns));
        }
    }

    if let Err(we) = work_res {
        return Err(PassErr::Workload(we));
    }

    Ok(out)
}

fn classify_cupti_error(api: &CuptiApi, op: &str, rc: c_int) -> (PmuStatusKind, String) {
    let err_name = api.result_str(rc);
    match rc {
        CUPTI_ERROR_INSUFFICIENT_PRIVILEGES => (
            PmuStatusKind::InsufficientPrivileges,
            format!(
                "{op} failed: {err_name} (ERR_NVGPUCTRPERM). Enable 'Allow access to the GPU performance counters to all users' in NVIDIA Control Panel -> Developer -> Manage GPU Performance Counters, or run elevated."
            ),
        ),
        CUPTI_ERROR_HARDWARE_BUSY => (
            PmuStatusKind::HardwareBusy,
            format!(
                "{op} failed: {err_name} ({rc}). Either another profiler holds the GPU PMU or Windows NVIDIA driver rejected non-admin PMU access (ERR_NVGPUCTRPERM on older CUPTI DLLs — try newer CUPTI via OCCAM_NVPERF_DIR or run elevated)."
            ),
        ),
        CUPTI_ERROR_NOT_SUPPORTED => (
            PmuStatusKind::UnsupportedGpu,
            format!("{op} failed: {err_name} ({rc})"),
        ),
        _ => (
            PmuStatusKind::Error,
            format!("{op} failed: {err_name} ({rc})"),
        ),
    }
}

fn error_report(
    status: PmuStatusKind,
    detail: String,
    library_path: Option<String>,
    chip_name: Option<String>,
    opts: &PmuCaptureOptions,
) -> CuptiPmReport {
    CuptiPmReport {
        status,
        status_detail: Some(detail),
        library_path,
        chip_name,
        preset_or_spec: opts.metrics_spec.clone(),
        sample_hz: opts.sample_hz,
        passes_executed: 0,
        total_samples: 0,
        active_samples: 0,
        hw_buffer_overflows: 0,
        duration_ms: 0.0,
        idle_gaps: None,
        metrics: BTreeMap::new(),
        derived: BTreeMap::new(),
        dropped_metrics: Vec::new(),
        clock_calibration: None,
        samples: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cupti_version_scoring_prefers_modern_blackwell_dlls() {
        assert!(
            cupti_version_score("cupti64_135.dll") > cupti_version_score("cupti64_2025.1.0.dll")
        );
        assert!(
            cupti_version_score("cupti64_2025.1.0.dll") > cupti_version_score("cupti64_118.dll")
        );
        assert!(cupti_version_score("cupti64_129.dll") > cupti_version_score("cupti64_128.dll"));
    }

    #[test]
    fn metric_presets_resolve_cleanly() {
        assert_eq!(resolve_metric_passes("overview").len(), 1);
        assert_eq!(resolve_metric_passes("gb20x").len(), 1);
        assert_eq!(resolve_metric_passes("memory").len(), 1);
        assert_eq!(resolve_metric_passes("pcie").len(), 1);
        assert_eq!(resolve_metric_passes("aperture").len(), 2);
        assert_eq!(resolve_metric_passes("rt").len(), 1);
        assert_eq!(
            resolve_metric_passes("frontend"),
            resolve_metric_passes("wfi")
        );
        assert!(!resolve_metric_passes("frontend").is_empty());
        let fe_flat: Vec<String> = resolve_metric_passes("frontend")
            .into_iter()
            .flatten()
            .collect();
        assert!(fe_flat.iter().any(|m| m.contains("fe__cycles_cmd_wfi")));
        assert!(
            fe_flat
                .iter()
                .any(|m| m.contains("gpu__scheduler_engine_gr_cycles_stalled_cmd_semacquire"))
        );
        assert!(resolve_metric_passes("stalls").len() >= 14);
        assert!(resolve_metric_passes("stalls_norm").len() >= 18);
        assert!(resolve_metric_passes("lmem").len() >= 4);
        assert!(resolve_metric_passes("all").len() >= 14);
        // Verify every stall pass co-samples per-stage TPC active warps for normalization
        for pass in resolve_metric_passes("stalls") {
            assert!(
                pass.iter()
                    .any(|m| m.contains("tpc__warps_active_shader_cs_realtime"))
            );
            assert!(
                pass.iter()
                    .any(|m| m.contains("tpc__warps_active_shader_ps_realtime"))
            );
            assert!(
                pass.iter()
                    .any(|m| m.contains("tpc__warps_active_shader_vtg_realtime"))
            );
        }
        let gb_flat: Vec<String> = resolve_metric_passes("gb20x")
            .into_iter()
            .flatten()
            .collect();
        assert!(
            gb_flat
                .iter()
                .any(|m| m.contains("fe__cycles_stalled_cmd_wfi_queue_sync"))
        );
        assert!(
            gb_flat
                .iter()
                .any(|m| m.contains("tpc__warps_active_shader_cs_realtime"))
        );
        // Verify drain and membar stalls are in stalls and all presets
        let stalls_flat: Vec<String> = resolve_metric_passes("stalls")
            .into_iter()
            .flatten()
            .collect();
        assert!(stalls_flat.iter().any(|m| m.contains("stalled_barrier")));
        assert!(stalls_flat.iter().any(|m| m.contains("stalled_drain")));
        assert!(stalls_flat.iter().any(|m| m.contains("stalled_membar")));
        assert!(
            stalls_flat
                .iter()
                .any(|m| m.contains("stalled_long_scoreboard_pipe_l1tex"))
        );
        assert_eq!(
            resolve_metric_passes(
                "gr__cycles_active.sum.pct_of_peak_sustained_elapsed,pcie__read_bytes.sum.per_second"
            ),
            vec![vec![
                "gr__cycles_active.sum.pct_of_peak_sustained_elapsed".to_string(),
                "pcie__read_bytes.sum.per_second".to_string()
            ]]
        );
    }

    #[test]
    fn computes_aperture_split_and_non_sysmem_pcie_rx() {
        let mut pass = BTreeMap::new();
        // PCIe RX = 20 GB/s total, but GPU SysMem read misses = only 2 GB/s (62.5M sectors/s * 32B)
        // => pcie_rx_non_sysmem_gb_s (CPU->BAR1 / DMA upload) = 18 GB/s!
        pass.insert(
            "pcie__read_bytes.sum.per_second".to_string(),
            vec![(20.0e9, true), (22.0e9, true)],
        );
        pass.insert(
            "pcie__write_bytes.sum.per_second".to_string(),
            vec![(3.0e9, true), (3.0e9, true)],
        );
        pass.insert(
            "syslts__t_sectors_op_read_lookup_miss_realtime.sum.per_second".to_string(),
            vec![(2.0e9 / 32.0, true), (2.0e9 / 32.0, true)],
        );
        pass.insert(
            "syslts__t_sectors_op_write_realtime.sum.per_second".to_string(),
            vec![(1.5e9 / 32.0, true), (1.5e9 / 32.0, true)],
        );
        pass.insert(
            "dram__sectors_op_read.sum.per_second".to_string(),
            vec![(400.0e9 / 32.0, true), (400.0e9 / 32.0, true)],
        );
        pass.insert(
            "dram__sectors_op_write.sum.per_second".to_string(),
            vec![(100.0e9 / 32.0, true), (100.0e9 / 32.0, true)],
        );
        let derived = compute_pass_derived_series(&pass);
        assert!((derived["gpu_sysmem_read_gb_s"][0].0 - 2.0).abs() < 1e-6);
        assert!((derived["gpu_sysmem_write_gb_s"][0].0 - 1.5).abs() < 1e-6);
        assert!((derived["gpu_vram_read_gb_s"][0].0 - 400.0).abs() < 1e-6);
        assert!((derived["gpu_vram_write_gb_s"][0].0 - 100.0).abs() < 1e-6);
        assert!((derived["pcie_rx_non_sysmem_gb_s"][0].0 - 18.0).abs() < 1e-6);
        assert!((derived["pcie_rx_non_sysmem_gb_s"][1].0 - 20.0).abs() < 1e-6);
    }

    #[test]
    fn normalizes_low_occupancy_warp_stalls_by_active_warps() {
        let mut pass = BTreeMap::new();
        // Low-occupancy 128-reg shader: only 0.25% of peak warp slots active (0.05 VTG + 0.05 PS + 0.15 CS)
        // Raw stall looks tiny (0.20%), but normalized by active warps it is 80.0%!
        pass.insert(
            "tpc__warps_active_shader_vtg_realtime.avg.pct_of_peak_sustained_elapsed".to_string(),
            vec![(0.05, true), (0.0, false)],
        );
        pass.insert(
            "tpc__warps_active_shader_ps_realtime.avg.pct_of_peak_sustained_elapsed".to_string(),
            vec![(0.05, true), (0.0, false)],
        );
        pass.insert(
            "tpc__warps_active_shader_cs_realtime.avg.pct_of_peak_sustained_elapsed".to_string(),
            vec![(0.15, true), (0.0, false)],
        );
        pass.insert(
            "smsp__warps_issue_stalled_long_scoreboard_pipe_l1tex.avg.pct_of_peak_sustained_elapsed"
                .to_string(),
            vec![(0.20, true), (0.0, false)],
        );
        let derived = compute_pass_derived_series(&pass);
        assert!((derived["warps_active_total_pct"][0].0 - 0.25).abs() < 1e-6);
        assert_eq!(derived["stall_norm_long_scoreboard_pct"].len(), 1);
        assert!((derived["stall_norm_long_scoreboard_pct"][0].0 - 80.0).abs() < 1e-6);
    }
}
