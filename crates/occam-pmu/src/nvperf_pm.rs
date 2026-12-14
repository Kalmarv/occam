//! Layer B2 — Native NVIDIA Hardware PMU Periodic Sampler via dynamic NvPerf
//! (`nvperf_target.dll` + `nvperf_grfx_host.dll` / `nvperf_host.dll`).
//!
//! ZERO `nvcuda.dll`, ZERO `cuInit()`, ZERO CUDA context.
//! Loads NVIDIA's graphics driver interface via `NVPW_D3D12_LoadDriver` (falling back to
//! `NVPW_D3D11_LoadDriver` / `NVPW_OpenGL_LoadDriver`), avoiding the CUDA/Vulkan GR context
//! collision that stalls live Vulkan workloads under CUPTI PM sampling.
//!
//! Supports two-phase pre-spawn initialization (`NvperfSession::prepare` BEFORE spawning the
//! child Vulkan process -> `NvperfSession::capture` after `delay_ms`) as well as live attach.

#![allow(unsafe_op_in_unsafe_fn)]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use windows::Win32::Foundation::{FreeLibrary, HMODULE};
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
    LoadLibraryExW,
};
use windows::core::{PCSTR, PCWSTR};

use crate::cupti_pm::{
    CuptiPmReport, CuptiRowCallback, NAMED_PRESETS, PmuBaseMetric, PmuCaptureOptions, PmuSampleRow,
    PmuStatusKind, PresetPassValidation, PresetValidation, compute_pass_derived_series,
    fill_cross_pass_normalized_stalls, resolve_metric_passes,
};
use crate::stats::{IdleGapStats, SeriesStats};

/// Exact equivalent of NVIDIA's C macro `NVPA_STRUCT_SIZE(type_, lastfield_)`.
macro_rules! nvpa_struct_size {
    ($ty:ty, $field:ident, $field_ty:ty) => {
        std::mem::offset_of!($ty, $field) + std::mem::size_of::<$field_ty>()
    };
}

// NVPA_Status codes (from nvperf_common.h)
pub const NVPA_STATUS_SUCCESS: c_int = 0;
pub const NVPA_STATUS_ERROR: c_int = 1;
pub const NVPA_STATUS_NOT_SUPPORTED: c_int = 6;
pub const NVPA_STATUS_INVALID_ARGUMENT: c_int = 8;
pub const NVPA_STATUS_DRIVER_NOT_LOADED: c_int = 10;
pub const NVPA_STATUS_UNSUPPORTED_GPU: c_int = 14;
pub const NVPA_STATUS_INSUFFICIENT_DRIVER_VERSION: c_int = 15;
pub const NVPA_STATUS_INSUFFICIENT_PRIVILEGE: c_int = 17;
pub const NVPA_STATUS_INVALID_CONTEXT_STATE: c_int = 18;
pub const NVPA_STATUS_RESOURCE_UNAVAILABLE: c_int = 20;
pub const NVPA_STATUS_PROFILING_NOT_ALLOWED: c_int = 25;

// NVPA_ActivityKind
const NVPA_ACTIVITY_KIND_REALTIME_SAMPLED: u32 = 2;

// NVPW_GPU_PeriodicSampler_TriggerSource
const NVPW_TRIGGER_GPU_SYSCLK_INTERVAL: u32 = 2;
const NVPW_TRIGGER_GPU_TIME_INTERVAL: u32 = 3;

// NVPW_GPU_PeriodicSampler_RecordBuffer_AppendMode
const NVPW_RECORD_BUFFER_KEEP_OLDEST: u32 = 0;

// NVPW_PeriodicSampler_CounterData_AppendMode
const NVPW_COUNTER_DATA_APPEND_LINEAR: u32 = 0;

// NVPW_MetricType count (COUNTER=0, RATIO=1, THROUGHPUT=2)
const NVPW_METRIC_TYPE_COUNT: u8 = 3;

pub fn nvpa_status_str(status: c_int) -> &'static str {
    match status {
        0 => "NVPA_STATUS_SUCCESS",
        1 => "NVPA_STATUS_ERROR",
        2 => "NVPA_STATUS_INTERNAL_ERROR",
        3 => "NVPA_STATUS_NOT_INITIALIZED",
        4 => "NVPA_STATUS_NOT_LOADED",
        5 => "NVPA_STATUS_FUNCTION_NOT_FOUND",
        6 => "NVPA_STATUS_NOT_SUPPORTED",
        7 => "NVPA_STATUS_NOT_IMPLEMENTED",
        8 => "NVPA_STATUS_INVALID_ARGUMENT",
        10 => "NVPA_STATUS_DRIVER_NOT_LOADED",
        11 => "NVPA_STATUS_OUT_OF_MEMORY",
        14 => "NVPA_STATUS_UNSUPPORTED_GPU",
        15 => "NVPA_STATUS_INSUFFICIENT_DRIVER_VERSION",
        17 => "NVPA_STATUS_INSUFFICIENT_PRIVILEGE",
        18 => "NVPA_STATUS_INVALID_CONTEXT_STATE",
        20 => "NVPA_STATUS_RESOURCE_UNAVAILABLE",
        22 => "NVPA_STATUS_INSUFFICIENT_SPACE",
        24 => "NVPA_STATUS_VIRTUALIZED_DEVICE_NOT_SUPPORTED",
        25 => "NVPA_STATUS_PROFILING_NOT_ALLOWED",
        _ => "NVPA_STATUS_UNKNOWN",
    }
}

// --- C ABI parameter structs (verified against nvperf_common.h, nvperf_target.h, nvperf_host.h, and live GB203 DLLs) ---

#[repr(C)]
struct NvpwInitParams {
    struct_size: usize,
    p_priv: *mut c_void,
}

#[repr(C)]
struct NvpwGetDeviceCountParams {
    struct_size: usize,
    p_priv: *mut c_void,
    num_devices: usize,
}

#[repr(C)]
struct NvpwDeviceGetNamesParams {
    struct_size: usize,
    p_priv: *mut c_void,
    device_index: usize,
    p_device_name: *const c_char,
    p_chip_name: *const c_char,
}

#[repr(C)]
struct NvpwGpuPeriodicSamplerIsGpuSupportedParams {
    struct_size: usize,
    p_priv: *mut c_void,
    device_index: usize,
    is_supported: u8,
    _pad: [u8; 3],
    gpu_arch_level: u32,
    sli_level: u32,
    vgpu_level: u32,
    conf_compute_level: u32,
    cmp_level: u32,
    wsl_level: u32,
    mig_level: u32,
}

#[repr(C)]
struct NvpwGpuPeriodicSamplerGetCounterAvailabilityParams {
    struct_size: usize,
    p_priv: *mut c_void,
    device_index: usize,
    counter_availability_image_size: usize,
    p_counter_availability_image: *mut u8,
}

#[repr(C)]
struct NvpwGpuPeriodicSamplerBeginSessionV2Params {
    struct_size: usize,
    p_priv: *mut c_void,
    device_index: usize,
    max_num_undecoded_sampling_ranges: usize,
    p_sampling_trigger_sources: *const u32,
    num_sampling_trigger_sources: usize,
    sampling_interval: u64,
    record_buffer_size: usize,
    record_buffer_append_mode: u32,
}

#[repr(C)]
struct NvpwGpuPeriodicSamplerDeviceParams {
    struct_size: usize,
    p_priv: *mut c_void,
    device_index: usize,
}

#[repr(C)]
struct NvpwGpuPeriodicSamplerSetConfigParams {
    struct_size: usize,
    p_priv: *mut c_void,
    device_index: usize,
    p_config: *const u8,
    config_size: usize,
    pass_index: usize,
}

#[repr(C)]
struct NvpwGpuPeriodicSamplerGetGpuTimestampParams {
    struct_size: usize,
    p_priv: *mut c_void,
    device_index: usize,
    timestamp: u64,
}

#[repr(C)]
struct NvpwGpuPeriodicSamplerCounterDataImageOptions {
    struct_size: usize,
    p_counter_data_prefix: *const u8,
    counter_data_prefix_size: usize,
    max_samples: u32,
    append_mode: u32,
}

#[repr(C)]
struct NvpwGpuPeriodicSamplerCounterDataImageCalculateSizeParams {
    struct_size: usize,
    p_priv: *mut c_void,
    device_index: usize,
    p_options: *const NvpwGpuPeriodicSamplerCounterDataImageOptions,
    counter_data_image_size: usize,
}

#[repr(C)]
struct NvpwGpuPeriodicSamplerCounterDataImageInitializeParams {
    struct_size: usize,
    p_priv: *mut c_void,
    device_index: usize,
    p_options: *const NvpwGpuPeriodicSamplerCounterDataImageOptions,
    p_counter_data_image: *mut u8,
    counter_data_image_size: usize,
}

#[repr(C)]
struct NvpwGpuPeriodicSamplerGetRecordBufferStatusV2Params {
    struct_size: usize,
    p_priv: *mut c_void,
    device_index: usize,
    query_overflow: u8,
    query_num_unread_bytes: u8,
    query_write_offset: u8,
    _pad: [u8; 5],
    total_size: usize,
    num_unread_bytes: usize,
    overflow: u8,
    _pad2: [u8; 7],
    write_offset: usize,
    read_offset: usize,
}

#[repr(C)]
struct NvpwGpuPeriodicSamplerDecodeCountersV3Params {
    struct_size: usize,
    p_priv: *mut c_void,
    device_index: usize,
    p_counter_data_image: *mut u8,
    counter_data_image_size: usize,
    num_bytes_to_decode: usize,
    record_buffer_start_offset: usize,
    record_buffer_end_offset: usize,
    decode_stop_reason: u32,
    _pad: u32,
    num_samples_merged: usize,
    num_bytes_consumed: usize,
}

#[repr(C)]
struct NvpwGpuPeriodicSamplerAcknowledgeRecordBufferParams {
    struct_size: usize,
    p_priv: *mut c_void,
    device_index: usize,
    num_bytes: usize,
}

#[repr(C)]
struct NvpwPeriodicSamplerCounterDataGetInfoParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_counter_data_image: *const u8,
    counter_data_image_size: usize,
    num_total_ranges: usize,
    num_populated_ranges: usize,
    num_completed_ranges: usize,
}

#[repr(C)]
struct NvpwPeriodicSamplerCounterDataGetSampleTimeParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_counter_data_image: *const u8,
    range_index: usize,
    timestamp_start: u64,
    timestamp_end: u64,
}

// --- Host structs ---

#[repr(C)]
struct NvpwDeviceMetricsEvaluatorCalcScratchParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_chip_name: *const c_char,
    scratch_buffer_size: usize,
    max_num_user_defined_metrics: usize,
}

#[repr(C)]
struct NvpwDeviceMetricsEvaluatorInitParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_scratch_buffer: *mut u8,
    scratch_buffer_size: usize,
    p_chip_name: *const c_char,
    p_counter_data_image: *const u8,
    counter_data_image_size: usize,
    p_metrics_evaluator: *mut c_void,
}

#[repr(C)]
struct NvpwMetricsEvaluatorDestroyParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_metrics_evaluator: *mut c_void,
}

#[repr(C)]
struct NvpwMetricsEvaluatorGetMetricNamesParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_metrics_evaluator: *mut c_void,
    metric_type: u8,
    p_metric_names: *const c_char,
    p_metric_name_begin_indices: *const usize,
    num_metrics: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NvpwMetricEvalRequest {
    metric_index: usize,
    metric_type: u8,
    rollup_op: u8,
    submetric: u16,
}

#[repr(C)]
struct NvpwMetricsEvaluatorConvertNameParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_metrics_evaluator: *mut c_void,
    p_metric_name: *const c_char,
    p_metric_eval_request: *mut NvpwMetricEvalRequest,
    metric_eval_request_struct_size: usize,
}

#[repr(C)]
struct NvpwMetricsEvaluatorGetRawDepsParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_metrics_evaluator: *mut c_void,
    p_metric_eval_requests: *const NvpwMetricEvalRequest,
    num_metric_eval_requests: usize,
    metric_eval_request_struct_size: usize,
    metric_eval_request_stride_size: usize,
    pp_raw_dependencies: *mut *const c_char,
    num_raw_dependencies: usize,
    pp_optional_raw_dependencies: *mut *const c_char,
    num_optional_raw_dependencies: usize,
}

#[repr(C)]
struct NvpwMetricsEvaluatorSetDeviceAttributesParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_metrics_evaluator: *mut c_void,
    p_counter_data_image: *const u8,
    counter_data_image_size: usize,
}

#[repr(C)]
struct NvpwMetricsEvaluatorEvaluateToGpuValuesParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_metrics_evaluator: *mut c_void,
    p_metric_eval_requests: *const NvpwMetricEvalRequest,
    num_metric_eval_requests: usize,
    metric_eval_request_struct_size: usize,
    metric_eval_request_stride_size: usize,
    p_counter_data_image: *const u8,
    counter_data_image_size: usize,
    range_index: usize,
    isolated: u8,
    p_metric_values: *mut f64,
}

#[repr(C)]
struct NvpwDeviceRawMetricsConfigCreateParams {
    struct_size: usize,
    p_priv: *mut c_void,
    activity_kind: u32,
    p_chip_name: *const c_char,
    p_raw_metrics_config: *mut c_void,
}

#[repr(C)]
struct NvpwRawMetricsConfigDestroyParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_raw_metrics_config: *mut c_void,
}

#[repr(C)]
struct NvpwRawMetricsConfigSetCounterAvailabilityParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_raw_metrics_config: *mut c_void,
    p_counter_availability_image: *const u8,
}

#[repr(C)]
struct NvpwRawMetricsConfigBeginPassGroupParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_raw_metrics_config: *mut c_void,
    max_pass_count: usize,
}

#[repr(C)]
struct NvpwRawMetricsConfigEndPassGroupParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_raw_metrics_config: *mut c_void,
}

#[repr(C)]
struct NvpaRawMetricRequest {
    struct_size: usize,
    p_priv: *mut c_void,
    p_metric_name: *const c_char,
    isolated: u8,
    keep_instances: u8,
}

#[repr(C)]
struct NvpwRawMetricsConfigAddMetricsParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_raw_metrics_config: *mut c_void,
    p_raw_metric_requests: *const NvpaRawMetricRequest,
    num_metric_requests: usize,
}

#[repr(C)]
struct NvpwRawMetricsConfigGenerateConfigImageParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_raw_metrics_config: *mut c_void,
    merge_all_pass_groups: u8,
}

#[repr(C)]
struct NvpwRawMetricsConfigGetConfigImageParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_raw_metrics_config: *const c_void,
    bytes_allocated: usize,
    p_buffer: *mut u8,
    bytes_copied: usize,
}

#[repr(C)]
struct NvpwRawMetricsConfigGetNumPassesV2Params {
    struct_size: usize,
    p_priv: *mut c_void,
    p_raw_metrics_config: *const c_void,
    num_passes: usize,
}

#[repr(C)]
struct NvpwCounterDataBuilderCreateParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_counter_data_builder: *mut c_void,
    p_chip_name: *const c_char,
}

#[repr(C)]
struct NvpwCounterDataBuilderDestroyParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_counter_data_builder: *mut c_void,
}

#[repr(C)]
struct NvpwCounterDataBuilderAddMetricsParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_counter_data_builder: *mut c_void,
    p_raw_metric_requests: *const NvpaRawMetricRequest,
    num_metric_requests: usize,
}

#[repr(C)]
struct NvpwCounterDataBuilderGetPrefixParams {
    struct_size: usize,
    p_priv: *mut c_void,
    p_counter_data_builder: *mut c_void,
    bytes_allocated: usize,
    p_buffer: *mut u8,
    bytes_copied: usize,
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

fn load_dll_with_dir(path: &Path) -> Result<LibGuard> {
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
    }
    .map_err(|e| anyhow::anyhow!("LoadLibraryExW failed for {}: {e}", path.display()))?;
    Ok(LibGuard(h))
}

/// Candidate `(nvperf_target.dll, nvperf_grfx_host.dll | nvperf_host.dll)` pairs.
/// Prefers `OCCAM_NVPERF_DIR`, then newest Nsight Systems / CUDA Toolkit installs, then `PATH`.
pub fn discover_nvperf_pairs() -> Vec<(PathBuf, PathBuf)> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut push_dir = |p: PathBuf| {
        if p.is_dir()
            && !dirs.iter().any(|d| {
                d.to_string_lossy()
                    .eq_ignore_ascii_case(&p.to_string_lossy())
            })
        {
            dirs.push(p);
        }
    };

    // 1. Explicit OCCAM override
    if let Ok(val) = std::env::var("OCCAM_NVPERF_DIR") {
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

    // 2. Standard ProgramFiles NVIDIA installs (Nsight Systems newest first, then CUDA newest first)
    for env_pf in ["ProgramFiles", "ProgramW6432"] {
        if let Ok(pf) = std::env::var(env_pf) {
            let pf = PathBuf::from(pf);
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

    // 3. CUDA_PATH env var
    if let Ok(cuda_path) = std::env::var("CUDA_PATH") {
        push_dir(
            PathBuf::from(&cuda_path)
                .join("extras")
                .join("CUPTI")
                .join("lib64"),
        );
    }

    // 4. Directories on PATH
    if let Ok(path_var) = std::env::var("PATH") {
        for p in std::env::split_paths(&path_var) {
            push_dir(p);
        }
    }

    let mut pairs: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut standalone_targets: Vec<PathBuf> = Vec::new();
    let mut standalone_hosts: Vec<PathBuf> = Vec::new();

    for dir in dirs {
        let tgt = dir.join("nvperf_target.dll");
        let grfx_host = dir.join("nvperf_grfx_host.dll");
        let std_host = dir.join("nvperf_host.dll");
        let host = if grfx_host.is_file() {
            Some(grfx_host)
        } else if std_host.is_file() {
            Some(std_host)
        } else {
            None
        };

        if tgt.is_file() {
            if let Some(h) = host {
                pairs.push((tgt, h));
            } else {
                standalone_targets.push(tgt);
            }
        } else if let Some(h) = host {
            standalone_hosts.push(h);
        }
    }

    // Cross-directory fallback if target and host live in different NVIDIA installs
    for t in &standalone_targets {
        for h in &standalone_hosts {
            pairs.push((t.clone(), h.clone()));
        }
    }

    pairs
}

struct NvperfApi {
    _target_lib: LibGuard,
    _host_lib: LibGuard,
    target_path: PathBuf,
    host_path: PathBuf,
    driver_loader_used: &'static str,

    // Target API
    get_device_count: unsafe extern "system" fn(*mut NvpwGetDeviceCountParams) -> c_int,
    device_get_names: unsafe extern "system" fn(*mut NvpwDeviceGetNamesParams) -> c_int,
    ps_is_gpu_supported:
        unsafe extern "system" fn(*mut NvpwGpuPeriodicSamplerIsGpuSupportedParams) -> c_int,
    ps_get_counter_availability: Option<
        unsafe extern "system" fn(*mut NvpwGpuPeriodicSamplerGetCounterAvailabilityParams) -> c_int,
    >,
    ps_begin_session_v2:
        unsafe extern "system" fn(*mut NvpwGpuPeriodicSamplerBeginSessionV2Params) -> c_int,
    ps_end_session: unsafe extern "system" fn(*mut NvpwGpuPeriodicSamplerDeviceParams) -> c_int,
    ps_set_config: unsafe extern "system" fn(*mut NvpwGpuPeriodicSamplerSetConfigParams) -> c_int,
    ps_start_sampling: unsafe extern "system" fn(*mut NvpwGpuPeriodicSamplerDeviceParams) -> c_int,
    ps_stop_sampling: unsafe extern "system" fn(*mut NvpwGpuPeriodicSamplerDeviceParams) -> c_int,
    ps_get_gpu_timestamp: Option<
        unsafe extern "system" fn(*mut NvpwGpuPeriodicSamplerGetGpuTimestampParams) -> c_int,
    >,
    ps_cd_calc_size: unsafe extern "system" fn(
        *mut NvpwGpuPeriodicSamplerCounterDataImageCalculateSizeParams,
    ) -> c_int,
    ps_cd_init: unsafe extern "system" fn(
        *mut NvpwGpuPeriodicSamplerCounterDataImageInitializeParams,
    ) -> c_int,
    ps_get_record_buf_status_v2: unsafe extern "system" fn(
        *mut NvpwGpuPeriodicSamplerGetRecordBufferStatusV2Params,
    ) -> c_int,
    ps_decode_counters_v3:
        unsafe extern "system" fn(*mut NvpwGpuPeriodicSamplerDecodeCountersV3Params) -> c_int,
    ps_ack_record_buf: unsafe extern "system" fn(
        *mut NvpwGpuPeriodicSamplerAcknowledgeRecordBufferParams,
    ) -> c_int,
    cd_get_info:
        unsafe extern "system" fn(*mut NvpwPeriodicSamplerCounterDataGetInfoParams) -> c_int,
    cd_get_sample_time:
        unsafe extern "system" fn(*mut NvpwPeriodicSamplerCounterDataGetSampleTimeParams) -> c_int,

    // Host API
    eval_calc_scratch:
        unsafe extern "system" fn(*mut NvpwDeviceMetricsEvaluatorCalcScratchParams) -> c_int,
    eval_init: unsafe extern "system" fn(*mut NvpwDeviceMetricsEvaluatorInitParams) -> c_int,
    eval_destroy: unsafe extern "system" fn(*mut NvpwMetricsEvaluatorDestroyParams) -> c_int,
    eval_get_metric_names:
        unsafe extern "system" fn(*mut NvpwMetricsEvaluatorGetMetricNamesParams) -> c_int,
    eval_convert_name:
        unsafe extern "system" fn(*mut NvpwMetricsEvaluatorConvertNameParams) -> c_int,
    eval_get_raw_deps:
        unsafe extern "system" fn(*mut NvpwMetricsEvaluatorGetRawDepsParams) -> c_int,
    eval_set_device_attrs:
        unsafe extern "system" fn(*mut NvpwMetricsEvaluatorSetDeviceAttributesParams) -> c_int,
    eval_evaluate:
        unsafe extern "system" fn(*mut NvpwMetricsEvaluatorEvaluateToGpuValuesParams) -> c_int,

    cfg_create: unsafe extern "system" fn(*mut NvpwDeviceRawMetricsConfigCreateParams) -> c_int,
    cfg_destroy: unsafe extern "system" fn(*mut NvpwRawMetricsConfigDestroyParams) -> c_int,
    cfg_set_avail: Option<
        unsafe extern "system" fn(*mut NvpwRawMetricsConfigSetCounterAvailabilityParams) -> c_int,
    >,
    cfg_begin_pass_group:
        unsafe extern "system" fn(*mut NvpwRawMetricsConfigBeginPassGroupParams) -> c_int,
    cfg_end_pass_group:
        unsafe extern "system" fn(*mut NvpwRawMetricsConfigEndPassGroupParams) -> c_int,
    cfg_add_metrics: unsafe extern "system" fn(*mut NvpwRawMetricsConfigAddMetricsParams) -> c_int,
    cfg_generate:
        unsafe extern "system" fn(*mut NvpwRawMetricsConfigGenerateConfigImageParams) -> c_int,
    cfg_get_image:
        unsafe extern "system" fn(*mut NvpwRawMetricsConfigGetConfigImageParams) -> c_int,
    cfg_get_num_passes_v2:
        unsafe extern "system" fn(*mut NvpwRawMetricsConfigGetNumPassesV2Params) -> c_int,

    cdb_create: unsafe extern "system" fn(*mut NvpwCounterDataBuilderCreateParams) -> c_int,
    cdb_destroy: unsafe extern "system" fn(*mut NvpwCounterDataBuilderDestroyParams) -> c_int,
    cdb_add_metrics:
        unsafe extern "system" fn(*mut NvpwCounterDataBuilderAddMetricsParams) -> c_int,
    cdb_get_prefix: unsafe extern "system" fn(*mut NvpwCounterDataBuilderGetPrefixParams) -> c_int,
}

unsafe impl Send for NvperfApi {}
unsafe impl Sync for NvperfApi {}

/// `(config_image, counter_data_prefix, eval_requests, num_passes)` of a raw metrics config.
type BuiltConfig = (Vec<u8>, Vec<u8>, Vec<NvpwMetricEvalRequest>, usize);

impl NvperfApi {
    fn load() -> Result<Self> {
        let pairs = discover_nvperf_pairs();
        if pairs.is_empty() {
            bail!(
                "no nvperf_target.dll + nvperf_grfx_host.dll/nvperf_host.dll pair found (install CUDA Toolkit 12.8+ / Nsight Systems, or set OCCAM_NVPERF_DIR)"
            );
        }

        let mut last_err = String::new();
        for (target_path, host_path) in pairs {
            let target_lib = match load_dll_with_dir(&target_path) {
                Ok(l) => l,
                Err(e) => {
                    last_err = format!("{e:#}");
                    continue;
                }
            };
            let host_lib = match load_dll_with_dir(&host_path) {
                Ok(l) => l,
                Err(e) => {
                    last_err = format!("{e:#}");
                    continue;
                }
            };

            unsafe {
                let Some(init_target): Option<
                    unsafe extern "system" fn(*mut NvpwInitParams) -> c_int,
                > = get_fn(target_lib.0, windows::core::s!("NVPW_InitializeTarget")) else {
                    last_err =
                        format!("NVPW_InitializeTarget missing in {}", target_path.display());
                    continue;
                };
                let Some(init_host): Option<
                    unsafe extern "system" fn(*mut NvpwInitParams) -> c_int,
                > = get_fn(host_lib.0, windows::core::s!("NVPW_InitializeHost")) else {
                    last_err = format!("NVPW_InitializeHost missing in {}", host_path.display());
                    continue;
                };

                let mut ip = NvpwInitParams {
                    struct_size: std::mem::size_of::<NvpwInitParams>(),
                    p_priv: std::ptr::null_mut(),
                };
                let rc_t = init_target(&mut ip);
                if rc_t != NVPA_STATUS_SUCCESS {
                    last_err = format!(
                        "NVPW_InitializeTarget failed on {}: {} ({rc_t})",
                        target_path.display(),
                        nvpa_status_str(rc_t)
                    );
                    continue;
                }
                let rc_h = init_host(&mut ip);
                if rc_h != NVPA_STATUS_SUCCESS {
                    last_err = format!(
                        "NVPW_InitializeHost failed on {}: {} ({rc_h})",
                        host_path.display(),
                        nvpa_status_str(rc_h)
                    );
                    continue;
                }

                // Load NVIDIA graphics driver interface WITHOUT touching CUDA (`nvcuda.dll` / `cuInit`).
                let mut driver_loader_used = None;
                for (sym_name, label) in [
                    (
                        windows::core::s!("NVPW_D3D12_LoadDriver"),
                        "NVPW_D3D12_LoadDriver",
                    ),
                    (
                        windows::core::s!("NVPW_D3D11_LoadDriver"),
                        "NVPW_D3D11_LoadDriver",
                    ),
                    (
                        windows::core::s!("NVPW_OpenGL_LoadDriver"),
                        "NVPW_OpenGL_LoadDriver",
                    ),
                ] {
                    let loader: Option<unsafe extern "system" fn(*mut NvpwInitParams) -> c_int> =
                        get_fn(target_lib.0, sym_name);
                    if let Some(loader) = loader {
                        let mut lp = NvpwInitParams {
                            struct_size: std::mem::size_of::<NvpwInitParams>(),
                            p_priv: std::ptr::null_mut(),
                        };
                        let rc = loader(&mut lp);
                        if rc == NVPA_STATUS_SUCCESS {
                            driver_loader_used = Some(label);
                            break;
                        }
                        last_err = format!("{label} failed: {} ({rc})", nvpa_status_str(rc));
                    }
                }
                let Some(driver_loader_used) = driver_loader_used else {
                    continue;
                };

                macro_rules! req_tgt {
                    ($sym:literal) => {
                        match get_fn(target_lib.0, windows::core::s!($sym)) {
                            Some(f) => f,
                            None => {
                                last_err = format!("{} missing in {}", $sym, target_path.display());
                                continue;
                            }
                        }
                    };
                }
                macro_rules! req_host {
                    ($sym:literal) => {
                        match get_fn(host_lib.0, windows::core::s!($sym)) {
                            Some(f) => f,
                            None => {
                                last_err = format!("{} missing in {}", $sym, host_path.display());
                                continue;
                            }
                        }
                    };
                }

                return Ok(Self {
                    get_device_count: req_tgt!("NVPW_GetDeviceCount"),
                    device_get_names: req_tgt!("NVPW_Device_GetNames"),
                    ps_is_gpu_supported: req_tgt!("NVPW_GPU_PeriodicSampler_IsGpuSupported"),
                    ps_get_counter_availability: get_fn(
                        target_lib.0,
                        windows::core::s!("NVPW_GPU_PeriodicSampler_GetCounterAvailability"),
                    ),
                    ps_begin_session_v2: req_tgt!("NVPW_GPU_PeriodicSampler_BeginSession_V2"),
                    ps_end_session: req_tgt!("NVPW_GPU_PeriodicSampler_EndSession"),
                    ps_set_config: req_tgt!("NVPW_GPU_PeriodicSampler_SetConfig"),
                    ps_start_sampling: req_tgt!("NVPW_GPU_PeriodicSampler_StartSampling"),
                    ps_stop_sampling: req_tgt!("NVPW_GPU_PeriodicSampler_StopSampling"),
                    ps_get_gpu_timestamp: get_fn(
                        target_lib.0,
                        windows::core::s!("NVPW_GPU_PeriodicSampler_GetGpuTimestamp"),
                    ),
                    ps_cd_calc_size: req_tgt!(
                        "NVPW_GPU_PeriodicSampler_CounterDataImage_CalculateSize"
                    ),
                    ps_cd_init: req_tgt!("NVPW_GPU_PeriodicSampler_CounterDataImage_Initialize"),
                    ps_get_record_buf_status_v2: req_tgt!(
                        "NVPW_GPU_PeriodicSampler_GetRecordBufferStatus_V2"
                    ),
                    ps_decode_counters_v3: req_tgt!("NVPW_GPU_PeriodicSampler_DecodeCounters_V3"),
                    ps_ack_record_buf: req_tgt!("NVPW_GPU_PeriodicSampler_AcknowledgeRecordBuffer"),
                    cd_get_info: req_tgt!("NVPW_PeriodicSampler_CounterData_GetInfo"),
                    cd_get_sample_time: req_tgt!("NVPW_PeriodicSampler_CounterData_GetSampleTime"),

                    eval_calc_scratch: req_host!(
                        "NVPW_Device_MetricsEvaluator_CalculateScratchBufferSize"
                    ),
                    eval_init: req_host!("NVPW_Device_MetricsEvaluator_Initialize"),
                    eval_destroy: req_host!("NVPW_MetricsEvaluator_Destroy"),
                    eval_get_metric_names: req_host!("NVPW_MetricsEvaluator_GetMetricNames"),
                    eval_convert_name: req_host!(
                        "NVPW_MetricsEvaluator_ConvertMetricNameToMetricEvalRequest"
                    ),
                    eval_get_raw_deps: req_host!("NVPW_MetricsEvaluator_GetMetricRawDependencies"),
                    eval_set_device_attrs: req_host!("NVPW_MetricsEvaluator_SetDeviceAttributes"),
                    eval_evaluate: req_host!("NVPW_MetricsEvaluator_EvaluateToGpuValues"),

                    cfg_create: req_host!("NVPW_Device_RawMetricsConfig_Create"),
                    cfg_destroy: req_host!("NVPW_RawMetricsConfig_Destroy"),
                    cfg_set_avail: get_fn(
                        host_lib.0,
                        windows::core::s!("NVPW_RawMetricsConfig_SetCounterAvailability"),
                    ),
                    cfg_begin_pass_group: req_host!("NVPW_RawMetricsConfig_BeginPassGroup"),
                    cfg_end_pass_group: req_host!("NVPW_RawMetricsConfig_EndPassGroup"),
                    cfg_add_metrics: req_host!("NVPW_RawMetricsConfig_AddMetrics"),
                    cfg_generate: req_host!("NVPW_RawMetricsConfig_GenerateConfigImage"),
                    cfg_get_image: req_host!("NVPW_RawMetricsConfig_GetConfigImage"),
                    cfg_get_num_passes_v2: req_host!("NVPW_RawMetricsConfig_GetNumPasses_V2"),

                    cdb_create: req_host!("NVPW_CounterDataBuilder_Create"),
                    cdb_destroy: req_host!("NVPW_CounterDataBuilder_Destroy"),
                    cdb_add_metrics: req_host!("NVPW_CounterDataBuilder_AddMetrics"),
                    cdb_get_prefix: req_host!("NVPW_CounterDataBuilder_GetCounterDataPrefix"),

                    _target_lib: target_lib,
                    _host_lib: host_lib,
                    target_path,
                    host_path,
                    driver_loader_used,
                });
            }
        }

        bail!("failed to load compatible NvPerf target+host DLL pair (last error: {last_err})")
    }

    fn library_summary(&self) -> String {
        format!(
            "{} + {} ({})",
            self.target_path.display(),
            self.host_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("nvperf_host"),
            self.driver_loader_used
        )
    }

    fn device_count(&self) -> Result<usize> {
        let mut p = NvpwGetDeviceCountParams {
            struct_size: std::mem::size_of::<NvpwGetDeviceCountParams>(),
            p_priv: std::ptr::null_mut(),
            num_devices: 0,
        };
        let rc = unsafe { (self.get_device_count)(&mut p) };
        if rc != NVPA_STATUS_SUCCESS {
            bail!("NVPW_GetDeviceCount failed: {} ({rc})", nvpa_status_str(rc));
        }
        Ok(p.num_devices)
    }

    fn device_names(&self, device_index: u32) -> Result<(String, String)> {
        let count = self.device_count()?;
        if (device_index as usize) >= count {
            bail!("NvPerf device index {device_index} out of range (found {count} GPU(s))");
        }
        let mut p = NvpwDeviceGetNamesParams {
            struct_size: std::mem::size_of::<NvpwDeviceGetNamesParams>(),
            p_priv: std::ptr::null_mut(),
            device_index: device_index as usize,
            p_device_name: std::ptr::null(),
            p_chip_name: std::ptr::null(),
        };
        let rc = unsafe { (self.device_get_names)(&mut p) };
        if rc != NVPA_STATUS_SUCCESS || p.p_chip_name.is_null() {
            bail!(
                "NVPW_Device_GetNames(dev={device_index}) failed: {} ({rc})",
                nvpa_status_str(rc)
            );
        }
        let dev_name = if p.p_device_name.is_null() {
            "NVIDIA GPU".to_string()
        } else {
            unsafe {
                CStr::from_ptr(p.p_device_name)
                    .to_string_lossy()
                    .into_owned()
            }
        };
        let chip_name = unsafe { CStr::from_ptr(p.p_chip_name).to_string_lossy().into_owned() };
        Ok((dev_name, chip_name))
    }

    fn is_gpu_supported(&self, device_index: u32) -> Result<bool> {
        let mut p = NvpwGpuPeriodicSamplerIsGpuSupportedParams {
            struct_size: 0x38,
            p_priv: std::ptr::null_mut(),
            device_index: device_index as usize,
            is_supported: 0,
            _pad: [0; 3],
            gpu_arch_level: 0,
            sli_level: 0,
            vgpu_level: 0,
            conf_compute_level: 0,
            cmp_level: 0,
            wsl_level: 0,
            mig_level: 0,
        };
        let rc = unsafe { (self.ps_is_gpu_supported)(&mut p) };
        if rc != NVPA_STATUS_SUCCESS {
            bail!(
                "NVPW_GPU_PeriodicSampler_IsGpuSupported(dev={device_index}) failed: {} ({rc})",
                nvpa_status_str(rc)
            );
        }
        Ok(p.is_supported != 0)
    }

    /// Query counter availability image from the live device.
    /// Returns `Err((status_kind, detail))` immediately on privilege/busy failure.
    fn get_counter_availability(
        &self,
        device_index: u32,
    ) -> std::result::Result<Option<Vec<u8>>, (PmuStatusKind, String)> {
        let Some(f) = self.ps_get_counter_availability else {
            return Ok(None);
        };
        let mut p = NvpwGpuPeriodicSamplerGetCounterAvailabilityParams {
            struct_size: std::mem::size_of::<NvpwGpuPeriodicSamplerGetCounterAvailabilityParams>(),
            p_priv: std::ptr::null_mut(),
            device_index: device_index as usize,
            counter_availability_image_size: 0,
            p_counter_availability_image: std::ptr::null_mut(),
        };
        let rc = unsafe { f(&mut p) };
        if rc != NVPA_STATUS_SUCCESS {
            if matches!(
                rc,
                NVPA_STATUS_INSUFFICIENT_PRIVILEGE
                    | NVPA_STATUS_PROFILING_NOT_ALLOWED
                    | NVPA_STATUS_RESOURCE_UNAVAILABLE
            ) {
                return Err(classify_nvpa_error(
                    "NVPW_GPU_PeriodicSampler_GetCounterAvailability",
                    rc,
                ));
            }
            return Ok(None);
        }
        if p.counter_availability_image_size == 0 {
            return Ok(None);
        }
        let mut buf = vec![0u8; p.counter_availability_image_size];
        p.p_counter_availability_image = buf.as_mut_ptr();
        let rc = unsafe { f(&mut p) };
        if rc != NVPA_STATUS_SUCCESS {
            return Err(classify_nvpa_error(
                "NVPW_GPU_PeriodicSampler_GetCounterAvailability",
                rc,
            ));
        }
        Ok(Some(buf))
    }

    fn get_gpu_timestamp(&self, device_index: u32) -> Option<u64> {
        let f = self.ps_get_gpu_timestamp?;
        let mut p = NvpwGpuPeriodicSamplerGetGpuTimestampParams {
            struct_size: std::mem::size_of::<NvpwGpuPeriodicSamplerGetGpuTimestampParams>(),
            p_priv: std::ptr::null_mut(),
            device_index: device_index as usize,
            timestamp: 0,
        };
        if unsafe { f(&mut p) } == NVPA_STATUS_SUCCESS && p.timestamp > 0 {
            Some(p.timestamp)
        } else {
            None
        }
    }

    fn create_evaluator(&self, chip: &str, _avail: Option<&[u8]>) -> Result<HostEvaluator> {
        let chip_c = CString::new(chip)?;
        let mut cs = NvpwDeviceMetricsEvaluatorCalcScratchParams {
            struct_size: 0x20,
            p_priv: std::ptr::null_mut(),
            p_chip_name: chip_c.as_ptr(),
            scratch_buffer_size: 0,
            max_num_user_defined_metrics: 0,
        };
        let rc = unsafe { (self.eval_calc_scratch)(&mut cs) };
        if rc != NVPA_STATUS_SUCCESS || cs.scratch_buffer_size == 0 {
            bail!(
                "NVPW_Device_MetricsEvaluator_CalculateScratchBufferSize({chip}) failed: {} ({rc})",
                nvpa_status_str(rc)
            );
        }
        let mut scratch = vec![0u8; cs.scratch_buffer_size];
        let mut ei = NvpwDeviceMetricsEvaluatorInitParams {
            struct_size: std::mem::size_of::<NvpwDeviceMetricsEvaluatorInitParams>(),
            p_priv: std::ptr::null_mut(),
            p_scratch_buffer: scratch.as_mut_ptr(),
            scratch_buffer_size: scratch.len(),
            p_chip_name: chip_c.as_ptr(),
            p_counter_data_image: std::ptr::null(),
            counter_data_image_size: 0,
            p_metrics_evaluator: std::ptr::null_mut(),
        };
        let rc = unsafe { (self.eval_init)(&mut ei) };
        if rc != NVPA_STATUS_SUCCESS || ei.p_metrics_evaluator.is_null() {
            bail!(
                "NVPW_Device_MetricsEvaluator_Initialize({chip}) failed: {} ({rc})",
                nvpa_status_str(rc)
            );
        }
        Ok(HostEvaluator {
            ptr: ei.p_metrics_evaluator,
            _scratch: scratch,
            destroy_fn: self.eval_destroy,
        })
    }

    fn convert_metric_name(
        &self,
        eval: &HostEvaluator,
        metric: &str,
    ) -> Result<NvpwMetricEvalRequest> {
        let c_name = CString::new(metric)?;
        let mut req = NvpwMetricEvalRequest::default();
        let mut p = NvpwMetricsEvaluatorConvertNameParams {
            struct_size: std::mem::size_of::<NvpwMetricsEvaluatorConvertNameParams>(),
            p_priv: std::ptr::null_mut(),
            p_metrics_evaluator: eval.ptr,
            p_metric_name: c_name.as_ptr(),
            p_metric_eval_request: &mut req,
            metric_eval_request_struct_size: nvpa_struct_size!(
                NvpwMetricEvalRequest,
                submetric,
                u16
            ),
        };
        let rc = unsafe { (self.eval_convert_name)(&mut p) };
        if rc != NVPA_STATUS_SUCCESS {
            bail!("invalid metric '{metric}': {} ({rc})", nvpa_status_str(rc));
        }
        Ok(req)
    }

    fn raw_dependencies(
        &self,
        eval: &HostEvaluator,
        reqs: &[NvpwMetricEvalRequest],
    ) -> Result<Vec<CString>> {
        let req_sz = nvpa_struct_size!(NvpwMetricEvalRequest, submetric, u16);
        let req_stride = std::mem::size_of::<NvpwMetricEvalRequest>();
        let mut p = NvpwMetricsEvaluatorGetRawDepsParams {
            struct_size: std::mem::size_of::<NvpwMetricsEvaluatorGetRawDepsParams>(),
            p_priv: std::ptr::null_mut(),
            p_metrics_evaluator: eval.ptr,
            p_metric_eval_requests: reqs.as_ptr(),
            num_metric_eval_requests: reqs.len(),
            metric_eval_request_struct_size: req_sz,
            metric_eval_request_stride_size: req_stride,
            pp_raw_dependencies: std::ptr::null_mut(),
            num_raw_dependencies: 0,
            pp_optional_raw_dependencies: std::ptr::null_mut(),
            num_optional_raw_dependencies: 0,
        };
        let rc = unsafe { (self.eval_get_raw_deps)(&mut p) };
        if rc != NVPA_STATUS_SUCCESS {
            bail!(
                "NVPW_MetricsEvaluator_GetMetricRawDependencies(count) failed: {} ({rc})",
                nvpa_status_str(rc)
            );
        }
        let mut raw_ptrs = vec![std::ptr::null::<c_char>(); p.num_raw_dependencies];
        let mut opt_ptrs = vec![std::ptr::null::<c_char>(); p.num_optional_raw_dependencies];
        p.pp_raw_dependencies = if raw_ptrs.is_empty() {
            std::ptr::null_mut()
        } else {
            raw_ptrs.as_mut_ptr()
        };
        p.pp_optional_raw_dependencies = if opt_ptrs.is_empty() {
            std::ptr::null_mut()
        } else {
            opt_ptrs.as_mut_ptr()
        };
        let rc = unsafe { (self.eval_get_raw_deps)(&mut p) };
        if rc != NVPA_STATUS_SUCCESS {
            bail!(
                "NVPW_MetricsEvaluator_GetMetricRawDependencies(fill) failed: {} ({rc})",
                nvpa_status_str(rc)
            );
        }
        let mut unique = BTreeSet::new();
        for &ptr in raw_ptrs.iter().take(p.num_raw_dependencies) {
            if !ptr.is_null() {
                let s = unsafe { CStr::from_ptr(ptr) }.to_bytes().to_vec();
                unique.insert(s);
            }
        }
        let mut out = Vec::with_capacity(unique.len());
        for bytes in unique {
            out.push(CString::new(bytes)?);
        }
        Ok(out)
    }

    fn try_build_config(
        &self,
        chip: &str,
        avail: Option<&[u8]>,
        eval: &HostEvaluator,
        metrics: &[String],
    ) -> Result<BuiltConfig> {
        let mut eval_reqs = Vec::with_capacity(metrics.len());
        for m in metrics {
            eval_reqs.push(self.convert_metric_name(eval, m)?);
        }
        let raw_deps = self.raw_dependencies(eval, &eval_reqs)?;
        if raw_deps.is_empty() {
            bail!("no raw counter dependencies resolved");
        }

        let chip_c = CString::new(chip)?;
        let mut cc = NvpwDeviceRawMetricsConfigCreateParams {
            struct_size: std::mem::size_of::<NvpwDeviceRawMetricsConfigCreateParams>(),
            p_priv: std::ptr::null_mut(),
            activity_kind: NVPA_ACTIVITY_KIND_REALTIME_SAMPLED,
            p_chip_name: chip_c.as_ptr(),
            p_raw_metrics_config: std::ptr::null_mut(),
        };
        let rc = unsafe { (self.cfg_create)(&mut cc) };
        if rc != NVPA_STATUS_SUCCESS || cc.p_raw_metrics_config.is_null() {
            bail!(
                "NVPW_Device_RawMetricsConfig_Create({chip}) failed: {} ({rc})",
                nvpa_status_str(rc)
            );
        }
        let cfg_obj = cc.p_raw_metrics_config;
        struct CfgGuard<'a> {
            api: &'a NvperfApi,
            ptr: *mut c_void,
        }
        impl Drop for CfgGuard<'_> {
            fn drop(&mut self) {
                let mut d = NvpwRawMetricsConfigDestroyParams {
                    struct_size: std::mem::size_of::<NvpwRawMetricsConfigDestroyParams>(),
                    p_priv: std::ptr::null_mut(),
                    p_raw_metrics_config: self.ptr,
                };
                unsafe {
                    let _ = (self.api.cfg_destroy)(&mut d);
                }
            }
        }
        let _cfg_guard = CfgGuard {
            api: self,
            ptr: cfg_obj,
        };

        if let (Some(av), Some(set_av)) = (avail, self.cfg_set_avail) {
            let mut sp = NvpwRawMetricsConfigSetCounterAvailabilityParams {
                struct_size: std::mem::size_of::<NvpwRawMetricsConfigSetCounterAvailabilityParams>(
                ),
                p_priv: std::ptr::null_mut(),
                p_raw_metrics_config: cfg_obj,
                p_counter_availability_image: av.as_ptr(),
            };
            let rc = unsafe { set_av(&mut sp) };
            if rc != NVPA_STATUS_SUCCESS {
                bail!(
                    "NVPW_RawMetricsConfig_SetCounterAvailability failed: {} ({rc})",
                    nvpa_status_str(rc)
                );
            }
        }

        let mut bpg = NvpwRawMetricsConfigBeginPassGroupParams {
            struct_size: std::mem::size_of::<NvpwRawMetricsConfigBeginPassGroupParams>(),
            p_priv: std::ptr::null_mut(),
            p_raw_metrics_config: cfg_obj,
            max_pass_count: 1,
        };
        let rc = unsafe { (self.cfg_begin_pass_group)(&mut bpg) };
        if rc != NVPA_STATUS_SUCCESS {
            bail!(
                "NVPW_RawMetricsConfig_BeginPassGroup failed: {} ({rc})",
                nvpa_status_str(rc)
            );
        }

        let raw_req_sz = nvpa_struct_size!(NvpaRawMetricRequest, keep_instances, u8);
        let raw_reqs: Vec<NvpaRawMetricRequest> = raw_deps
            .iter()
            .map(|c| NvpaRawMetricRequest {
                struct_size: raw_req_sz,
                p_priv: std::ptr::null_mut(),
                p_metric_name: c.as_ptr(),
                isolated: 0,
                keep_instances: 0,
            })
            .collect();

        let mut am = NvpwRawMetricsConfigAddMetricsParams {
            struct_size: std::mem::size_of::<NvpwRawMetricsConfigAddMetricsParams>(),
            p_priv: std::ptr::null_mut(),
            p_raw_metrics_config: cfg_obj,
            p_raw_metric_requests: raw_reqs.as_ptr(),
            num_metric_requests: raw_reqs.len(),
        };
        let rc_add = unsafe { (self.cfg_add_metrics)(&mut am) };

        let mut epg = NvpwRawMetricsConfigEndPassGroupParams {
            struct_size: std::mem::size_of::<NvpwRawMetricsConfigEndPassGroupParams>(),
            p_priv: std::ptr::null_mut(),
            p_raw_metrics_config: cfg_obj,
        };
        let _ = unsafe { (self.cfg_end_pass_group)(&mut epg) };

        if rc_add != NVPA_STATUS_SUCCESS {
            bail!(
                "NVPW_RawMetricsConfig_AddMetrics failed (exceeds 1 pass or unsupported): {} ({rc_add})",
                nvpa_status_str(rc_add)
            );
        }

        let mut gen_p = NvpwRawMetricsConfigGenerateConfigImageParams {
            struct_size: nvpa_struct_size!(
                NvpwRawMetricsConfigGenerateConfigImageParams,
                merge_all_pass_groups,
                u8
            ),
            p_priv: std::ptr::null_mut(),
            p_raw_metrics_config: cfg_obj,
            merge_all_pass_groups: 1,
        };
        let rc = unsafe { (self.cfg_generate)(&mut gen_p) };
        if rc != NVPA_STATUS_SUCCESS {
            bail!(
                "NVPW_RawMetricsConfig_GenerateConfigImage failed: {} ({rc})",
                nvpa_status_str(rc)
            );
        }

        let mut gp = NvpwRawMetricsConfigGetNumPassesV2Params {
            struct_size: std::mem::size_of::<NvpwRawMetricsConfigGetNumPassesV2Params>(),
            p_priv: std::ptr::null_mut(),
            p_raw_metrics_config: cfg_obj,
            num_passes: 0,
        };
        let rc = unsafe { (self.cfg_get_num_passes_v2)(&mut gp) };
        if rc != NVPA_STATUS_SUCCESS {
            bail!(
                "NVPW_RawMetricsConfig_GetNumPasses_V2 failed: {} ({rc})",
                nvpa_status_str(rc)
            );
        }

        let mut img_p = NvpwRawMetricsConfigGetConfigImageParams {
            struct_size: std::mem::size_of::<NvpwRawMetricsConfigGetConfigImageParams>(),
            p_priv: std::ptr::null_mut(),
            p_raw_metrics_config: cfg_obj,
            bytes_allocated: 0,
            p_buffer: std::ptr::null_mut(),
            bytes_copied: 0,
        };
        let rc = unsafe { (self.cfg_get_image)(&mut img_p) };
        if rc != NVPA_STATUS_SUCCESS || img_p.bytes_copied == 0 {
            bail!(
                "NVPW_RawMetricsConfig_GetConfigImage(size) failed: {} ({rc})",
                nvpa_status_str(rc)
            );
        }
        let mut config_image = vec![0u8; img_p.bytes_copied];
        img_p.bytes_allocated = config_image.len();
        img_p.p_buffer = config_image.as_mut_ptr();
        let rc = unsafe { (self.cfg_get_image)(&mut img_p) };
        if rc != NVPA_STATUS_SUCCESS {
            bail!(
                "NVPW_RawMetricsConfig_GetConfigImage(fill) failed: {} ({rc})",
                nvpa_status_str(rc)
            );
        }

        // Build CounterDataPrefix matching the exact raw dependencies
        let mut cdb_c = NvpwCounterDataBuilderCreateParams {
            struct_size: std::mem::size_of::<NvpwCounterDataBuilderCreateParams>(),
            p_priv: std::ptr::null_mut(),
            p_counter_data_builder: std::ptr::null_mut(),
            p_chip_name: chip_c.as_ptr(),
        };
        let rc = unsafe { (self.cdb_create)(&mut cdb_c) };
        if rc != NVPA_STATUS_SUCCESS || cdb_c.p_counter_data_builder.is_null() {
            bail!(
                "NVPW_CounterDataBuilder_Create failed: {} ({rc})",
                nvpa_status_str(rc)
            );
        }
        let cdb_obj = cdb_c.p_counter_data_builder;
        struct CdbGuard<'a> {
            api: &'a NvperfApi,
            ptr: *mut c_void,
        }
        impl Drop for CdbGuard<'_> {
            fn drop(&mut self) {
                let mut d = NvpwCounterDataBuilderDestroyParams {
                    struct_size: std::mem::size_of::<NvpwCounterDataBuilderDestroyParams>(),
                    p_priv: std::ptr::null_mut(),
                    p_counter_data_builder: self.ptr,
                };
                unsafe {
                    let _ = (self.api.cdb_destroy)(&mut d);
                }
            }
        }
        let _cdb_guard = CdbGuard {
            api: self,
            ptr: cdb_obj,
        };

        let mut cdb_add = NvpwCounterDataBuilderAddMetricsParams {
            struct_size: std::mem::size_of::<NvpwCounterDataBuilderAddMetricsParams>(),
            p_priv: std::ptr::null_mut(),
            p_counter_data_builder: cdb_obj,
            p_raw_metric_requests: raw_reqs.as_ptr(),
            num_metric_requests: raw_reqs.len(),
        };
        let rc = unsafe { (self.cdb_add_metrics)(&mut cdb_add) };
        if rc != NVPA_STATUS_SUCCESS {
            bail!(
                "NVPW_CounterDataBuilder_AddMetrics failed: {} ({rc})",
                nvpa_status_str(rc)
            );
        }

        let mut cdb_pref = NvpwCounterDataBuilderGetPrefixParams {
            struct_size: std::mem::size_of::<NvpwCounterDataBuilderGetPrefixParams>(),
            p_priv: std::ptr::null_mut(),
            p_counter_data_builder: cdb_obj,
            bytes_allocated: 0,
            p_buffer: std::ptr::null_mut(),
            bytes_copied: 0,
        };
        let rc = unsafe { (self.cdb_get_prefix)(&mut cdb_pref) };
        if rc != NVPA_STATUS_SUCCESS || cdb_pref.bytes_copied == 0 {
            bail!(
                "NVPW_CounterDataBuilder_GetCounterDataPrefix(size) failed: {} ({rc})",
                nvpa_status_str(rc)
            );
        }
        let mut prefix = vec![0u8; cdb_pref.bytes_copied];
        cdb_pref.bytes_allocated = prefix.len();
        cdb_pref.p_buffer = prefix.as_mut_ptr();
        let rc = unsafe { (self.cdb_get_prefix)(&mut cdb_pref) };
        if rc != NVPA_STATUS_SUCCESS {
            bail!(
                "NVPW_CounterDataBuilder_GetCounterDataPrefix(fill) failed: {} ({rc})",
                nvpa_status_str(rc)
            );
        }

        Ok((config_image, prefix, eval_reqs, gp.num_passes))
    }

    fn build_single_pass_config(
        &self,
        chip: &str,
        avail: Option<&[u8]>,
        eval: &HostEvaluator,
        candidates: &[String],
    ) -> Result<PreparedPass> {
        if let Ok((cfg, prefix, reqs, passes)) =
            self.try_build_config(chip, avail, eval, candidates)
            && passes == 1
        {
            return Ok(PreparedPass {
                metrics: candidates.to_vec(),
                eval_reqs: reqs,
                config_image: cfg,
                counter_data_prefix: prefix,
                dropped: Vec::new(),
            });
        }

        let mut accepted: Vec<String> = Vec::new();
        let mut dropped: Vec<String> = Vec::new();
        for cand in candidates {
            let mut trial = accepted.clone();
            trial.push(cand.clone());
            match self.try_build_config(chip, avail, eval, &trial) {
                Ok((_, _, _, 1)) => {
                    accepted.push(cand.clone());
                }
                Ok((_, _, _, passes)) => {
                    dropped.push(format!("{cand} (passes={passes})"));
                }
                Err(e) => {
                    dropped.push(format!("{cand} ({e})"));
                }
            }
        }

        if accepted.is_empty() {
            bail!("none of the requested metrics fit in a 1-pass NvPerf config on {chip}");
        }
        let (cfg, prefix, reqs, passes) = self.try_build_config(chip, avail, eval, &accepted)?;
        if passes != 1 {
            bail!("unexpected multi-pass config ({passes} passes) after greedy packing");
        }
        Ok(PreparedPass {
            metrics: accepted,
            eval_reqs: reqs,
            config_image: cfg,
            counter_data_prefix: prefix,
            dropped,
        })
    }
}

struct HostEvaluator {
    ptr: *mut c_void,
    _scratch: Vec<u8>,
    destroy_fn: unsafe extern "system" fn(*mut NvpwMetricsEvaluatorDestroyParams) -> c_int,
}

unsafe impl Send for HostEvaluator {}
unsafe impl Sync for HostEvaluator {}

impl Drop for HostEvaluator {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            let mut d = NvpwMetricsEvaluatorDestroyParams {
                struct_size: std::mem::size_of::<NvpwMetricsEvaluatorDestroyParams>(),
                p_priv: std::ptr::null_mut(),
                p_metrics_evaluator: self.ptr,
            };
            unsafe {
                let _ = (self.destroy_fn)(&mut d);
            }
        }
    }
}

struct PreparedPass {
    metrics: Vec<String>,
    eval_reqs: Vec<NvpwMetricEvalRequest>,
    config_image: Vec<u8>,
    counter_data_prefix: Vec<u8>,
    dropped: Vec<String>,
}

/// Active NvPerf GPU Periodic Sampler session.
///
/// Created via [`NvperfSession::prepare`] BEFORE spawning a child Vulkan workload so
/// `BeginSession_V2` and `SetConfig(pass 0)` complete before any Vulkan GR context is created,
/// avoiding live-attach GR context collisions.
pub struct NvperfSession {
    // `eval` MUST be declared before `api` so `NVPW_MetricsEvaluator_Destroy` runs
    // before `NvperfApi` drops and unloads `nvperf_grfx_host.dll` / `nvperf_host.dll`!
    eval: Arc<HostEvaluator>,
    api: Arc<NvperfApi>,
    device_index: u32,
    chip_name: String,
    passes: Vec<PreparedPass>,
    dropped_all: Vec<String>,
    opts: PmuCaptureOptions,
    session_open: bool,
}

impl Drop for NvperfSession {
    fn drop(&mut self) {
        if self.session_open {
            let mut es = NvpwGpuPeriodicSamplerDeviceParams {
                struct_size: std::mem::size_of::<NvpwGpuPeriodicSamplerDeviceParams>(),
                p_priv: std::ptr::null_mut(),
                device_index: self.device_index as usize,
            };
            unsafe {
                let _ = (self.api.ps_end_session)(&mut es);
            }
            self.session_open = false;
        }
    }
}

impl NvperfSession {
    /// Phase 1: Load NvPerf DLLs (ZERO CUDA), compile all pass configs on host, open the
    /// hardware Periodic Sampler session (`BeginSession_V2`), and apply pass 0 (`SetConfig`).
    ///
    /// Call this BEFORE spawning a child Vulkan process (`-- <cmd>`) so the periodic sampler
    /// session is already armed before the game opens its Vulkan device/queues.
    pub fn prepare(opts: &PmuCaptureOptions) -> std::result::Result<Self, Box<CuptiPmReport>> {
        let api = match NvperfApi::load() {
            Ok(a) => Arc::new(a),
            Err(e) => {
                return Err(Box::new(error_report(
                    PmuStatusKind::LibraryNotFound,
                    format!("{e:#}"),
                    None,
                    None,
                    opts,
                )));
            }
        };
        let lib_str = api.library_summary();
        let (_dev_name, chip) = match api.device_names(opts.device_index) {
            Ok(v) => v,
            Err(e) => {
                return Err(Box::new(error_report(
                    PmuStatusKind::UnsupportedGpu,
                    format!("{e:#}"),
                    Some(lib_str),
                    None,
                    opts,
                )));
            }
        };
        match api.is_gpu_supported(opts.device_index) {
            Ok(true) => {}
            Ok(false) => {
                return Err(Box::new(error_report(
                    PmuStatusKind::UnsupportedGpu,
                    format!("NVPW_GPU_PeriodicSampler_IsGpuSupported returned false for {chip}"),
                    Some(lib_str),
                    Some(chip),
                    opts,
                )));
            }
            Err(e) => {
                return Err(Box::new(error_report(
                    PmuStatusKind::UnsupportedGpu,
                    format!("{e:#}"),
                    Some(lib_str),
                    Some(chip),
                    opts,
                )));
            }
        }

        let avail = match api.get_counter_availability(opts.device_index) {
            Ok(v) => v,
            Err((status, detail)) => {
                return Err(Box::new(error_report(
                    status,
                    detail,
                    Some(lib_str),
                    Some(chip),
                    opts,
                )));
            }
        };

        let eval = match api.create_evaluator(&chip, avail.as_deref()) {
            Ok(e) => Arc::new(e),
            Err(e) => {
                return Err(Box::new(error_report(
                    PmuStatusKind::Error,
                    format!("{e:#}"),
                    Some(lib_str),
                    Some(chip),
                    opts,
                )));
            }
        };

        let pass_plans = resolve_metric_passes(&opts.metrics_spec);
        let mut passes = Vec::with_capacity(pass_plans.len());
        let mut dropped_all = Vec::new();
        for plan in &pass_plans {
            match api.build_single_pass_config(&chip, avail.as_deref(), &eval, plan) {
                Ok(mut p) => {
                    dropped_all.append(&mut p.dropped);
                    passes.push(p);
                }
                Err(e) => {
                    dropped_all.push(format!("pass skipped: {e}"));
                }
            }
        }
        if passes.is_empty() {
            return Err(Box::new(error_report(
                PmuStatusKind::Error,
                format!(
                    "no valid 1-pass NvPerf configs built for '{}' on {chip}",
                    opts.metrics_spec
                ),
                Some(lib_str),
                Some(chip),
                opts,
            )));
        }

        // Open hardware session now (before child Vulkan spawn!)
        let sample_hz = opts.sample_hz.clamp(20, 4000);
        let interval_ns = (1_000_000_000u64 / sample_hz as u64).max(100_000);
        let hw_buf_bytes: usize = 32 * 1024 * 1024;

        let mut trig = [NVPW_TRIGGER_GPU_TIME_INTERVAL];
        let mut bs = NvpwGpuPeriodicSamplerBeginSessionV2Params {
            struct_size: nvpa_struct_size!(
                NvpwGpuPeriodicSamplerBeginSessionV2Params,
                record_buffer_append_mode,
                u32
            ),
            p_priv: std::ptr::null_mut(),
            device_index: opts.device_index as usize,
            max_num_undecoded_sampling_ranges: 1,
            p_sampling_trigger_sources: trig.as_ptr(),
            num_sampling_trigger_sources: 1,
            sampling_interval: interval_ns,
            record_buffer_size: hw_buf_bytes,
            record_buffer_append_mode: NVPW_RECORD_BUFFER_KEEP_OLDEST,
        };
        let mut rc = unsafe { (api.ps_begin_session_v2)(&mut bs) };
        if rc == NVPA_STATUS_NOT_SUPPORTED || rc == NVPA_STATUS_INVALID_ARGUMENT {
            trig[0] = NVPW_TRIGGER_GPU_SYSCLK_INTERVAL;
            bs.p_sampling_trigger_sources = trig.as_ptr();
            bs.sampling_interval = (1_500_000_000u64 / sample_hz as u64).max(100_000);
            rc = unsafe { (api.ps_begin_session_v2)(&mut bs) };
        }
        if rc != NVPA_STATUS_SUCCESS {
            let (status, detail) =
                classify_nvpa_error("NVPW_GPU_PeriodicSampler_BeginSession_V2", rc);
            return Err(Box::new(error_report(
                status,
                detail,
                Some(lib_str),
                Some(chip),
                opts,
            )));
        }

        let session = Self {
            api,
            device_index: opts.device_index,
            chip_name: chip,
            eval,
            passes,
            dropped_all,
            opts: opts.clone(),
            session_open: true,
        };

        // Pre-apply pass 0 config while GPU is idle (before child spawn)
        if let Err((status, detail)) = session.apply_pass_config(0) {
            let lib = session.api.library_summary();
            let chip_name = session.chip_name.clone();
            drop(session);
            return Err(Box::new(error_report(
                status,
                detail,
                Some(lib),
                Some(chip_name),
                opts,
            )));
        }

        Ok(session)
    }

    fn apply_pass_config(
        &self,
        pass_idx: usize,
    ) -> std::result::Result<(), (PmuStatusKind, String)> {
        let cfg = &self.passes[pass_idx].config_image;
        let mut sc = NvpwGpuPeriodicSamplerSetConfigParams {
            struct_size: std::mem::size_of::<NvpwGpuPeriodicSamplerSetConfigParams>(),
            p_priv: std::ptr::null_mut(),
            device_index: self.device_index as usize,
            p_config: cfg.as_ptr(),
            config_size: cfg.len(),
            pass_index: 0,
        };
        let rc = unsafe { (self.api.ps_set_config)(&mut sc) };
        if rc != NVPA_STATUS_SUCCESS {
            return Err(classify_nvpa_error(
                "NVPW_GPU_PeriodicSampler_SetConfig",
                rc,
            ));
        }
        Ok(())
    }

    /// Phase 2: Wait `delay_ms`, then sample across all prepared passes and decode hardware counters.
    pub fn capture(self, stop_flag: Option<Arc<AtomicBool>>) -> CuptiPmReport {
        self.capture_around_streaming(stop_flag, None, |_pass_idx, pass_ms, ext_stop| {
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
        .unwrap_or_else(|e| {
            error_report(
                PmuStatusKind::Error,
                format!("{e:#}"),
                None,
                None,
                &PmuCaptureOptions::default(),
            )
        })
    }

    /// Phase 2 with custom workload bracket callback and optional live row streaming.
    pub fn capture_around_streaming<F>(
        self,
        stop_flag: Option<Arc<AtomicBool>>,
        on_rows: Option<CuptiRowCallback>,
        mut run_window: F,
    ) -> Result<CuptiPmReport>
    where
        F: FnMut(usize, u64, &Option<Arc<AtomicBool>>) -> Result<()>,
    {
        let lib_str = self.api.library_summary();
        let chip = self.chip_name.clone();
        let opts = self.opts.clone();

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

        let num_passes = self.passes.len().max(1);
        let total_dur_ms = opts.duration_ms.max(100);
        let per_pass_ms = (total_dur_ms / num_passes as u64).max(120);
        let sample_hz = opts.sample_hz.clamp(20, 4000);

        let overall_start = Instant::now();
        let mut all_series: BTreeMap<String, Vec<(f64, bool)>> = BTreeMap::new();
        let mut all_derived: BTreeMap<String, Vec<(f64, bool)>> = BTreeMap::new();
        let mut gr_segments: Vec<Vec<(f64, f64)>> = Vec::new();
        let mut all_samples: Vec<PmuSampleRow> = Vec::new();
        let mut last_clock_cal: Option<occam_timeline::ClockCalibrationMeta> = None;
        let mut total_samples = 0usize;
        let mut active_samples = 0usize;
        let mut total_overflows = 0usize;
        let mut passes_executed = 0usize;

        for pass_idx in 0..self.passes.len() {
            if stop_flag
                .as_ref()
                .is_some_and(|f| f.load(Ordering::Relaxed))
            {
                break;
            }
            // Pass 0 was already applied in `prepare()`; switch config for subsequent passes
            // without ending/restarting the hardware session.
            if pass_idx > 0
                && let Err((status, detail)) = self.apply_pass_config(pass_idx)
            {
                return Ok(error_report(
                    status,
                    detail,
                    Some(lib_str),
                    Some(chip),
                    &opts,
                ));
            }

            let pass = &self.passes[pass_idx];
            match run_single_nvperf_pass(
                &self.api,
                self.device_index,
                &self.eval,
                pass,
                sample_hz,
                pass_idx,
                per_pass_ms,
                opts.include_samples,
                on_rows.clone(),
                &stop_flag,
                &mut run_window,
            ) {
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
                Err(PassErr::Nvperf(status, detail)) => {
                    return Ok(error_report(
                        status,
                        detail,
                        Some(lib_str),
                        Some(chip),
                        &opts,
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
            library_path: Some(lib_str),
            chip_name: Some(chip),
            preset_or_spec: opts.metrics_spec,
            sample_hz: opts.sample_hz,
            passes_executed,
            total_samples,
            active_samples,
            hw_buffer_overflows: total_overflows,
            duration_ms,
            idle_gaps,
            metrics,
            derived,
            dropped_metrics: self.dropped_all.clone(),
            clock_calibration: last_clock_cal,
            samples: all_samples,
        })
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

enum PassErr {
    Nvperf(PmuStatusKind, String),
    Workload(anyhow::Error),
}

#[allow(clippy::too_many_arguments)]
fn run_single_nvperf_pass<F>(
    api: &Arc<NvperfApi>,
    device_index: u32,
    eval: &Arc<HostEvaluator>,
    pass: &PreparedPass,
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
    let max_samples: u32 = 2048;
    let cd_opts = NvpwGpuPeriodicSamplerCounterDataImageOptions {
        struct_size: std::mem::size_of::<NvpwGpuPeriodicSamplerCounterDataImageOptions>(),
        p_counter_data_prefix: pass.counter_data_prefix.as_ptr(),
        counter_data_prefix_size: pass.counter_data_prefix.len(),
        max_samples,
        append_mode: NVPW_COUNTER_DATA_APPEND_LINEAR,
    };
    let mut calc = NvpwGpuPeriodicSamplerCounterDataImageCalculateSizeParams {
        struct_size: std::mem::size_of::<NvpwGpuPeriodicSamplerCounterDataImageCalculateSizeParams>(
        ),
        p_priv: std::ptr::null_mut(),
        device_index: device_index as usize,
        p_options: &cd_opts,
        counter_data_image_size: 0,
    };
    let rc = unsafe { (api.ps_cd_calc_size)(&mut calc) };
    if rc != NVPA_STATUS_SUCCESS || calc.counter_data_image_size == 0 {
        let (s, d) = classify_nvpa_error(
            "NVPW_GPU_PeriodicSampler_CounterDataImage_CalculateSize",
            rc,
        );
        return Err(PassErr::Nvperf(s, d));
    }
    let mut cd_buf = vec![0u8; calc.counter_data_image_size];
    let mut cd_init = NvpwGpuPeriodicSamplerCounterDataImageInitializeParams {
        struct_size: std::mem::size_of::<NvpwGpuPeriodicSamplerCounterDataImageInitializeParams>(),
        p_priv: std::ptr::null_mut(),
        device_index: device_index as usize,
        p_options: &cd_opts,
        p_counter_data_image: cd_buf.as_mut_ptr(),
        counter_data_image_size: cd_buf.len(),
    };
    let rc = unsafe { (api.ps_cd_init)(&mut cd_init) };
    if rc != NVPA_STATUS_SUCCESS {
        let (s, d) =
            classify_nvpa_error("NVPW_GPU_PeriodicSampler_CounterDataImage_Initialize", rc);
        return Err(PassErr::Nvperf(s, d));
    }

    // Bind actual device attributes from CounterDataImage into MetricsEvaluator
    let mut set_attr = NvpwMetricsEvaluatorSetDeviceAttributesParams {
        struct_size: std::mem::size_of::<NvpwMetricsEvaluatorSetDeviceAttributesParams>(),
        p_priv: std::ptr::null_mut(),
        p_metrics_evaluator: eval.ptr,
        p_counter_data_image: cd_buf.as_ptr(),
        counter_data_image_size: cd_buf.len(),
    };
    let rc = unsafe { (api.eval_set_device_attrs)(&mut set_attr) };
    if rc != NVPA_STATUS_SUCCESS {
        let (s, d) = classify_nvpa_error("NVPW_MetricsEvaluator_SetDeviceAttributes", rc);
        return Err(PassErr::Nvperf(s, d));
    }

    let qpc_freq = occam_timeline::qpc_freq();
    let pass_start_qpc = occam_timeline::qpc_now();
    let mut dev_p = NvpwGpuPeriodicSamplerDeviceParams {
        struct_size: std::mem::size_of::<NvpwGpuPeriodicSamplerDeviceParams>(),
        p_priv: std::ptr::null_mut(),
        device_index: device_index as usize,
    };
    let rc = unsafe { (api.ps_start_sampling)(&mut dev_p) };
    if rc != NVPA_STATUS_SUCCESS {
        let (s, d) = classify_nvpa_error("NVPW_GPU_PeriodicSampler_StartSampling", rc);
        return Err(PassErr::Nvperf(s, d));
    }

    let start_pair = occam_timeline::sample_clock_pair(|| api.get_gpu_timestamp(device_index), 5);
    let live_cal = start_pair.map(|p| occam_timeline::NsToQpcCalibration::from_pair(p, qpc_freq));
    let capture_rows = include_samples || on_rows.is_some();

    let decode_stop = Arc::new(AtomicBool::new(false));
    let decode_stop_bg = decode_stop.clone();
    let api_bg = api.clone();
    let eval_bg = eval.clone();
    let metrics_bg = pass.metrics.clone();
    let eval_reqs_bg = pass.eval_reqs.clone();
    let prefix_bg = pass.counter_data_prefix.clone();
    let on_rows_bg = on_rows;

    let decode_thread = std::thread::spawn(move || -> std::result::Result<PassOutput, String> {
        let mut eval_vals = vec![0.0f64; metrics_bg.len()];
        let req_sz = nvpa_struct_size!(NvpwMetricEvalRequest, submetric, u16);
        let req_stride = std::mem::size_of::<NvpwMetricEvalRequest>();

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
            let mut st = NvpwGpuPeriodicSamplerGetRecordBufferStatusV2Params {
                struct_size: std::mem::size_of::<NvpwGpuPeriodicSamplerGetRecordBufferStatusV2Params>(
                ),
                p_priv: std::ptr::null_mut(),
                device_index: device_index as usize,
                query_overflow: 1,
                query_num_unread_bytes: 1,
                query_write_offset: 0,
                _pad: [0; 5],
                total_size: 0,
                num_unread_bytes: 0,
                overflow: 0,
                _pad2: [0; 7],
                write_offset: 0,
                read_offset: 0,
            };
            let rc = unsafe { (api_bg.ps_get_record_buf_status_v2)(&mut st) };
            if rc != NVPA_STATUS_SUCCESS {
                return Err(format!(
                    "NVPW_GPU_PeriodicSampler_GetRecordBufferStatus_V2 failed: {} ({rc})",
                    nvpa_status_str(rc)
                ));
            }
            if st.overflow != 0 {
                overflows += 1;
            }
            if st.num_unread_bytes == 0 {
                return Ok(0);
            }

            let mut dec = NvpwGpuPeriodicSamplerDecodeCountersV3Params {
                struct_size: std::mem::size_of::<NvpwGpuPeriodicSamplerDecodeCountersV3Params>(),
                p_priv: std::ptr::null_mut(),
                device_index: device_index as usize,
                p_counter_data_image: cd_buf.as_mut_ptr(),
                counter_data_image_size: cd_buf.len(),
                num_bytes_to_decode: st.num_unread_bytes,
                record_buffer_start_offset: 0,
                record_buffer_end_offset: 0,
                decode_stop_reason: 0,
                _pad: 0,
                num_samples_merged: 0,
                num_bytes_consumed: 0,
            };
            let rc = unsafe { (api_bg.ps_decode_counters_v3)(&mut dec) };
            if rc != NVPA_STATUS_SUCCESS {
                return Err(format!(
                    "NVPW_GPU_PeriodicSampler_DecodeCounters_V3 failed: {} ({rc})",
                    nvpa_status_str(rc)
                ));
            }

            if dec.num_bytes_consumed > 0 {
                let mut ack = NvpwGpuPeriodicSamplerAcknowledgeRecordBufferParams {
                    struct_size: std::mem::size_of::<
                        NvpwGpuPeriodicSamplerAcknowledgeRecordBufferParams,
                    >(),
                    p_priv: std::ptr::null_mut(),
                    device_index: device_index as usize,
                    num_bytes: dec.num_bytes_consumed,
                };
                let rc = unsafe { (api_bg.ps_ack_record_buf)(&mut ack) };
                if rc != NVPA_STATUS_SUCCESS {
                    return Err(format!(
                        "NVPW_GPU_PeriodicSampler_AcknowledgeRecordBuffer failed: {} ({rc})",
                        nvpa_status_str(rc)
                    ));
                }
            }

            let mut info = NvpwPeriodicSamplerCounterDataGetInfoParams {
                struct_size: std::mem::size_of::<NvpwPeriodicSamplerCounterDataGetInfoParams>(),
                p_priv: std::ptr::null_mut(),
                p_counter_data_image: cd_buf.as_ptr(),
                counter_data_image_size: cd_buf.len(),
                num_total_ranges: 0,
                num_populated_ranges: 0,
                num_completed_ranges: 0,
            };
            let rc = unsafe { (api_bg.cd_get_info)(&mut info) };
            if rc != NVPA_STATUS_SUCCESS {
                return Err(format!(
                    "NVPW_PeriodicSampler_CounterData_GetInfo failed: {} ({rc})",
                    nvpa_status_str(rc)
                ));
            }

            let completed = info.num_completed_ranges;
            let mut batch_stream: Vec<PmuSampleRow> = if on_rows_bg.is_some() {
                Vec::with_capacity(completed)
            } else {
                Vec::new()
            };

            for idx in 0..completed {
                let mut tm = NvpwPeriodicSamplerCounterDataGetSampleTimeParams {
                    struct_size: std::mem::size_of::<
                        NvpwPeriodicSamplerCounterDataGetSampleTimeParams,
                    >(),
                    p_priv: std::ptr::null_mut(),
                    p_counter_data_image: cd_buf.as_ptr(),
                    range_index: idx,
                    timestamp_start: 0,
                    timestamp_end: 0,
                };
                let _ = unsafe { (api_bg.cd_get_sample_time)(&mut tm) };

                let mut evp = NvpwMetricsEvaluatorEvaluateToGpuValuesParams {
                    struct_size: std::mem::size_of::<NvpwMetricsEvaluatorEvaluateToGpuValuesParams>(
                    ),
                    p_priv: std::ptr::null_mut(),
                    p_metrics_evaluator: eval_bg.ptr,
                    p_metric_eval_requests: eval_reqs_bg.as_ptr(),
                    num_metric_eval_requests: eval_reqs_bg.len(),
                    metric_eval_request_struct_size: req_sz,
                    metric_eval_request_stride_size: req_stride,
                    p_counter_data_image: cd_buf.as_ptr(),
                    counter_data_image_size: cd_buf.len(),
                    range_index: idx,
                    isolated: 0,
                    p_metric_values: eval_vals.as_mut_ptr(),
                };
                let rc = unsafe { (api_bg.eval_evaluate)(&mut evp) };
                if rc != NVPA_STATUS_SUCCESS {
                    continue;
                }

                let is_active = gr_idx.map(|gi| eval_vals[gi] >= 1.0).unwrap_or(true);
                if let Some(gi) = gr_idx {
                    let dt_ms = if tm.timestamp_start > 0
                        && tm.timestamp_end > tm.timestamp_start
                        && (tm.timestamp_end - tm.timestamp_start) < 60_000_000_000
                    {
                        (tm.timestamp_end - tm.timestamp_start) as f64 / 1e6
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
                            cal.to_qpc(tm.timestamp_start),
                            cal.to_qpc(tm.timestamp_end.max(tm.timestamp_start)),
                        )
                    } else {
                        (0, 0)
                    };
                    let row = PmuSampleRow {
                        start_qpc,
                        end_qpc,
                        start_ns: tm.timestamp_start,
                        end_ns: tm.timestamp_end,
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
                let reset_opts = NvpwGpuPeriodicSamplerCounterDataImageOptions {
                    struct_size: std::mem::size_of::<NvpwGpuPeriodicSamplerCounterDataImageOptions>(
                    ),
                    p_counter_data_prefix: prefix_bg.as_ptr(),
                    counter_data_prefix_size: prefix_bg.len(),
                    max_samples,
                    append_mode: NVPW_COUNTER_DATA_APPEND_LINEAR,
                };
                let mut reset_p = NvpwGpuPeriodicSamplerCounterDataImageInitializeParams {
                    struct_size: std::mem::size_of::<
                        NvpwGpuPeriodicSamplerCounterDataImageInitializeParams,
                    >(),
                    p_priv: std::ptr::null_mut(),
                    device_index: device_index as usize,
                    p_options: &reset_opts,
                    p_counter_data_image: cd_buf.as_mut_ptr(),
                    counter_data_image_size: cd_buf.len(),
                };
                let _ = unsafe { (api_bg.ps_cd_init)(&mut reset_p) };
            }

            Ok(completed)
        };

        while !decode_stop_bg.load(Ordering::Relaxed) {
            let n = drain_once(&mut cd_buf)?;
            if n == 0 {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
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

    let work_res = run_window(pass_idx, duration_ms, external_stop);

    let end_pair = occam_timeline::sample_clock_pair(|| api.get_gpu_timestamp(device_index), 5);
    let _ = unsafe { (api.ps_stop_sampling)(&mut dev_p) };
    decode_stop.store(true, Ordering::Relaxed);

    let mut out = decode_thread
        .join()
        .map_err(|_| {
            PassErr::Nvperf(
                PmuStatusKind::Error,
                "NvPerf decode thread panicked".to_string(),
            )
        })?
        .map_err(|e| PassErr::Nvperf(PmuStatusKind::Error, e))?;

    let (cal_opt, method) = match (start_pair, end_pair) {
        (Some(sp), Some(ep)) => {
            let cal = occam_timeline::NsToQpcCalibration::from_pair_endpoints(sp, ep, qpc_freq);
            let m = if cal.two_point {
                "nvperf_gpu_timestamp_2pt"
            } else {
                "nvperf_gpu_timestamp_1pt"
            };
            (Some(cal), m)
        }
        (Some(sp), None) => (
            Some(occam_timeline::NsToQpcCalibration::from_pair(sp, qpc_freq)),
            "nvperf_gpu_timestamp_1pt",
        ),
        (None, Some(ep)) => (
            Some(occam_timeline::NsToQpcCalibration::from_pair(ep, qpc_freq)),
            "nvperf_gpu_timestamp_1pt",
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

/// Convenience one-shot NvPerf sampling (for live-attach / no child spawn).
pub fn sample_nvperf_pmu(
    opts: &PmuCaptureOptions,
    stop_flag: Option<Arc<AtomicBool>>,
) -> CuptiPmReport {
    match NvperfSession::prepare(opts) {
        Ok(sess) => sess.capture(stop_flag),
        Err(rep) => *rep,
    }
}

/// Bracket a caller workload inside NvPerf Periodic Sampler (e.g. `occam pmu bench --backend nvperf`).
/// If NvPerf fails to initialize, `run_window` still executes once so Vulkan/NVML measurements complete.
pub fn sample_nvperf_pmu_around<F>(
    opts: &PmuCaptureOptions,
    stop_flag: Option<Arc<AtomicBool>>,
    mut run_window: F,
) -> Result<CuptiPmReport>
where
    F: FnMut(usize, u64, &Option<Arc<AtomicBool>>) -> Result<()>,
{
    match NvperfSession::prepare(opts) {
        Ok(sess) => sess.capture_around_streaming(stop_flag, None, run_window),
        Err(rep) => {
            run_window(0, opts.duration_ms.max(200), &stop_flag)?;
            Ok(*rep)
        }
    }
}

/// Enumerate all available NvPerf base metrics for the detected NVIDIA chip and optionally
/// validate all named presets using the NvPerf host config builder (ZERO CUDA, ZERO admin).
pub fn list_nvperf_base_metrics_and_validate(
    device_index: u32,
    filter: Option<&str>,
    verify_presets: bool,
) -> Result<(String, String, Vec<PmuBaseMetric>, Vec<PresetValidation>)> {
    let api = NvperfApi::load()?;
    let (_dev_name, chip) = api.device_names(device_index)?;
    let eval = api.create_evaluator(&chip, None)?;

    let mut out = Vec::new();
    let filter_lc = filter.map(|f| f.to_ascii_lowercase());
    for mt in 0..NVPW_METRIC_TYPE_COUNT {
        let kind = match mt {
            0 => "counter",
            1 => "ratio",
            2 => "throughput",
            _ => "other",
        };
        let mut p = NvpwMetricsEvaluatorGetMetricNamesParams {
            struct_size: std::mem::size_of::<NvpwMetricsEvaluatorGetMetricNamesParams>(),
            p_priv: std::ptr::null_mut(),
            p_metrics_evaluator: eval.ptr,
            metric_type: mt,
            p_metric_names: std::ptr::null(),
            p_metric_name_begin_indices: std::ptr::null(),
            num_metrics: 0,
        };
        let rc = unsafe { (api.eval_get_metric_names)(&mut p) };
        if rc == NVPA_STATUS_SUCCESS
            && !p.p_metric_names.is_null()
            && !p.p_metric_name_begin_indices.is_null()
        {
            for i in 0..p.num_metrics {
                let off = unsafe { *p.p_metric_name_begin_indices.add(i) };
                let name = unsafe {
                    CStr::from_ptr(p.p_metric_names.add(off))
                        .to_string_lossy()
                        .into_owned()
                };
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
    out.sort_by(|a, b| a.name.cmp(&b.name));

    let validations = if verify_presets {
        let mut results = Vec::with_capacity(NAMED_PRESETS.len());
        for &preset in NAMED_PRESETS {
            let plans = resolve_metric_passes(preset);
            let mut pass_results = Vec::with_capacity(plans.len());
            let mut preset_ok = true;
            for (idx, plan) in plans.iter().enumerate() {
                match api.try_build_config(&chip, None, &eval, plan) {
                    Ok((_, _, _, 1)) => {
                        pass_results.push(PresetPassValidation {
                            pass_index: idx,
                            requested: plan.len(),
                            accepted: plan.len(),
                            passes: 1,
                            dropped: Vec::new(),
                        });
                    }
                    _ => {
                        preset_ok = false;
                        match api.build_single_pass_config(&chip, None, &eval, plan) {
                            Ok(prep) => {
                                pass_results.push(PresetPassValidation {
                                    pass_index: idx,
                                    requested: plan.len(),
                                    accepted: prep.metrics.len(),
                                    passes: 1,
                                    dropped: prep.dropped,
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
    } else {
        Vec::new()
    };

    Ok((chip, api.library_summary(), out, validations))
}

fn classify_nvpa_error(op: &str, rc: c_int) -> (PmuStatusKind, String) {
    let name = nvpa_status_str(rc);
    match rc {
        NVPA_STATUS_INSUFFICIENT_PRIVILEGE | NVPA_STATUS_PROFILING_NOT_ALLOWED => (
            PmuStatusKind::InsufficientPrivileges,
            format!(
                "{op} failed: {name} ({rc}, ERR_NVGPUCTRPERM). Enable 'Allow access to the GPU performance counters to all users' in NVIDIA Control Panel -> Developer -> Manage GPU Performance Counters (or set RmProfilingAdminOnly=0), or run elevated."
            ),
        ),
        NVPA_STATUS_RESOURCE_UNAVAILABLE => (
            PmuStatusKind::HardwareBusy,
            format!(
                "{op} failed: {name} ({rc}). Either another profiler holds the GPU PMU or Windows NVIDIA driver rejected non-admin PMU access (ERR_NVGPUCTRPERM on older CUDA 12.8 nvperf_target.dll — run elevated or enable RmProfilingAdminOnly=0)."
            ),
        ),
        NVPA_STATUS_UNSUPPORTED_GPU | NVPA_STATUS_INSUFFICIENT_DRIVER_VERSION => (
            PmuStatusKind::UnsupportedGpu,
            format!("{op} failed: {name} ({rc})"),
        ),
        _ => (PmuStatusKind::Error, format!("{op} failed: {name} ({rc})")),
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
    fn struct_sizes_match_nvidia_abi() {
        assert_eq!(
            nvpa_struct_size!(
                NvpwGpuPeriodicSamplerBeginSessionV2Params,
                record_buffer_append_mode,
                u32
            ),
            0x44
        );
        assert_eq!(
            std::mem::size_of::<NvpwGpuPeriodicSamplerSetConfigParams>(),
            0x30
        );
        assert_eq!(
            std::mem::size_of::<NvpwGpuPeriodicSamplerDecodeCountersV3Params>(),
            0x58
        );
        assert_eq!(
            std::mem::size_of::<NvpwGpuPeriodicSamplerGetRecordBufferStatusV2Params>(),
            0x48
        );
        assert_eq!(
            std::mem::size_of::<NvpwGpuPeriodicSamplerAcknowledgeRecordBufferParams>(),
            0x20
        );
        assert_eq!(
            std::mem::size_of::<NvpwGpuPeriodicSamplerCounterDataImageOptions>(),
            0x20
        );
        assert_eq!(
            std::mem::size_of::<NvpwGpuPeriodicSamplerCounterDataImageCalculateSizeParams>(),
            0x28
        );
        assert_eq!(
            std::mem::size_of::<NvpwGpuPeriodicSamplerCounterDataImageInitializeParams>(),
            0x30
        );
        assert_eq!(nvpa_struct_size!(NvpwMetricEvalRequest, submetric, u16), 12);
        assert_eq!(
            nvpa_struct_size!(NvpaRawMetricRequest, keep_instances, u8),
            26
        );
        assert_eq!(
            nvpa_struct_size!(
                NvpwRawMetricsConfigGenerateConfigImageParams,
                merge_all_pass_groups,
                u8
            ),
            25
        );
    }

    #[test]
    fn classifies_nvpa_permission_and_busy_errors() {
        let (st, msg) = classify_nvpa_error("BeginSession_V2", NVPA_STATUS_INSUFFICIENT_PRIVILEGE);
        assert_eq!(st, PmuStatusKind::InsufficientPrivileges);
        assert!(msg.contains("ERR_NVGPUCTRPERM"));

        let (st2, msg2) = classify_nvpa_error("BeginSession_V2", NVPA_STATUS_RESOURCE_UNAVAILABLE);
        assert_eq!(st2, PmuStatusKind::HardwareBusy);
        assert!(msg2.contains("NVPA_STATUS_RESOURCE_UNAVAILABLE"));
    }
}
