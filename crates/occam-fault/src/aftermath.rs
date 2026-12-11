//! 100% native in-process NVIDIA Nsight Aftermath Vulkan GPU crash-dump capture and decoding.
//!
//! Dynamically loads `GFSDK_Aftermath_Lib.x64.dll` (SDK 2026.3 / API v2.27 = `0x0000_021B`) via
//! direct Win32 C-ABI FFI — zero compile-time SDK dependency, zero external CLI subprocesses,
//! and zero hot-path overhead when disabled.

use crate::decode_checkpoint_marker;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString, c_char, c_void};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

// ================================================================================================
// Aftermath SDK 2026.3 (API v2.27) C ABI definitions (`#pragma pack(push, 8)`)
// ================================================================================================

/// `GFSDK_Aftermath_Version_API` from `GFSDK_Aftermath_Defines.h` (Version 2.27).
pub const AFTERMATH_API_VERSION: u32 = 0x0000_021B;

const RESULT_SUCCESS: u32 = 0x1;
const RESULT_NOT_AVAILABLE: u32 = 0x2;
const RESULT_FAIL_MASK: u32 = 0xFFF0_0000;
const RESULT_FAIL_BASE: u32 = 0xBAD0_0000;
const RESULT_FAIL_VERSION_MISMATCH: u32 = 0xBAD0_0001;
const RESULT_FAIL_ALREADY_INITIALIZED: u32 = 0xBAD0_0009;

const WATCHED_API_VULKAN: u32 = 0x2;
const FEATURE_FLAGS_DEFAULT: u32 = 0x0;

const DESC_KEY_APP_NAME: u32 = 0x1;
const DESC_KEY_APP_VERSION: u32 = 0x2;
const DESC_KEY_USER_BASE: u32 = 0x10000;

const DECODER_FLAGS_ALL_INFO: u32 = 0x3FFF;
const FORMATTER_FLAGS_UTF8: u32 = 0x2;

const MAX_STRING_BUF: usize = 128; // GFSDK_Aftermath_MAX_STRING_LENGTH (127) + 1

#[inline]
fn aftermath_succeeded(res: u32) -> bool {
    (res & RESULT_FAIL_MASK) != RESULT_FAIL_BASE
}

/// Human-readable name for a `GFSDK_Aftermath_Result` code.
pub fn result_name(res: u32) -> String {
    match res {
        RESULT_SUCCESS => "Success".into(),
        RESULT_NOT_AVAILABLE => "NotAvailable".into(),
        0xBAD0_0000 => "Fail".into(),
        0xBAD0_0001 => "FAIL_VersionMismatch".into(),
        0xBAD0_0002 => "FAIL_NotInitialized".into(),
        0xBAD0_0003 => "FAIL_InvalidAdapter".into(),
        0xBAD0_0004 => "FAIL_InvalidParameter".into(),
        0xBAD0_0005 => "FAIL_Unknown".into(),
        0xBAD0_0006 => "FAIL_ApiError".into(),
        0xBAD0_0007 => "FAIL_NvApiIncompatible".into(),
        0xBAD0_0009 => "FAIL_AlreadyInitialized".into(),
        0xBAD0_000B => "FAIL_DriverInitFailed".into(),
        0xBAD0_000C => "FAIL_DriverVersionNotSupported".into(),
        0xBAD0_000D => "FAIL_OutOfMemory".into(),
        0xBAD0_0010 => "FAIL_FeatureNotEnabled".into(),
        0xBAD0_0016 => "FAIL_Disabled".into(),
        other => format!("0x{other:08x}"),
    }
}

/// `GFSDK_Aftermath_CrashDump_Status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum CrashDumpStatus {
    NotStarted = 0,
    CollectingData = 1,
    CollectingDataFailed = 2,
    InvokingCallback = 3,
    Finished = 4,
    Unknown = 5,
}

impl CrashDumpStatus {
    fn from_raw(v: u32) -> Self {
        match v {
            0 => Self::NotStarted,
            1 => Self::CollectingData,
            2 => Self::CollectingDataFailed,
            3 => Self::InvokingCallback,
            4 => Self::Finished,
            _ => Self::Unknown,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotStarted => "NotStarted",
            Self::CollectingData => "CollectingData",
            Self::CollectingDataFailed => "CollectingDataFailed",
            Self::InvokingCallback => "InvokingCallback",
            Self::Finished => "Finished",
            Self::Unknown => "Unknown",
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ShaderDebugInfoIdentifier {
    id: [u64; 2],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ShaderBinaryHash {
    hash: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct SpirvCode {
    p_data: *const c_void,
    size: u32,
    _pad: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct RawBaseInfo {
    application_name: [c_char; MAX_STRING_BUF],
    creation_date: [c_char; MAX_STRING_BUF],
    creation_tick_count: u32,
    pid: u32,
    graphics_api: u32,
    _pad: u32,
    aftermath_enable_tick: u64,
    dump_tick: u64,
    dump_epoch_timestamp: u64,
}

impl Default for RawBaseInfo {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct RawDeviceInfo {
    status: u32,
    adapter_reset: u32,
    engine_reset: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct RawSystemInfo {
    os_version: [c_char; MAX_STRING_BUF],
    driver_major: u32,
    driver_minor: u32,
}

impl Default for RawSystemInfo {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct RawGpuInfo {
    adapter_name: [c_char; MAX_STRING_BUF],
    generation_name: [c_char; MAX_STRING_BUF],
    adapter_luid: u64,
}

impl Default for RawGpuInfo {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct RawPageFaultInfo {
    faulting_gpu_va: u64,
    fault_type: u32,
    access_type: u32,
    engine: u32,
    client: u32,
    resource_info_count: u32,
    _pad: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct RawResourceInfo {
    gpu_va: u64,
    size: u64,
    width: u32,
    height: u32,
    depth: u32,
    mip_levels: u32,
    format: u32,
    _pad0: u32,
    api_resource: u64,
    debug_name: [c_char; MAX_STRING_BUF],
    is_buffer_heap: u32,
    is_static_texture_heap: u32,
    is_render_target_or_dsv_heap: u32,
    placed_resource: u32,
    was_destroyed: u32,
    residency: u32,
    create_destroy_tick_count: u32,
    _pad1: u32,
    create_tick: u64,
    destroy_tick: u64,
    last_make_resident_tick: u64,
    last_evict_tick: u64,
}

impl Default for RawResourceInfo {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct RawShaderInfo {
    shader_hash: u64,
    shader_debug_info_uid: u64,
    is_internal: u32,
    shader_type: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct RawEventMarkerInfo {
    context_id: u64,
    context_status: u32,
    context_type: u32,
    marker_data: *const c_void,
    marker_data_ownership: u32,
    marker_data_size: u32,
}

impl Default for RawEventMarkerInfo {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

type DecoderHandle = *mut c_void;

type AddDescriptionFn = unsafe extern "C" fn(key: u32, value: *const c_char);
type GpuCrashDumpCb =
    unsafe extern "C" fn(p_dump: *const c_void, dump_size: u32, p_user_data: *mut c_void);
type ShaderDebugInfoCb =
    unsafe extern "C" fn(p_info: *const c_void, info_size: u32, p_user_data: *mut c_void);
type DescriptionCb = unsafe extern "C" fn(add_value: AddDescriptionFn, p_user_data: *mut c_void);
type ResolveMarkerFn = unsafe extern "C" fn(p_resolved_data: *const c_void, resolved_size: u32);
type ResolveMarkerCb = unsafe extern "C" fn(
    p_marker_data: *const c_void,
    marker_data_size: u32,
    p_user_data: *mut c_void,
    resolve_marker: ResolveMarkerFn,
);

type SetDataFn = unsafe extern "C" fn(p_data: *const c_void, size: u32);
type ShaderDebugInfoLookupCb = unsafe extern "C" fn(
    p_id: *const ShaderDebugInfoIdentifier,
    set_data: SetDataFn,
    p_user_data: *mut c_void,
);
type ShaderLookupCb = unsafe extern "C" fn(
    p_hash: *const ShaderBinaryHash,
    set_data: SetDataFn,
    p_user_data: *mut c_void,
);
type ShaderSourceDebugInfoLookupCb =
    unsafe extern "C" fn(p_name: *const c_void, set_data: SetDataFn, p_user_data: *mut c_void);

type PfnEnableGpuCrashDumps = unsafe extern "C" fn(
    api_version: u32,
    watched_apis: u32,
    flags: u32,
    gpu_crash_dump_cb: GpuCrashDumpCb,
    shader_debug_info_cb: Option<ShaderDebugInfoCb>,
    description_cb: Option<DescriptionCb>,
    resolve_marker_cb: Option<ResolveMarkerCb>,
    p_user_data: *mut c_void,
) -> u32;
type PfnDisableGpuCrashDumps = unsafe extern "C" fn() -> u32;
type PfnGetCrashDumpStatus = unsafe extern "C" fn(p_out_status: *mut u32) -> u32;
type PfnCreateDecoder = unsafe extern "C" fn(
    api_version: u32,
    p_dump: *const c_void,
    dump_size: u32,
    p_decoder: *mut DecoderHandle,
) -> u32;
type PfnDestroyDecoder = unsafe extern "C" fn(decoder: DecoderHandle) -> u32;
type PfnGetBaseInfo =
    unsafe extern "C" fn(decoder: DecoderHandle, p_info: *mut RawBaseInfo) -> u32;
type PfnGetDeviceInfo =
    unsafe extern "C" fn(decoder: DecoderHandle, p_info: *mut RawDeviceInfo) -> u32;
type PfnGetSystemInfo =
    unsafe extern "C" fn(decoder: DecoderHandle, p_info: *mut RawSystemInfo) -> u32;
type PfnGetGpuInfoCount =
    unsafe extern "C" fn(decoder: DecoderHandle, p_count: *mut u32) -> u32;
type PfnGetGpuInfo =
    unsafe extern "C" fn(decoder: DecoderHandle, count: u32, p_info: *mut RawGpuInfo) -> u32;
type PfnGetPageFaultInfo =
    unsafe extern "C" fn(decoder: DecoderHandle, p_info: *mut RawPageFaultInfo) -> u32;
type PfnGetPageFaultResourceInfo = unsafe extern "C" fn(
    decoder: DecoderHandle,
    count: u32,
    p_info: *mut RawResourceInfo,
) -> u32;
type PfnGetActiveShadersInfoCount =
    unsafe extern "C" fn(decoder: DecoderHandle, p_count: *mut u32) -> u32;
type PfnGetActiveShadersInfo =
    unsafe extern "C" fn(decoder: DecoderHandle, count: u32, p_info: *mut RawShaderInfo) -> u32;
type PfnGetEventMarkersInfoCount =
    unsafe extern "C" fn(decoder: DecoderHandle, p_count: *mut u32) -> u32;
type PfnGetEventMarkersInfo = unsafe extern "C" fn(
    decoder: DecoderHandle,
    count: u32,
    p_info: *mut RawEventMarkerInfo,
) -> u32;
type PfnGenerateJson = unsafe extern "C" fn(
    decoder: DecoderHandle,
    decoder_flags: u32,
    format_flags: u32,
    shader_debug_info_lookup_cb: Option<ShaderDebugInfoLookupCb>,
    shader_lookup_cb: Option<ShaderLookupCb>,
    shader_source_debug_info_lookup_cb: Option<ShaderSourceDebugInfoLookupCb>,
    p_user_data: *mut c_void,
    p_json_size: *mut u32,
) -> u32;
type PfnGetJson =
    unsafe extern "C" fn(decoder: DecoderHandle, json_buf_size: u32, p_json: *mut c_char) -> u32;
type PfnGetShaderDebugInfoIdentifier = unsafe extern "C" fn(
    api_version: u32,
    p_info: *const c_void,
    info_size: u32,
    p_id: *mut ShaderDebugInfoIdentifier,
) -> u32;
type PfnGetShaderHashSpirv = unsafe extern "C" fn(
    api_version: u32,
    p_shader: *const SpirvCode,
    p_hash: *mut ShaderBinaryHash,
) -> u32;
type PfnGetShaderHashForShaderInfo = unsafe extern "C" fn(
    decoder: DecoderHandle,
    p_shader_info: *const RawShaderInfo,
    p_hash: *mut ShaderBinaryHash,
) -> u32;

struct AftermathApi {
    dll_path: PathBuf,
    enable_gpu_crash_dumps: PfnEnableGpuCrashDumps,
    disable_gpu_crash_dumps: PfnDisableGpuCrashDumps,
    get_crash_dump_status: PfnGetCrashDumpStatus,
    create_decoder: PfnCreateDecoder,
    destroy_decoder: PfnDestroyDecoder,
    get_base_info: Option<PfnGetBaseInfo>,
    get_device_info: PfnGetDeviceInfo,
    get_system_info: Option<PfnGetSystemInfo>,
    get_gpu_info_count: Option<PfnGetGpuInfoCount>,
    get_gpu_info: Option<PfnGetGpuInfo>,
    get_page_fault_info: PfnGetPageFaultInfo,
    get_page_fault_resource_info: Option<PfnGetPageFaultResourceInfo>,
    get_active_shaders_info_count: PfnGetActiveShadersInfoCount,
    get_active_shaders_info: PfnGetActiveShadersInfo,
    get_event_markers_info_count: Option<PfnGetEventMarkersInfoCount>,
    get_event_markers_info: Option<PfnGetEventMarkersInfo>,
    generate_json: PfnGenerateJson,
    get_json: PfnGetJson,
    get_shader_debug_info_identifier: PfnGetShaderDebugInfoIdentifier,
    get_shader_hash_spirv: PfnGetShaderHashSpirv,
    get_shader_hash_for_shader_info: PfnGetShaderHashForShaderInfo,
}

// Function pointers loaded from a permanently-loaded Windows DLL are thread-safe to invoke.
unsafe impl Send for AftermathApi {}
unsafe impl Sync for AftermathApi {}

static LOADED_API: OnceLock<AftermathApi> = OnceLock::new();

// ================================================================================================
// DLL auto-discovery & loading (Windows)
// ================================================================================================

const AFTERMATH_DLL_NAME: &str = "GFSDK_Aftermath_Lib.x64.dll";

/// Score an Aftermath DLL candidate path so SDK 2026.3+ `lib/x64` copies sort before older/game copies.
fn score_dll_path(path: &Path) -> (u64, u64) {
    let s = path.to_string_lossy().to_ascii_lowercase();
    let mut version_score: u64 = 0;
    for comp in s.split(['\\', '/', '_', '-']) {
        let parts: Vec<u64> = comp.split('.').filter_map(|p| p.parse::<u64>().ok()).collect();
        if parts.len() >= 2 && parts[0] >= 2020 && parts[0] <= 2099 {
            let v = parts[0] * 1_000_000
                + parts[1] * 10_000
                + parts.get(2).copied().unwrap_or(0).min(9_999);
            version_score = version_score.max(v);
        }
    }
    let sdk_bonus: u64 = if s.contains("nsightaftermathsdk") && s.contains("lib\\x64") {
        300
    } else if s.contains("nsightaftermathsdk") {
        200
    } else if s.contains("nsight graphics") {
        150
    } else {
        0
    };
    (version_score, sdk_bonus)
}

fn scan_dir_for_aftermath(root: &Path, max_depth: usize, out: &mut Vec<PathBuf>) {
    if max_depth == 0 || !root.is_dir() {
        return;
    }
    let direct = root.join(AFTERMATH_DLL_NAME);
    if direct.is_file() {
        out.push(direct);
    }
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for ent in entries.flatten() {
        let p = ent.path();
        if !p.is_dir() {
            continue;
        }
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if lower.starts_with("nsight")
            || lower.contains("aftermath")
            || lower == "sdks"
            || lower == "lib"
            || lower == "x64"
            || lower == "programfiles64folder"
            || lower == "nvidia corporation"
            || lower.chars().next().is_some_and(|c| c.is_ascii_digit())
        {
            scan_dir_for_aftermath(&p, max_depth - 1, out);
        }
    }
}

#[cfg(windows)]
fn current_module_dir() -> Option<PathBuf> {
    use windows::Win32::Foundation::HMODULE;
    use windows::Win32::System::LibraryLoader::{
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        GetModuleFileNameW, GetModuleHandleExW,
    };
    use windows::core::PCWSTR;
    let mut hmod = HMODULE::default();
    let addr = current_module_dir as *const () as *const u16;
    let ok = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            PCWSTR(addr),
            &mut hmod,
        )
    };
    if ok.is_err() || hmod.is_invalid() {
        return None;
    }
    let mut buf = [0u16; 1024];
    let len = unsafe { GetModuleFileNameW(Some(hmod), &mut buf) } as usize;
    if len == 0 || len >= buf.len() {
        return None;
    }
    let path = PathBuf::from(String::from_utf16_lossy(&buf[..len]));
    path.parent().map(Path::to_path_buf)
}

#[cfg(not(windows))]
fn current_module_dir() -> Option<PathBuf> {
    None
}

/// Discover candidate `GFSDK_Aftermath_Lib.x64.dll` paths in priority order (explicit overrides
/// first, then beside `occam` / `occam_vk_layer.dll`, then standard NVIDIA Nsight SDK locations,
/// newest version first).
pub fn discover_aftermath_dlls(explicit: Option<&Path>) -> Vec<PathBuf> {
    let mut ordered: Vec<PathBuf> = Vec::new();
    let push_file = |p: PathBuf, list: &mut Vec<PathBuf>| {
        let resolved = if p.is_dir() {
            p.join(AFTERMATH_DLL_NAME)
        } else {
            p
        };
        if !resolved.is_file() {
            return;
        }
        let abs = std::path::absolute(&resolved).unwrap_or(resolved);
        let key = abs.to_string_lossy().to_ascii_lowercase();
        if !list
            .iter()
            .any(|e| e.to_string_lossy().to_ascii_lowercase() == key)
        {
            list.push(abs);
        }
    };

    // 1. Explicit CLI/API path
    if let Some(p) = explicit {
        push_file(p.to_path_buf(), &mut ordered);
    }

    // 2. Explicit env var OCCAM_FAULT_AFTERMATH_DLL
    if let Some(env_dll) = std::env::var_os("OCCAM_FAULT_AFTERMATH_DLL") {
        if !env_dll.is_empty() {
            push_file(PathBuf::from(env_dll), &mut ordered);
        }
    }

    // 3. Beside current executable & beside occam_vk_layer.dll
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            push_file(dir.join(AFTERMATH_DLL_NAME), &mut ordered);
        }
    }
    if let Some(dir) = current_module_dir() {
        push_file(dir.join(AFTERMATH_DLL_NAME), &mut ordered);
    }

    // 4. SDK environment variables
    for var in ["AFTERMATH_SDK_DIR", "NSIGHT_AFTERMATH_SDK_DIR"] {
        if let Some(val) = std::env::var_os(var) {
            let base = PathBuf::from(val);
            push_file(base.join("lib").join("x64").join(AFTERMATH_DLL_NAME), &mut ordered);
            push_file(base.join(AFTERMATH_DLL_NAME), &mut ordered);
        }
    }

    // 5. Standard NVIDIA Nsight Graphics & Aftermath SDK installs (sorted newest version first)
    let mut discovered: Vec<PathBuf> = Vec::new();
    for env_pf in ["ProgramFiles", "ProgramW6432", "LOCALAPPDATA"] {
        if let Ok(pf) = std::env::var(env_pf) {
            let nv_corp = PathBuf::from(pf).join("NVIDIA Corporation");
            scan_dir_for_aftermath(&nv_corp, 10, &mut discovered);
        }
    }
    if let Ok(home) = std::env::var("USERPROFILE") {
        let home_path = PathBuf::from(home);
        scan_dir_for_aftermath(&home_path.join("tools"), 12, &mut discovered);
    }
    discovered.sort_by(|a, b| score_dll_path(b).cmp(&score_dll_path(a)));
    for p in discovered {
        push_file(p, &mut ordered);
    }

    // 6. PATH fallback
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            push_file(dir.join(AFTERMATH_DLL_NAME), &mut ordered);
        }
    }

    ordered
}

/// Return the best discovered `GFSDK_Aftermath_Lib.x64.dll` path (without loading it).
pub fn find_aftermath_dll(explicit: Option<&Path>) -> Option<PathBuf> {
    discover_aftermath_dlls(explicit).into_iter().next()
}

#[cfg(windows)]
fn load_symbol_opt<T>(module: windows::Win32::Foundation::HMODULE, name: &CStr) -> Option<T> {
    use windows::Win32::System::LibraryLoader::GetProcAddress;
    use windows::core::PCSTR;
    let p = unsafe { GetProcAddress(module, PCSTR(name.as_ptr().cast::<u8>())) }?;
    Some(unsafe { std::mem::transmute_copy::<unsafe extern "system" fn() -> isize, T>(&p) })
}

#[cfg(windows)]
fn load_symbol<T>(module: windows::Win32::Foundation::HMODULE, name: &CStr) -> Result<T> {
    load_symbol_opt(module, name)
        .ok_or_else(|| anyhow::anyhow!("missing Aftermath export {}", name.to_string_lossy()))
}

#[cfg(windows)]
fn try_load_single_dll(path: &Path) -> Result<AftermathApi> {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Foundation::FreeLibrary;
    use windows::Win32::System::LibraryLoader::{
        LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LoadLibraryExW,
    };
    use windows::core::PCWSTR;

    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    if !abs.is_file() {
        bail!("Aftermath DLL not found: {}", abs.display());
    }
    let wide: Vec<u16> = abs
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let module = unsafe {
        LoadLibraryExW(
            PCWSTR(wide.as_ptr()),
            None,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
        )
    }
    .map_err(|e| anyhow::anyhow!("LoadLibraryExW({}): {e}", abs.display()))?;

    let build = || -> Result<AftermathApi> {
        let api = AftermathApi {
            dll_path: abs.clone(),
            enable_gpu_crash_dumps: load_symbol(module, c"GFSDK_Aftermath_EnableGpuCrashDumps")?,
            disable_gpu_crash_dumps: load_symbol(module, c"GFSDK_Aftermath_DisableGpuCrashDumps")?,
            get_crash_dump_status: load_symbol(module, c"GFSDK_Aftermath_GetCrashDumpStatus")?,
            create_decoder: load_symbol(module, c"GFSDK_Aftermath_GpuCrashDump_CreateDecoder")?,
            destroy_decoder: load_symbol(module, c"GFSDK_Aftermath_GpuCrashDump_DestroyDecoder")?,
            get_base_info: load_symbol_opt(module, c"GFSDK_Aftermath_GpuCrashDump_GetBaseInfo"),
            get_device_info: load_symbol(module, c"GFSDK_Aftermath_GpuCrashDump_GetDeviceInfo")?,
            get_system_info: load_symbol_opt(module, c"GFSDK_Aftermath_GpuCrashDump_GetSystemInfo"),
            get_gpu_info_count: load_symbol_opt(
                module,
                c"GFSDK_Aftermath_GpuCrashDump_GetGpuInfoCount",
            ),
            get_gpu_info: load_symbol_opt(module, c"GFSDK_Aftermath_GpuCrashDump_GetGpuInfo"),
            get_page_fault_info: load_symbol(
                module,
                c"GFSDK_Aftermath_GpuCrashDump_GetPageFaultInfo",
            )?,
            get_page_fault_resource_info: load_symbol_opt(
                module,
                c"GFSDK_Aftermath_GpuCrashDump_GetPageFaultResourceInfo",
            ),
            get_active_shaders_info_count: load_symbol(
                module,
                c"GFSDK_Aftermath_GpuCrashDump_GetActiveShadersInfoCount",
            )?,
            get_active_shaders_info: load_symbol(
                module,
                c"GFSDK_Aftermath_GpuCrashDump_GetActiveShadersInfo",
            )?,
            get_event_markers_info_count: load_symbol_opt(
                module,
                c"GFSDK_Aftermath_GpuCrashDump_GetEventMarkersInfoCount",
            ),
            get_event_markers_info: load_symbol_opt(
                module,
                c"GFSDK_Aftermath_GpuCrashDump_GetEventMarkersInfo",
            ),
            generate_json: load_symbol(module, c"GFSDK_Aftermath_GpuCrashDump_GenerateJSON")?,
            get_json: load_symbol(module, c"GFSDK_Aftermath_GpuCrashDump_GetJSON")?,
            get_shader_debug_info_identifier: load_symbol(
                module,
                c"GFSDK_Aftermath_GetShaderDebugInfoIdentifier",
            )?,
            get_shader_hash_spirv: load_symbol(module, c"GFSDK_Aftermath_GetShaderHashSpirv")?,
            get_shader_hash_for_shader_info: load_symbol(
                module,
                c"GFSDK_Aftermath_GetShaderHashForShaderInfo",
            )?,
        };

        // Verify ABI compatibility with SDK 2026.3 (API v2.27 = 0x21B) using a tiny SPIR-V header
        // so older game/editor DLLs (v2.23, v2.26) are rejected cleanly and we try the next candidate.
        const PROBE_SPV: [u32; 5] = [0x0723_0203, 0x0001_0000, 0, 1, 0];
        let code = SpirvCode {
            p_data: PROBE_SPV.as_ptr().cast(),
            size: std::mem::size_of_val(&PROBE_SPV) as u32,
            _pad: 0,
        };
        let mut probe_hash = ShaderBinaryHash::default();
        let probe_res =
            unsafe { (api.get_shader_hash_spirv)(AFTERMATH_API_VERSION, &code, &mut probe_hash) };
        if probe_res == RESULT_FAIL_VERSION_MISMATCH {
            bail!(
                "Aftermath DLL {} version mismatch for API 0x{AFTERMATH_API_VERSION:x} (v2.27)",
                abs.display()
            );
        }
        Ok(api)
    };

    match build() {
        Ok(api) => Ok(api),
        Err(e) => {
            unsafe {
                let _ = FreeLibrary(module);
            }
            Err(e)
        }
    }
}

#[cfg(not(windows))]
fn try_load_single_dll(_path: &Path) -> Result<AftermathApi> {
    bail!("GFSDK_Aftermath_Lib.x64.dll loading is only supported on Windows")
}

fn load_or_init_api(explicit_dll: Option<&Path>) -> Result<&'static AftermathApi> {
    static LOAD_LOCK: Mutex<()> = Mutex::new(());
    if let Some(api) = LOADED_API.get() {
        return Ok(api);
    }
    let _guard = LOAD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(api) = LOADED_API.get() {
        return Ok(api);
    }
    let candidates = discover_aftermath_dlls(explicit_dll);
    if candidates.is_empty() {
        bail!(
            "GFSDK_Aftermath_Lib.x64.dll not found (pass --aftermath-dll, set OCCAM_FAULT_AFTERMATH_DLL, or install NVIDIA Nsight Aftermath SDK 2026.3)"
        );
    }
    let mut errors = Vec::new();
    for path in candidates {
        match try_load_single_dll(&path) {
            Ok(api) => return Ok(LOADED_API.get_or_init(|| api)),
            Err(e) => errors.push(format!("{}: {e:#}", path.display())),
        }
    }
    bail!(
        "failed to load any compatible GFSDK_Aftermath_Lib.x64.dll (API v2.27 / SDK 2026.3):\n  {}",
        errors.join("\n  ")
    )
}

fn loaded_api() -> Result<&'static AftermathApi> {
    LOADED_API
        .get()
        .ok_or_else(|| anyhow::anyhow!("Aftermath DLL has not been loaded"))
}

// ================================================================================================
// Public serializable diagnostic data types
// ================================================================================================

/// Callback resolving a 64-bit `vkCmdSetCheckpointNV` marker token into a concise string label.
pub type MarkerResolver = Arc<dyn Fn(u64) -> Option<String> + Send + Sync>;

/// Configuration passed to [`enable_vulkan_crash_dumps`] before `vkCreateDevice`.
pub struct AftermathCaptureConfig {
    /// Output directory for `aftermath/` (`crash_*.nv-gpudmp`, `nvdbg/`, `spv/`, `shader_index.jsonl`).
    pub out_dir: PathBuf,
    /// Optional explicit path to `GFSDK_Aftermath_Lib.x64.dll` (auto-discovered if `None`).
    pub dll_path: Option<PathBuf>,
    pub app_name: String,
    pub app_version: String,
    pub marker_resolver: Option<MarkerResolver>,
}

/// Initialization receipt returned by [`enable_vulkan_crash_dumps`].
#[derive(Debug, Clone)]
pub struct AftermathInitInfo {
    pub dll_path: PathBuf,
    pub aftermath_dir: PathBuf,
    pub already_enabled: bool,
}

/// Pure-Rust static SPIR-V metadata extracted from a matched `.spv` file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchedSpirvContext {
    pub spv_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub debug_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution_model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_size: Option<[u32; 3]>,
    pub spirv_version: String,
    pub word_count: usize,
    pub instruction_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_file: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub debug_symbols: Vec<String>,
    pub blake3: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xcl_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prog_hash: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AftermathBaseInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dump_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub graphics_api: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub driver_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adapter_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adapter_generation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adapter_luid: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub descriptions: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AftermathDeviceInfo {
    pub status_code: u32,
    pub status: String,
    pub adapter_reset: bool,
    pub engine_reset: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AftermathFaultResource {
    pub gpu_va: u64,
    pub gpu_va_hex: String,
    pub size: u64,
    pub width: u32,
    pub height: u32,
    pub depth: u32,
    pub mip_levels: u32,
    pub format: u32,
    pub api_resource_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub debug_name: Option<String>,
    pub was_destroyed: bool,
    pub residency: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AftermathPageFault {
    pub faulting_gpu_va: u64,
    pub faulting_gpu_va_hex: String,
    pub fault_type: String,
    pub access_type: String,
    pub engine: String,
    pub client: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pipeline_stage: Option<String>,
    pub resource_info_count: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<AftermathFaultResource>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AftermathShader {
    pub shader_hash: u64,
    pub shader_hash_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_hash: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_hash_hex: Option<String>,
    pub debug_info_uid: u64,
    pub debug_info_uid_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shader_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shader_size: Option<u64>,
    pub is_internal: bool,
    pub shader_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_spirv: Option<MatchedSpirvContext>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AftermathActiveWarp {
    pub gpu_pc_address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shader_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shader_hash_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_hash_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pc_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pc_offset_hex: Option<String>,
    pub warp_count: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shader_mapping: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_shader_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_entry: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AftermathFaultedWarp {
    pub fault_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fault_description: Option<String>,
    pub gpu_pc_address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shader_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shader_hash_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_hash_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pc_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pc_offset_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shader_mapping: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_shader_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_entry: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AftermathTpcPcEntry {
    pub gpu_pc_address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shader_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shader_hash_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pc_offset_hex: Option<String>,
    pub warp_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AftermathTpcWarpState {
    pub gpc_id: u32,
    pub tpc_id: u32,
    pub unique_pcs: u32,
    pub total_warps: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warps: Vec<AftermathTpcPcEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AftermathEventMarker {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_id: Option<u64>,
    pub context_status: String,
    pub context_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pipe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub marker_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub marker_raw_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AftermathFingerprint {
    pub hash: u64,
    pub hash_hex: String,
    pub quality: u32,
}

/// Complete native decoded representation of a `.nv-gpudmp` GPU crash dump.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AftermathDecodedDump {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dump_path: Option<String>,
    pub dump_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub json_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dll_path: Option<String>,
    pub base_info: AftermathBaseInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_info: Option<AftermathDeviceInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_fault: Option<AftermathPageFault>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_shaders: Vec<AftermathShader>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_warps: Vec<AftermathActiveWarp>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub faulted_warps: Vec<AftermathFaultedWarp>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gpc_tpc_warps: Vec<AftermathTpcWarpState>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub event_markers: Vec<AftermathEventMarker>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_checkpoint_marker: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<AftermathFingerprint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decode_error: Option<String>,
}

/// Summary embedded in `FaultReport` after `VK_ERROR_DEVICE_LOST` when Aftermath capture is active.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AftermathReportSection {
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dll_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_dir: Option<String>,
    pub status: String,
    pub waited_ms: u64,
    pub nvdbg_count: usize,
    pub registered_spirv_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dumps: Vec<AftermathDecodedDump>,
}

// ================================================================================================
// Global in-process capture state (used by occam-vk-layer)
// ================================================================================================

#[derive(Debug, Clone)]
struct RegisteredShaderEntry {
    aftermath_hash: u64,
    stage: String,
    entry: String,
    debug_name: Option<String>,
    blake3: String,
    word_count: usize,
}

#[derive(Default)]
struct CaptureState {
    enabled: bool,
    aftermath_dir: PathBuf,
    nvdbg_dir: PathBuf,
    spv_dir: PathBuf,
    app_name: String,
    app_version: String,
    marker_resolver: Option<MarkerResolver>,
    nvdbg_files: HashMap<[u64; 2], PathBuf>,
    shaders_by_hash: HashMap<u64, RegisteredShaderEntry>,
    handle_to_hash: HashMap<u64, u64>,
    spv_written: HashSet<u64>,
    dump_seq: u64,
    dumps: Vec<AftermathDecodedDump>,
}

struct GlobalCapture {
    state: Mutex<CaptureState>,
    dump_cv: Condvar,
}

static AFTERMATH_ACTIVE: AtomicBool = AtomicBool::new(false);

fn global_capture() -> &'static GlobalCapture {
    static GLOBAL: OnceLock<GlobalCapture> = OnceLock::new();
    GLOBAL.get_or_init(|| GlobalCapture {
        state: Mutex::new(CaptureState::default()),
        dump_cv: Condvar::new(),
    })
}

/// Zero-overhead atomic check whether native in-process Aftermath capture is active.
#[inline(always)]
pub fn is_active() -> bool {
    AFTERMATH_ACTIVE.load(Ordering::Acquire)
}

/// Enable NVIDIA Nsight Aftermath Vulkan GPU crash-dump capture in-process.
///
/// MUST be called **before** `vkCreateDevice`. Safe to call multiple times; subsequent calls
/// while enabled return `already_enabled = true`.
pub fn enable_vulkan_crash_dumps(cfg: AftermathCaptureConfig) -> Result<AftermathInitInfo> {
    let api = load_or_init_api(cfg.dll_path.as_deref())?;
    let aftermath_dir = cfg.out_dir.join("aftermath");
    let nvdbg_dir = aftermath_dir.join("nvdbg");
    let spv_dir = aftermath_dir.join("spv");
    fs::create_dir_all(&nvdbg_dir)
        .with_context(|| format!("create aftermath nvdbg dir {}", nvdbg_dir.display()))?;
    fs::create_dir_all(&spv_dir)
        .with_context(|| format!("create aftermath spv dir {}", spv_dir.display()))?;

    let mut st = global_capture()
        .state
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if st.enabled {
        if cfg.marker_resolver.is_some() {
            st.marker_resolver = cfg.marker_resolver;
        }
        return Ok(AftermathInitInfo {
            dll_path: api.dll_path.clone(),
            aftermath_dir: st.aftermath_dir.clone(),
            already_enabled: true,
        });
    }

    st.aftermath_dir = aftermath_dir.clone();
    st.nvdbg_dir = nvdbg_dir;
    st.spv_dir = spv_dir;
    st.app_name = cfg.app_name;
    st.app_version = cfg.app_version;
    st.marker_resolver = cfg.marker_resolver;
    st.nvdbg_files.clear();
    st.shaders_by_hash.clear();
    st.handle_to_hash.clear();
    st.spv_written.clear();
    st.dump_seq = 0;
    st.dumps.clear();
    drop(st);

    // Call GFSDK_Aftermath_EnableGpuCrashDumps outside our mutex so immediate callbacks cannot deadlock.
    let res = unsafe {
        (api.enable_gpu_crash_dumps)(
            AFTERMATH_API_VERSION,
            WATCHED_API_VULKAN,
            FEATURE_FLAGS_DEFAULT,
            gpu_crash_dump_cb,
            Some(shader_debug_info_cb),
            Some(description_cb),
            Some(resolve_marker_cb),
            global_capture() as *const GlobalCapture as *mut c_void,
        )
    };
    if !aftermath_succeeded(res) {
        if res == RESULT_FAIL_ALREADY_INITIALIZED {
            bail!(
                "GFSDK_Aftermath_EnableGpuCrashDumps returned FAIL_AlreadyInitialized (target process already enabled Aftermath)"
            );
        }
        bail!(
            "GFSDK_Aftermath_EnableGpuCrashDumps failed: {} ({res:#x}) [dll={}]",
            result_name(res),
            api.dll_path.display()
        );
    }

    let mut st = global_capture()
        .state
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    st.enabled = true;
    AFTERMATH_ACTIVE.store(true, Ordering::Release);
    Ok(AftermathInitInfo {
        dll_path: api.dll_path.clone(),
        aftermath_dir,
        already_enabled: false,
    })
}

/// Disable Aftermath GPU crash-dump collection (for clean shutdown).
pub fn disable_vulkan_crash_dumps() {
    let was_active = AFTERMATH_ACTIVE.swap(false, Ordering::AcqRel);
    if was_active {
        if let Ok(api) = loaded_api() {
            let _ = unsafe { (api.disable_gpu_crash_dumps)() };
        }
    }
    let mut st = global_capture()
        .state
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    st.enabled = false;
    st.marker_resolver = None;
}

/// Query current `GFSDK_Aftermath_GetCrashDumpStatus`.
pub fn crash_dump_status() -> CrashDumpStatus {
    if !is_active() {
        return CrashDumpStatus::NotStarted;
    }
    let Ok(api) = loaded_api() else {
        return CrashDumpStatus::Unknown;
    };
    let mut raw: u32 = CrashDumpStatus::Unknown as u32;
    let res = unsafe { (api.get_crash_dump_status)(&mut raw) };
    if aftermath_succeeded(res) {
        CrashDumpStatus::from_raw(raw)
    } else {
        CrashDumpStatus::Unknown
    }
}

/// Poll `GFSDK_Aftermath_GetCrashDumpStatus` after `VK_ERROR_DEVICE_LOST` until the driver finishes
/// collecting and invoking our crash-dump callback, fails, or `timeout` elapses.
pub fn wait_for_crash_dump(timeout: Duration) -> AftermathReportSection {
    if !is_active() {
        return AftermathReportSection {
            enabled: false,
            dll_path: None,
            output_dir: None,
            status: CrashDumpStatus::NotStarted.as_str().into(),
            waited_ms: 0,
            nvdbg_count: 0,
            registered_spirv_count: 0,
            dumps: Vec::new(),
        };
    }

    let start = Instant::now();
    let mut status = crash_dump_status();
    loop {
        let has_dump = {
            let st = global_capture()
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            !st.dumps.is_empty()
        };
        if status == CrashDumpStatus::Finished && has_dump {
            break;
        }
        if status == CrashDumpStatus::CollectingDataFailed {
            break;
        }
        if start.elapsed() >= timeout {
            break;
        }
        let remain = timeout.saturating_sub(start.elapsed());
        let step = remain.min(Duration::from_millis(50));
        let st = global_capture()
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _ = global_capture().dump_cv.wait_timeout(st, step);
        status = crash_dump_status();
    }

    let st = global_capture()
        .state
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    AftermathReportSection {
        enabled: true,
        dll_path: loaded_api().ok().map(|a| a.dll_path.display().to_string()),
        output_dir: Some(st.aftermath_dir.display().to_string()),
        status: status.as_str().into(),
        waited_ms: start.elapsed().as_millis() as u64,
        nvdbg_count: st.nvdbg_files.len(),
        registered_spirv_count: st.shaders_by_hash.len(),
        dumps: st.dumps.clone(),
    }
}

/// Compute Aftermath `GFSDK_Aftermath_ShaderBinaryHash` for raw SPIR-V bytes.
pub fn spirv_binary_hash(spirv_bytes: &[u8]) -> Option<u64> {
    if spirv_bytes.len() < 20 || (spirv_bytes.len() & 3) != 0 {
        return None;
    }
    let magic = u32::from_le_bytes(spirv_bytes[0..4].try_into().ok()?);
    if magic != 0x0723_0203 {
        return None;
    }
    let api = loaded_api().ok()?;
    let code = SpirvCode {
        p_data: spirv_bytes.as_ptr().cast(),
        size: u32::try_from(spirv_bytes.len()).ok()?,
        _pad: 0,
    };
    let mut out = ShaderBinaryHash::default();
    let res = unsafe { (api.get_shader_hash_spirv)(AFTERMATH_API_VERSION, &code, &mut out) };
    if aftermath_succeeded(res) {
        Some(out.hash)
    } else {
        None
    }
}

fn append_shader_index_line(index_path: &Path, entry: &RegisteredShaderEntry) {
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(index_path) {
        let rec = serde_json::json!({
            "aftermath_hash": format!("{:016x}", entry.aftermath_hash),
            "stage": entry.stage,
            "entry": entry.entry,
            "debug_name": entry.debug_name,
            "blake3": entry.blake3,
            "words": entry.word_count,
            "spv": format!("{:016x}.spv", entry.aftermath_hash),
        });
        if let Ok(line) = serde_json::to_string(&rec) {
            let _ = writeln!(f, "{line}");
        }
    }
}

/// Register a SPIR-V shader binary captured by `occam_vk_layer.dll` into Aftermath's shader hash
/// table (`<out_dir>/aftermath/spv/<hash>.spv` + `shader_index.jsonl`).
///
/// Zero-cost early return when Aftermath is inactive.
pub fn register_spirv(
    handle: u64,
    stage: &str,
    entry: &str,
    debug_name: Option<&str>,
    blake3: &str,
    spirv_bytes: &[u8],
) -> Option<u64> {
    if !is_active() || spirv_bytes.len() < 20 {
        return None;
    }
    let hash = spirv_binary_hash(spirv_bytes)?;
    let (spv_path, need_write_spv, index_path, index_entry) = {
        let mut st = global_capture()
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !st.enabled {
            return None;
        }
        let spv_path = st.spv_dir.join(format!("{hash:016x}.spv"));
        if handle != 0 {
            st.handle_to_hash.insert(handle, hash);
        }
        let is_new = !st.shaders_by_hash.contains_key(&hash);
        let rec = st.shaders_by_hash.entry(hash).or_insert_with(|| {
            RegisteredShaderEntry {
                aftermath_hash: hash,
                stage: stage.to_string(),
                entry: entry.to_string(),
                debug_name: debug_name.map(str::to_owned),
                blake3: blake3.to_string(),
                word_count: spirv_bytes.len() / 4,
            }
        });
        let mut updated = is_new;
        if rec.stage.is_empty() && !stage.is_empty() {
            rec.stage = stage.to_string();
            updated = true;
        }
        if rec.entry.is_empty() && !entry.is_empty() {
            rec.entry = entry.to_string();
            updated = true;
        }
        if rec.debug_name.is_none()
            && let Some(dn) = debug_name
            && !dn.is_empty()
        {
            rec.debug_name = Some(dn.to_string());
            updated = true;
        }
        let index_entry = updated.then(|| rec.clone());
        let need_write_spv = st.spv_written.insert(hash) && !spv_path.exists();
        let index_path = st.aftermath_dir.join("shader_index.jsonl");
        (spv_path, need_write_spv, index_path, index_entry)
    };

    if need_write_spv {
        let _ = fs::write(&spv_path, spirv_bytes);
    }
    if let Some(entry_rec) = index_entry {
        append_shader_index_line(&index_path, &entry_rec);
    }
    Some(hash)
}

/// Attach a `vkSetDebugUtilsObjectNameEXT` name to an already-registered shader handle.
pub fn update_shader_debug_name(handle: u64, debug_name: &str) {
    if !is_active() || handle == 0 || debug_name.is_empty() {
        return;
    }
    let to_append = {
        let mut st = global_capture()
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let index_path = st.aftermath_dir.join("shader_index.jsonl");
        if let Some(&hash) = st.handle_to_hash.get(&handle)
            && let Some(rec) = st.shaders_by_hash.get_mut(&hash)
            && rec.debug_name.as_deref() != Some(debug_name)
        {
            rec.debug_name = Some(debug_name.to_string());
            Some((index_path, rec.clone()))
        } else {
            None
        }
    };
    if let Some((index_path, rec)) = to_append {
        append_shader_index_line(&index_path, &rec);
    }
}

/// Enrich a `VkShaderModule` handle's stage & entry point once bound into a Vulkan pipeline.
pub fn update_shader_stage_entry(handle: u64, stage: &str, entry: &str) {
    if !is_active() || handle == 0 {
        return;
    }
    let to_append = {
        let mut st = global_capture()
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let index_path = st.aftermath_dir.join("shader_index.jsonl");
        if let Some(&hash) = st.handle_to_hash.get(&handle)
            && let Some(rec) = st.shaders_by_hash.get_mut(&hash)
        {
            let mut changed = false;
            if rec.stage.is_empty() && !stage.is_empty() {
                rec.stage = stage.to_string();
                changed = true;
            }
            if rec.entry.is_empty() && !entry.is_empty() {
                rec.entry = entry.to_string();
                changed = true;
            }
            changed.then(|| (index_path, rec.clone()))
        } else {
            None
        }
    };
    if let Some((index_path, rec)) = to_append {
        append_shader_index_line(&index_path, &rec);
    }
}

// ================================================================================================
// C FFI callbacks invoked by NVIDIA's Aftermath runtime threads
// ================================================================================================

unsafe extern "C" fn description_cb(add_value: AddDescriptionFn, _p_user_data: *mut c_void) {
    let _ = std::panic::catch_unwind(|| {
        let (app, ver) = {
            let st = global_capture()
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            (st.app_name.clone(), st.app_version.clone())
        };
        if let Ok(c_app) = CString::new(app) {
            unsafe { add_value(DESC_KEY_APP_NAME, c_app.as_ptr()) };
        }
        if let Ok(c_ver) = CString::new(ver) {
            unsafe { add_value(DESC_KEY_APP_VERSION, c_ver.as_ptr()) };
        }
        let note = c"occam-vk-layer native Aftermath Vulkan crash capture";
        unsafe { add_value(DESC_KEY_USER_BASE, note.as_ptr()) };
    });
}

unsafe extern "C" fn resolve_marker_cb(
    p_marker_data: *const c_void,
    _marker_data_size: u32,
    _p_user_data: *mut c_void,
    resolve_marker: ResolveMarkerFn,
) {
    let _ = std::panic::catch_unwind(|| {
        let marker_id = p_marker_data as usize as u64;
        if marker_id == 0 {
            return;
        }
        let resolver = {
            let st = global_capture()
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            st.marker_resolver.clone()
        };
        let label = resolver
            .and_then(|res| res(marker_id))
            .or_else(|| {
                decode_checkpoint_marker(marker_id).map(|(op_id, is_leave)| {
                    format!("op#{op_id}({})", if is_leave { "leave" } else { "enter" })
                })
            });
        let Some(mut label) = label else {
            return;
        };
        // Driver truncates marker payloads to 1024 bytes; keep clean UTF-8 + NUL terminator.
        if label.len() > 1020 {
            let mut end = 1020;
            while end > 0 && !label.is_char_boundary(end) {
                end -= 1;
            }
            label.truncate(end);
        }
        label.push('\0');
        unsafe { resolve_marker(label.as_ptr().cast(), label.len() as u32) };
    });
}

unsafe extern "C" fn shader_debug_info_cb(
    p_info: *const c_void,
    info_size: u32,
    _p_user_data: *mut c_void,
) {
    let _ = std::panic::catch_unwind(|| {
        if p_info.is_null() || info_size == 0 {
            return;
        }
        let Ok(api) = loaded_api() else {
            return;
        };
        let mut id = ShaderDebugInfoIdentifier::default();
        let res = unsafe {
            (api.get_shader_debug_info_identifier)(
                AFTERMATH_API_VERSION,
                p_info,
                info_size,
                &mut id,
            )
        };
        if !aftermath_succeeded(res) {
            return;
        }
        let bytes = unsafe { std::slice::from_raw_parts(p_info as *const u8, info_size as usize) };
        let path_to_write = {
            let mut st = global_capture()
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if !st.enabled || st.nvdbg_files.contains_key(&id.id) {
                None
            } else {
                let p = st
                    .nvdbg_dir
                    .join(format!("{:016x}-{:016x}.nvdbg", id.id[0], id.id[1]));
                st.nvdbg_files.insert(id.id, p.clone());
                Some(p)
            }
        };
        if let Some(p) = path_to_write
            && !p.exists()
        {
            let _ = fs::write(&p, bytes);
        }
    });
}

unsafe extern "C" fn gpu_crash_dump_cb(
    p_dump: *const c_void,
    dump_size: u32,
    _p_user_data: *mut c_void,
) {
    let _ = std::panic::catch_unwind(|| {
        if p_dump.is_null() || dump_size == 0 {
            return;
        }
        let dump_bytes =
            unsafe { std::slice::from_raw_parts(p_dump as *const u8, dump_size as usize) };
        let (seq, aftermath_dir, spv_dir, nvdbg_dir) = {
            let mut st = global_capture()
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            st.dump_seq += 1;
            (
                st.dump_seq,
                st.aftermath_dir.clone(),
                st.spv_dir.clone(),
                st.nvdbg_dir.clone(),
            )
        };
        let pid = std::process::id();
        let base_name = format!("crash_{seq:02}_pid{pid}");
        let dump_path = aftermath_dir.join(format!("{base_name}.nv-gpudmp"));
        let _ = fs::write(&dump_path, dump_bytes);

        let json_out_path = aftermath_dir.join(format!("{base_name}.nv-gpudmp.json"));
        let decoded = decode_crash_dump_bytes_internal(
            dump_bytes,
            Some(&dump_path),
            Some(&spv_dir),
            Some(&nvdbg_dir),
            Some(&aftermath_dir),
            None,
            Some(&json_out_path),
        )
        .unwrap_or_else(|e| AftermathDecodedDump {
            dump_path: Some(dump_path.display().to_string()),
            dump_bytes: dump_bytes.len(),
            json_path: None,
            dll_path: loaded_api().ok().map(|a| a.dll_path.display().to_string()),
            base_info: AftermathBaseInfo::default(),
            device_info: None,
            page_fault: None,
            active_shaders: Vec::new(),
            active_warps: Vec::new(),
            faulted_warps: Vec::new(),
            gpc_tpc_warps: Vec::new(),
            event_markers: Vec::new(),
            last_checkpoint_marker: None,
            fingerprint: None,
            decode_error: Some(format!("{e:#}")),
        });

        let mut st = global_capture()
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        st.dumps.push(decoded);
        global_capture().dump_cv.notify_all();
    });
}

// ================================================================================================
// Standalone & in-process native decoder (`occam fault decode <dump.nv-gpudmp>`)
// ================================================================================================

#[derive(Debug, Clone, Default)]
struct IndexMetadata {
    debug_name: Option<String>,
    stage: Option<String>,
    entry: Option<String>,
    xcl_hash: Option<String>,
    prog_hash: Option<String>,
    spv_rel: Option<String>,
}

struct DecodeLookupContext {
    nvdbg_dirs: Vec<PathBuf>,
    spv_by_hash: HashMap<u64, PathBuf>,
    index_meta: HashMap<u64, IndexMetadata>,
}

impl DecodeLookupContext {
    fn build(
        api: &AftermathApi,
        dump_path: Option<&Path>,
        spirv_dir: Option<&Path>,
        nvdbg_dir: Option<&Path>,
        index_dir: Option<&Path>,
    ) -> Self {
        let mut nvdbg_dirs = Vec::new();
        let mut spv_dirs = Vec::new();
        let mut index_files = Vec::new();

        let push_dir_if = |p: PathBuf, list: &mut Vec<PathBuf>| {
            if p.is_dir() && !list.contains(&p) {
                list.push(p);
            }
        };
        let mut push_index_if = |p: PathBuf| {
            let f = p.join("shader_index.jsonl");
            if f.is_file() && !index_files.contains(&f) {
                index_files.push(f);
            }
        };

        if let Some(d) = nvdbg_dir {
            push_dir_if(d.to_path_buf(), &mut nvdbg_dirs);
        }
        if let Some(d) = spirv_dir {
            push_dir_if(d.to_path_buf(), &mut spv_dirs);
            push_dir_if(d.join("spv"), &mut spv_dirs);
            push_dir_if(d.join("shaders"), &mut spv_dirs);
            push_dir_if(d.join("nvdbg"), &mut nvdbg_dirs);
            push_index_if(d.to_path_buf());
            if let Some(parent) = d.parent() {
                push_dir_if(parent.join("nvdbg"), &mut nvdbg_dirs);
                push_index_if(parent.to_path_buf());
            }
        }
        if let Some(d) = index_dir {
            push_dir_if(d.join("nvdbg"), &mut nvdbg_dirs);
            push_dir_if(d.join("spv"), &mut spv_dirs);
            push_index_if(d.to_path_buf());
        }
        if let Some(dp) = dump_path
            && let Some(parent) = dp.parent()
        {
            push_dir_if(parent.join("nvdbg"), &mut nvdbg_dirs);
            push_dir_if(parent.join("spv"), &mut spv_dirs);
            push_index_if(parent.to_path_buf());
            if let Some(grand) = parent.parent() {
                push_dir_if(grand.join("shaders"), &mut spv_dirs);
            }
        }

        let mut index_meta: HashMap<u64, IndexMetadata> = HashMap::new();
        let mut spv_by_hash: HashMap<u64, PathBuf> = HashMap::new();

        // 1. Parse any shader_index.jsonl files (supporting both occam and xcl-vk index lines).
        for idx_file in &index_files {
            if let Ok(text) = fs::read_to_string(idx_file) {
                let base_dir = idx_file.parent().unwrap_or_else(|| Path::new("."));
                for line in text.lines() {
                    let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
                        continue;
                    };
                    let Some(hash_str) = val.get("aftermath_hash").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    let Ok(hash) = u64::from_str_radix(hash_str.trim_start_matches("0x"), 16) else {
                        continue;
                    };
                    let entry = index_meta.entry(hash).or_default();
                    let label = val
                        .get("debug_name")
                        .or_else(|| val.get("label"))
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty());
                    if let Some(l) = label {
                        entry.debug_name = Some(l.to_string());
                    }
                    if let Some(st) = val
                        .get("stage")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                    {
                        entry.stage = Some(st.to_string());
                    }
                    if let Some(en) = val
                        .get("entry")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                    {
                        entry.entry = Some(en.to_string());
                    }
                    if let Some(xh) = val
                        .get("xcl_hash")
                        .and_then(|v| v.as_str())
                        .filter(|s| *s != "0000000000000000" && !s.is_empty())
                    {
                        entry.xcl_hash = Some(xh.to_string());
                    }
                    if let Some(ph) = val
                        .get("prog_hash")
                        .and_then(|v| v.as_str())
                        .filter(|s| *s != "0000000000000000" && !s.is_empty())
                    {
                        entry.prog_hash = Some(ph.to_string());
                    }
                    if let Some(spv_rel) = val.get("spv").and_then(|v| v.as_str()) {
                        entry.spv_rel = Some(spv_rel.to_string());
                        let cand1 = base_dir.join("spv").join(spv_rel);
                        let cand2 = base_dir.join(spv_rel);
                        if cand1.is_file() {
                            spv_by_hash.entry(hash).or_insert(cand1);
                        } else if cand2.is_file() {
                            spv_by_hash.entry(hash).or_insert(cand2);
                        }
                    }
                }
            }
        }

        // 2. Scan all SPIR-V directories: fast-path 16-hex-char filenames, and hash arbitrary .spv files.
        for dir in &spv_dirs {
            let Ok(entries) = fs::read_dir(dir) else {
                continue;
            };
            for ent in entries.flatten() {
                let p = ent.path();
                if !p.is_file() {
                    continue;
                }
                let is_spv = p
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("spv"));
                if !is_spv {
                    continue;
                }
                if let Some(stem) = p.file_stem().and_then(|s| s.to_str())
                    && stem.len() == 16
                    && let Ok(h) = u64::from_str_radix(stem, 16)
                {
                    spv_by_hash.entry(h).or_insert_with(|| p.clone());
                    continue;
                }
                if let Ok(bytes) = fs::read(&p)
                    && bytes.len() >= 20
                    && (bytes.len() & 3) == 0
                    && bytes[0..4] == 0x0723_0203u32.to_le_bytes()
                    && let Ok(sz) = u32::try_from(bytes.len())
                {
                    let code = SpirvCode {
                        p_data: bytes.as_ptr().cast(),
                        size: sz,
                        _pad: 0,
                    };
                    let mut out_hash = ShaderBinaryHash::default();
                    let r = unsafe {
                        (api.get_shader_hash_spirv)(AFTERMATH_API_VERSION, &code, &mut out_hash)
                    };
                    if aftermath_succeeded(r) {
                        spv_by_hash.entry(out_hash.hash).or_insert(p);
                    }
                }
            }
        }

        Self {
            nvdbg_dirs,
            spv_by_hash,
            index_meta,
        }
    }

    fn find_nvdbg(&self, id: [u64; 2]) -> Option<PathBuf> {
        let name = format!("{:016x}-{:016x}.nvdbg", id[0], id[1]);
        for dir in &self.nvdbg_dirs {
            let cand = dir.join(&name);
            if cand.is_file() {
                return Some(cand);
            }
        }
        None
    }

    fn find_spv(&self, hash: u64) -> Option<PathBuf> {
        self.spv_by_hash.get(&hash).cloned()
    }
}

unsafe extern "C" fn decode_shader_debug_info_lookup_cb(
    p_id: *const ShaderDebugInfoIdentifier,
    set_data: SetDataFn,
    p_user_data: *mut c_void,
) {
    let _ = std::panic::catch_unwind(|| {
        if p_id.is_null() || p_user_data.is_null() {
            return;
        }
        let ctx = unsafe { &*(p_user_data as *const DecodeLookupContext) };
        let id = unsafe { *p_id };
        if let Some(p) = ctx.find_nvdbg(id.id)
            && let Ok(buf) = fs::read(&p)
            && let Ok(sz) = u32::try_from(buf.len())
        {
            unsafe { set_data(buf.as_ptr().cast(), sz) };
        }
    });
}

unsafe extern "C" fn decode_shader_lookup_cb(
    p_hash: *const ShaderBinaryHash,
    set_data: SetDataFn,
    p_user_data: *mut c_void,
) {
    let _ = std::panic::catch_unwind(|| {
        if p_hash.is_null() || p_user_data.is_null() {
            return;
        }
        let ctx = unsafe { &*(p_user_data as *const DecodeLookupContext) };
        let h = unsafe { (*p_hash).hash };
        if let Some(p) = ctx.find_spv(h)
            && let Ok(buf) = fs::read(&p)
            && let Ok(sz) = u32::try_from(buf.len())
        {
            unsafe { set_data(buf.as_ptr().cast(), sz) };
        }
    });
}

/// Magic bytes at offset 0 of a raw NVIDIA `.nv-gpudmp` crash dump.
const NV_GPUDMP_MAGIC: [u8; 4] = [0xCD, 0xF6, 0xDF, 0x6C];

/// If `bytes` is a `VK_EXT_device_fault` vendor binary (`VkDeviceFaultVendorBinaryHeaderVersionOneEXT`,
/// 56-byte header) wrapping an NVIDIA `.nv-gpudmp` payload, strip the Vulkan header and return the
/// embedded `.nv-gpudmp` slice. Returns `None` if `bytes` is already raw `.nv-gpudmp` or another format.
pub fn strip_vk_vendor_fault_header(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.len() < 60 || bytes[..4] == NV_GPUDMP_MAGIC {
        return None;
    }
    let header_size = u32::from_le_bytes(bytes[0..4].try_into().ok()?) as usize;
    let header_version = u32::from_le_bytes(bytes[4..8].try_into().ok()?);
    if header_version == 1
        && header_size >= 56
        && bytes.len() >= header_size + NV_GPUDMP_MAGIC.len()
        && bytes[header_size..header_size + 4] == NV_GPUDMP_MAGIC
    {
        Some(&bytes[header_size..])
    } else {
        None
    }
}

/// Resolve a `.nv-gpudmp` (or NVIDIA `VK_EXT_device_fault` `vendor_fault.bin`) path from either
/// a direct file or a directory containing one (checking `<dir>`, `<dir>/aftermath/`, and
/// `<dir>/vendor_fault.bin`).
pub fn resolve_dump_file(path: &Path) -> Result<PathBuf> {
    if path.is_file() {
        return Ok(path.to_path_buf());
    }
    if path.is_dir() {
        let mut found = find_dump_files_in_dir(path);
        if found.is_empty() {
            found = find_dump_files_in_dir(&path.join("aftermath"));
        }
        if let Some(first) = found.into_iter().next() {
            return Ok(first);
        }
        let vendor_bin = path.join("vendor_fault.bin");
        if vendor_bin.is_file()
            && let Ok(head) = fs::read(&vendor_bin)
            && strip_vk_vendor_fault_header(&head).is_some()
        {
            return Ok(vendor_bin);
        }
        bail!("no .nv-gpudmp or decodable vendor_fault.bin found in {}", path.display());
    }
    bail!("GPU crash dump path not found: {}", path.display())
}

/// Find all `.nv-gpudmp` files in a directory, sorted by filename.
pub fn find_dump_files_in_dir(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("nv-gpudmp"))
        })
        .collect();
    files.sort();
    files
}

/// Natively decode a `.nv-gpudmp` file using in-process `GFSDK_Aftermath_Lib.x64.dll` FFI and
/// pure-Rust SPIR-V context inspection.
pub fn decode_crash_dump_file(
    dump_path: &Path,
    spirv_dir: Option<&Path>,
    dll_path: Option<&Path>,
) -> Result<AftermathDecodedDump> {
    let resolved = resolve_dump_file(dump_path)?;
    let bytes =
        fs::read(&resolved).with_context(|| format!("read GPU crash dump {}", resolved.display()))?;
    decode_crash_dump_bytes_internal(
        &bytes,
        Some(&resolved),
        spirv_dir,
        None,
        None,
        dll_path,
        None,
    )
}

/// Natively decode raw `.nv-gpudmp` bytes in-process.
pub fn decode_crash_dump_bytes(
    dump_bytes: &[u8],
    spirv_dir: Option<&Path>,
    dll_path: Option<&Path>,
) -> Result<AftermathDecodedDump> {
    decode_crash_dump_bytes_internal(dump_bytes, None, spirv_dir, None, None, dll_path, None)
}

fn decode_crash_dump_bytes_internal(
    dump_bytes: &[u8],
    dump_path: Option<&Path>,
    spirv_dir: Option<&Path>,
    nvdbg_dir: Option<&Path>,
    index_dir: Option<&Path>,
    dll_path: Option<&Path>,
    write_raw_json_to: Option<&Path>,
) -> Result<AftermathDecodedDump> {
    let dump_bytes = strip_vk_vendor_fault_header(dump_bytes).unwrap_or(dump_bytes);
    let api = load_or_init_api(dll_path)?;
    let dump_u32 = u32::try_from(dump_bytes.len()).context("crash dump exceeds 4 GiB")?;
    let mut decoder: DecoderHandle = std::ptr::null_mut();
    let r = unsafe {
        (api.create_decoder)(
            AFTERMATH_API_VERSION,
            dump_bytes.as_ptr().cast(),
            dump_u32,
            &mut decoder,
        )
    };
    if !aftermath_succeeded(r) || decoder.is_null() {
        bail!(
            "GFSDK_Aftermath_GpuCrashDump_CreateDecoder failed: {} ({r:#x})",
            result_name(r)
        );
    }

    struct DecoderGuard<'a>(&'a AftermathApi, DecoderHandle);
    impl Drop for DecoderGuard<'_> {
        fn drop(&mut self) {
            unsafe {
                let _ = (self.0.destroy_decoder)(self.1);
            }
        }
    }
    let _guard = DecoderGuard(api, decoder);

    let lookup_ctx = DecodeLookupContext::build(api, dump_path, spirv_dir, nvdbg_dir, index_dir);

    let mut out = AftermathDecodedDump {
        dump_path: dump_path.map(|p| p.display().to_string()),
        dump_bytes: dump_bytes.len(),
        json_path: None,
        dll_path: Some(api.dll_path.display().to_string()),
        base_info: AftermathBaseInfo::default(),
        device_info: None,
        page_fault: None,
        active_shaders: Vec::new(),
        active_warps: Vec::new(),
        faulted_warps: Vec::new(),
        gpc_tpc_warps: Vec::new(),
        event_markers: Vec::new(),
        last_checkpoint_marker: None,
        fingerprint: None,
        decode_error: None,
    };

    // 1. Base / System / GPU info from C API
    if let Some(get_base) = api.get_base_info {
        let mut bi = RawBaseInfo::default();
        if unsafe { get_base(decoder, &mut bi) } == RESULT_SUCCESS {
            let app = cbuf_to_string(&bi.application_name);
            if !app.is_empty() {
                out.base_info.application_name = Some(app);
            }
            let date = cbuf_to_string(&bi.creation_date);
            if !date.is_empty() {
                out.base_info.dump_date = Some(date);
            }
            out.base_info.pid = Some(bi.pid);
            out.base_info.graphics_api = Some(graphics_api_name(bi.graphics_api).to_string());
        }
    }
    if let Some(get_sys) = api.get_system_info {
        let mut si = RawSystemInfo::default();
        if unsafe { get_sys(decoder, &mut si) } == RESULT_SUCCESS {
            let os = cbuf_to_string(&si.os_version);
            if !os.is_empty() {
                out.base_info.os_version = Some(os);
            }
            if si.driver_major != 0 || si.driver_minor != 0 {
                out.base_info.driver_version =
                    Some(format!("{}.{:02}", si.driver_major, si.driver_minor));
            }
        }
    }
    if let (Some(get_cnt), Some(get_gpu)) = (api.get_gpu_info_count, api.get_gpu_info) {
        let mut cnt = 0u32;
        if unsafe { get_cnt(decoder, &mut cnt) } == RESULT_SUCCESS && cnt > 0 {
            let mut gpus = vec![RawGpuInfo::default(); cnt as usize];
            if unsafe { get_gpu(decoder, cnt, gpus.as_mut_ptr()) } == RESULT_SUCCESS {
                if let Some(g) = gpus.first() {
                    let name = cbuf_to_string(&g.adapter_name);
                    if !name.is_empty() {
                        out.base_info.adapter_name = Some(name);
                    }
                    let generation = cbuf_to_string(&g.generation_name);
                    if !generation.is_empty() {
                        out.base_info.adapter_generation = Some(generation);
                    }
                    out.base_info.adapter_luid = Some(g.adapter_luid);
                }
            }
        }
    }

    // 2. Device status from C API
    let mut dev = RawDeviceInfo::default();
    if unsafe { (api.get_device_info)(decoder, &mut dev) } == RESULT_SUCCESS {
        out.device_info = Some(AftermathDeviceInfo {
            status_code: dev.status,
            status: device_status_name(dev.status).to_string(),
            adapter_reset: (dev.adapter_reset & 0xFF) != 0,
            engine_reset: (dev.engine_reset & 0xFF) != 0,
        });
    }

    // 3. Page fault + associated resources from C API
    let mut pf = RawPageFaultInfo::default();
    if unsafe { (api.get_page_fault_info)(decoder, &mut pf) } == RESULT_SUCCESS {
        let mut resources = Vec::new();
        if pf.resource_info_count > 0
            && let Some(get_res) = api.get_page_fault_resource_info
        {
            let mut raw_res = vec![RawResourceInfo::default(); pf.resource_info_count as usize];
            if unsafe { get_res(decoder, pf.resource_info_count, raw_res.as_mut_ptr()) }
                == RESULT_SUCCESS
            {
                for rr in raw_res {
                    let dn = cbuf_to_string(&rr.debug_name);
                    resources.push(AftermathFaultResource {
                        gpu_va: rr.gpu_va,
                        gpu_va_hex: format!("0x{:x}", rr.gpu_va),
                        size: rr.size,
                        width: rr.width,
                        height: rr.height,
                        depth: rr.depth,
                        mip_levels: rr.mip_levels,
                        format: rr.format,
                        api_resource_hex: format!("0x{:x}", rr.api_resource),
                        debug_name: (!dn.is_empty()).then_some(dn),
                        was_destroyed: (rr.was_destroyed & 0xFF) != 0,
                        residency: resource_residency_name(rr.residency).to_string(),
                    });
                }
            }
        }
        out.page_fault = Some(AftermathPageFault {
            faulting_gpu_va: pf.faulting_gpu_va,
            faulting_gpu_va_hex: format!("0x{:x}", pf.faulting_gpu_va),
            fault_type: fault_type_name(pf.fault_type).to_string(),
            access_type: access_type_name(pf.access_type).to_string(),
            engine: engine_name(pf.engine).to_string(),
            client: client_name(pf.client).to_string(),
            pipeline_stage: None,
            resource_info_count: pf.resource_info_count,
            resources,
        });
    }

    // 4. Active shaders from C API + match against --spirv-dir / captured spv/
    let mut shader_count = 0u32;
    if unsafe { (api.get_active_shaders_info_count)(decoder, &mut shader_count) } == RESULT_SUCCESS
        && shader_count > 0
    {
        let mut raw_shaders = vec![RawShaderInfo::default(); shader_count as usize];
        if unsafe { (api.get_active_shaders_info)(decoder, shader_count, raw_shaders.as_mut_ptr()) }
            == RESULT_SUCCESS
        {
            for s in raw_shaders {
                let mut bin_hash = ShaderBinaryHash::default();
                let bh = if unsafe {
                    (api.get_shader_hash_for_shader_info)(decoder, &s, &mut bin_hash)
                } == RESULT_SUCCESS
                {
                    Some(bin_hash.hash)
                } else {
                    None
                };
                let matched_spirv = bh
                    .and_then(|h| match_spirv_from_ctx(&lookup_ctx, h))
                    .or_else(|| match_spirv_from_ctx(&lookup_ctx, s.shader_hash));
                out.active_shaders.push(AftermathShader {
                    shader_hash: s.shader_hash,
                    shader_hash_hex: format!("0x{:016x}", s.shader_hash),
                    binary_hash: bh,
                    binary_hash_hex: bh.map(|h| format!("0x{h:016x}")),
                    debug_info_uid: s.shader_debug_info_uid,
                    debug_info_uid_hex: format!("0x{:016x}", s.shader_debug_info_uid),
                    shader_name: None,
                    shader_size: None,
                    is_internal: (s.is_internal & 0xFF) != 0,
                    shader_type: shader_type_name(s.shader_type).to_string(),
                    matched_spirv,
                });
            }
        }
    }

    // 5. Event / checkpoint markers from C API
    if let (Some(get_cnt), Some(get_mk)) =
        (api.get_event_markers_info_count, api.get_event_markers_info)
    {
        let mut mk_count = 0u32;
        if unsafe { get_cnt(decoder, &mut mk_count) } == RESULT_SUCCESS && mk_count > 0 {
            let mut raw_markers = vec![RawEventMarkerInfo::default(); mk_count as usize];
            if unsafe { get_mk(decoder, mk_count, raw_markers.as_mut_ptr()) } == RESULT_SUCCESS {
                for m in raw_markers {
                    let (marker_text, marker_raw_hex) = decode_raw_marker(&m);
                    out.event_markers.push(AftermathEventMarker {
                        context_id: Some(m.context_id),
                        context_status: context_status_name(m.context_status).to_string(),
                        context_type: context_type_name(m.context_type).to_string(),
                        pipe: None,
                        marker_text,
                        marker_raw_hex,
                    });
                }
            }
        }
    }

    // 6. Full in-process JSON decoding (active warps, faulted warps, GPC/TPC states, shader names,
    //    shader source/SPIR-V mappings, event markers, descriptions, fingerprint)
    let mut json_size = 0u32;
    let gr = unsafe {
        (api.generate_json)(
            decoder,
            DECODER_FLAGS_ALL_INFO,
            FORMATTER_FLAGS_UTF8,
            Some(decode_shader_debug_info_lookup_cb),
            Some(decode_shader_lookup_cb),
            None,
            &lookup_ctx as *const DecodeLookupContext as *mut c_void,
            &mut json_size,
        )
    };
    if aftermath_succeeded(gr) && json_size > 0 {
        let mut buf = vec![0u8; json_size as usize];
        let rr = unsafe { (api.get_json)(decoder, json_size, buf.as_mut_ptr() as *mut c_char) };
        if aftermath_succeeded(rr) {
            if buf.last() == Some(&0) {
                buf.pop();
            }
            if let Some(jp) = write_raw_json_to {
                if fs::write(jp, &buf).is_ok() {
                    out.json_path = Some(jp.display().to_string());
                }
            }
            if let Ok(sdk_json) = serde_json::from_slice::<serde_json::Value>(&buf) {
                merge_sdk_json_into_decoded(&sdk_json, &lookup_ctx, &mut out);
            }
        } else {
            out.decode_error = Some(format!("GetJSON failed: {}", result_name(rr)));
        }
    } else if !aftermath_succeeded(gr) {
        out.decode_error = Some(format!("GenerateJSON failed: {}", result_name(gr)));
    }

    // Summarize last checkpoint marker cleanly.
    out.last_checkpoint_marker = summarize_last_checkpoint_marker(&out.event_markers);

    Ok(out)
}

fn decode_raw_marker(m: &RawEventMarkerInfo) -> (Option<String>, Option<String>) {
    // ownership == 1 means decoder owns the copied payload bytes; ownership == 0 means raw token pointer.
    if m.marker_data_ownership == 1 && !m.marker_data.is_null() && m.marker_data_size > 0 {
        let bytes = unsafe {
            std::slice::from_raw_parts(m.marker_data as *const u8, m.marker_data_size as usize)
        };
        let trimmed = bytes
            .iter()
            .position(|&b| b == 0)
            .map_or(bytes, |nul| &bytes[..nul]);
        if let Ok(text) = std::str::from_utf8(trimmed)
            && !text.is_empty()
            && text
                .chars()
                .all(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'))
        {
            return (Some(text.to_string()), None);
        }
        if bytes.len() == 8 {
            let v = u64::from_le_bytes(bytes.try_into().unwrap());
            let decoded = decode_checkpoint_marker(v).map(|(op_id, is_leave)| {
                format!("op#{op_id}({})", if is_leave { "leave" } else { "enter" })
            });
            return (decoded, Some(format!("0x{v:x}")));
        }
        return (None, Some(format!("{}B", bytes.len())));
    }
    let raw_ptr = m.marker_data as usize as u64;
    if raw_ptr == 0 {
        return (None, None);
    }
    let decoded = decode_checkpoint_marker(raw_ptr).map(|(op_id, is_leave)| {
        format!("op#{op_id}({})", if is_leave { "leave" } else { "enter" })
    });
    (decoded, Some(format!("0x{raw_ptr:x}")))
}

/// Parse `"compute_01 @ 0x00000280"` into `(Some("compute_01"), Some(0x280))`.
pub fn parse_gpu_pc_address(pc_str: &str) -> (Option<String>, Option<u64>) {
    if let Some((left, right)) = pc_str.split_once('@') {
        let shader = left.trim();
        let off_str = right.trim();
        let off = off_str
            .strip_prefix("0x")
            .or_else(|| off_str.strip_prefix("0X"))
            .and_then(|h| u64::from_str_radix(h, 16).ok())
            .or_else(|| off_str.parse::<u64>().ok());
        let name = (!shader.is_empty()).then(|| shader.to_string());
        return (name, off);
    }
    let trimmed = pc_str.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        && let Ok(off) = u64::from_str_radix(hex, 16)
    {
        return (None, Some(off));
    }
    (None, None)
}

/// Merge the structured JSON sections emitted by `GFSDK_Aftermath_GpuCrashDump_GenerateJSON` into
/// `AftermathDecodedDump` (handling single-object and array encodings cleanly).
fn merge_sdk_json_into_decoded(
    root: &serde_json::Value,
    lookup_ctx: &DecodeLookupContext,
    out: &mut AftermathDecodedDump,
) {
    let items: Vec<&serde_json::Value> = match root.as_array() {
        Some(arr) => arr.iter().collect(),
        None => vec![root],
    };

    // Map Aftermath shader name (e.g. "compute_01") -> (shader_hash, binary_hash, matched_label, matched_entry)
    let mut name_to_shader_idx: HashMap<String, usize> = HashMap::new();

    // Pass 1: Base info, Driver, OS, GPU, Device, Page fault, Shader infos, Descriptions, Fingerprint
    for item in &items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        for (k, v) in obj {
            match k.as_str() {
                "Base info" => {
                    if let Some(m) = v.as_object() {
                        if out.base_info.application_name.is_none() {
                            out.base_info.application_name = m
                                .get("Application name")
                                .and_then(|x| x.as_str())
                                .map(str::to_owned);
                        }
                        if out.base_info.dump_date.is_none() {
                            out.base_info.dump_date =
                                m.get("Dump date").and_then(|x| x.as_str()).map(str::to_owned);
                        }
                        if out.base_info.graphics_api.is_none() {
                            out.base_info.graphics_api = m
                                .get("Graphics API")
                                .and_then(|x| x.as_str())
                                .map(str::to_owned);
                        }
                        if out.base_info.pid.is_none() {
                            out.base_info.pid =
                                m.get("PID").and_then(|x| x.as_u64()).map(|n| n as u32);
                        }
                    }
                }
                "Display driver info" => {
                    if out.base_info.driver_version.is_none() {
                        out.base_info.driver_version =
                            v.get("Version").and_then(|x| x.as_str()).map(str::to_owned);
                    }
                }
                "GPU info" => {
                    if let Some(m) = v.as_object() {
                        if out.base_info.adapter_name.is_none() {
                            out.base_info.adapter_name = m
                                .get("Adapter name")
                                .and_then(|x| x.as_str())
                                .map(str::to_owned);
                        }
                        if out.base_info.adapter_luid.is_none() {
                            out.base_info.adapter_luid =
                                m.get("Adapter LUID").and_then(|x| x.as_u64());
                        }
                    }
                }
                "Device info" => {
                    if out.device_info.is_none()
                        && let Some(m) = v.as_object()
                    {
                        let status = m
                            .get("Device state")
                            .and_then(|x| x.as_str())
                            .unwrap_or("Unknown")
                            .to_string();
                        out.device_info = Some(AftermathDeviceInfo {
                            status_code: 0,
                            status,
                            adapter_reset: m
                                .get("Adapter reset occurred")
                                .and_then(|x| x.as_bool())
                                .unwrap_or(false),
                            engine_reset: m
                                .get("Engine reset occurred")
                                .and_then(|x| x.as_bool())
                                .unwrap_or(false),
                        });
                    }
                }
                "Page fault info" => {
                    if let Some(m) = v.as_object() {
                        let stage = m
                            .get("Pipeline Stage")
                            .and_then(|x| x.as_str())
                            .map(str::to_owned);
                        if let Some(pf) = out.page_fault.as_mut() {
                            if pf.pipeline_stage.is_none() {
                                pf.pipeline_stage = stage;
                            }
                        } else {
                            let va = parse_json_u64(m.get("GPU virtual address")).unwrap_or(0);
                            out.page_fault = Some(AftermathPageFault {
                                faulting_gpu_va: va,
                                faulting_gpu_va_hex: format!("0x{va:x}"),
                                fault_type: m
                                    .get("Fault type")
                                    .or_else(|| m.get("Fault Type"))
                                    .and_then(|x| x.as_str())
                                    .unwrap_or("Unknown")
                                    .to_string(),
                                access_type: m
                                    .get("Access type")
                                    .or_else(|| m.get("Access Type"))
                                    .and_then(|x| x.as_str())
                                    .unwrap_or("Unknown")
                                    .to_string(),
                                engine: m
                                    .get("Engine")
                                    .and_then(|x| x.as_str())
                                    .unwrap_or("Unknown")
                                    .to_string(),
                                client: m
                                    .get("Client")
                                    .and_then(|x| x.as_str())
                                    .unwrap_or("Unknown")
                                    .to_string(),
                                pipeline_stage: stage,
                                resource_info_count: 0,
                                resources: Vec::new(),
                            });
                        }
                    }
                }
                "Shader infos" => {
                    let mut info_objs: Vec<&serde_json::Value> = Vec::new();
                    collect_shader_info_objects(v, &mut info_objs);
                    for info in info_objs {
                        let Some(m) = info.as_object() else {
                            continue;
                        };
                        let sh_hash = parse_json_u64(m.get("Shader hash")).unwrap_or(0);
                        let sh_name = m
                            .get("Shader name")
                            .and_then(|x| x.as_str())
                            .map(str::to_owned);
                        let sh_size = parse_json_u64(m.get("Shader size"));
                        let sh_type = m
                            .get("Shader type")
                            .and_then(|x| x.as_str())
                            .unwrap_or("Unknown");
                        if let Some(idx) = out
                            .active_shaders
                            .iter()
                            .position(|s| s.shader_hash == sh_hash || s.binary_hash == Some(sh_hash))
                        {
                            let existing = &mut out.active_shaders[idx];
                            if existing.shader_name.is_none() {
                                existing.shader_name = sh_name.clone();
                            }
                            if existing.shader_size.is_none() {
                                existing.shader_size = sh_size;
                            }
                            if existing.matched_spirv.is_none() {
                                existing.matched_spirv = match_spirv_from_ctx(lookup_ctx, sh_hash);
                            }
                            if let Some(n) = sh_name {
                                name_to_shader_idx.insert(n, idx);
                            }
                        } else {
                            let idx = out.active_shaders.len();
                            let matched_spirv = match_spirv_from_ctx(lookup_ctx, sh_hash);
                            out.active_shaders.push(AftermathShader {
                                shader_hash: sh_hash,
                                shader_hash_hex: format!("0x{sh_hash:016x}"),
                                binary_hash: None,
                                binary_hash_hex: None,
                                debug_info_uid: 0,
                                debug_info_uid_hex: "0x0000000000000000".into(),
                                shader_name: sh_name.clone(),
                                shader_size: sh_size,
                                is_internal: false,
                                shader_type: sh_type.to_string(),
                                matched_spirv,
                            });
                            if let Some(n) = sh_name {
                                name_to_shader_idx.insert(n, idx);
                            }
                        }
                    }
                }
                "Fingerprint" | "FingerprintWithDebugInfo" => {
                    if let Some(m) = v.as_object()
                        && let Some(h) = parse_json_u64(m.get("Hash"))
                    {
                        let q = m.get("Quality").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
                        out.fingerprint = Some(AftermathFingerprint {
                            hash: h,
                            hash_hex: format!("0x{h:016x}"),
                            quality: q,
                        });
                    }
                }
                key if key == "ApplicationName"
                    || key == "ApplicationVersion"
                    || key.starts_with("UserDefined") =>
                {
                    if let Some(s) = v.as_str()
                        && !s.is_empty()
                    {
                        out.base_info.descriptions.push((key.to_string(), s.to_string()));
                    }
                }
                _ => {}
            }
        }
    }

    let resolve_shader = |sh_name: Option<&str>| -> (Option<String>, Option<String>, Option<String>, Option<String>) {
        let Some(n) = sh_name else {
            return (None, None, None, None);
        };
        let Some(&idx) = name_to_shader_idx.get(n) else {
            return (None, None, None, None);
        };
        let sh = &out.active_shaders[idx];
        let matched_name = sh.matched_spirv.as_ref().and_then(|m| {
            m.debug_name
                .clone()
                .or_else(|| {
                    Path::new(&m.spv_path)
                        .file_name()
                        .and_then(|f| f.to_str())
                        .map(str::to_owned)
                })
        });
        let matched_entry = sh.matched_spirv.as_ref().and_then(|m| m.entry.clone());
        (
            Some(sh.shader_hash_hex.clone()),
            sh.binary_hash_hex.clone(),
            matched_name,
            matched_entry,
        )
    };

    // Pass 2: Active Warps, Faulted Warps, GPU state (GPC/TPC states), Aftermath markers
    for item in &items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        for (k, v) in obj {
            match k.as_str() {
                "Active Warps" => {
                    if let Some(arr) = v.as_array() {
                        for w in arr {
                            let Some(m) = w.as_object() else {
                                continue;
                            };
                            let pc_str = m
                                .get("GPU PC Address")
                                .and_then(|x| x.as_str())
                                .unwrap_or("")
                                .to_string();
                            let (sh_name, pc_off) = parse_gpu_pc_address(&pc_str);
                            let (sh_hash_hex, bin_hash_hex, matched_name, matched_entry) =
                                resolve_shader(sh_name.as_deref());
                            let mapping = m
                                .get("Shader mapping")
                                .filter(|x| !x.is_null())
                                .cloned();
                            let warp_count =
                                m.get("Warp count").and_then(|x| x.as_u64()).unwrap_or(1) as u32;
                            out.active_warps.push(AftermathActiveWarp {
                                gpu_pc_address: pc_str,
                                shader_name: sh_name,
                                shader_hash_hex: sh_hash_hex,
                                binary_hash_hex: bin_hash_hex,
                                pc_offset: pc_off,
                                pc_offset_hex: pc_off.map(|o| format!("0x{o:x}")),
                                warp_count,
                                shader_mapping: mapping,
                                matched_shader_name: matched_name,
                                matched_entry,
                            });
                        }
                    }
                }
                "Faulted Warps" => {
                    if let Some(arr) = v.as_array() {
                        for w in arr {
                            let Some(m) = w.as_object() else {
                                continue;
                            };
                            let pc_str = m
                                .get("Shader GPU PC Address")
                                .or_else(|| m.get("GPU PC Address"))
                                .and_then(|x| x.as_str())
                                .unwrap_or("")
                                .to_string();
                            let (sh_name, pc_off) = parse_gpu_pc_address(&pc_str);
                            let (sh_hash_hex, bin_hash_hex, matched_name, matched_entry) =
                                resolve_shader(sh_name.as_deref());
                            let mapping = m
                                .get("Shader mapping")
                                .filter(|x| !x.is_null())
                                .cloned();
                            out.faulted_warps.push(AftermathFaultedWarp {
                                fault_name: m
                                    .get("Fault Name")
                                    .and_then(|x| x.as_str())
                                    .unwrap_or("Unknown")
                                    .to_string(),
                                fault_description: m
                                    .get("Fault Description")
                                    .and_then(|x| x.as_str())
                                    .map(|s| s.replace('\n', " ")),
                                gpu_pc_address: pc_str,
                                shader_name: sh_name,
                                shader_hash_hex: sh_hash_hex,
                                binary_hash_hex: bin_hash_hex,
                                pc_offset: pc_off,
                                pc_offset_hex: pc_off.map(|o| format!("0x{o:x}")),
                                shader_mapping: mapping,
                                matched_shader_name: matched_name,
                                matched_entry,
                            });
                        }
                    }
                }
                "GPU state" => {
                    parse_gpu_state_gpc_tpc(v, &resolve_shader, &mut out.gpc_tpc_warps);
                }
                "Aftermath markers" => {
                    if out.event_markers.is_empty() {
                        parse_aftermath_markers_json(v, &mut out.event_markers);
                    }
                }
                _ => {}
            }
        }
    }
}

fn collect_shader_info_objects<'a>(v: &'a serde_json::Value, out: &mut Vec<&'a serde_json::Value>) {
    match v {
        serde_json::Value::Array(arr) => {
            for elem in arr {
                collect_shader_info_objects(elem, out);
            }
        }
        serde_json::Value::Object(m) => {
            if let Some(inner) = m.get("Info") {
                collect_shader_info_objects(inner, out);
            } else if m.contains_key("Shader hash") || m.contains_key("Shader name") {
                out.push(v);
            }
        }
        _ => {}
    }
}

fn parse_gpu_state_gpc_tpc<F>(
    v: &serde_json::Value,
    resolve_shader: &F,
    out: &mut Vec<AftermathTpcWarpState>,
) where
    F: Fn(Option<&str>) -> (Option<String>, Option<String>, Option<String>, Option<String>),
{
    let gpcs: Vec<&serde_json::Value> = match v.get("GPC states") {
        Some(serde_json::Value::Array(arr)) => arr.iter().collect(),
        Some(obj @ serde_json::Value::Object(_)) => vec![obj],
        _ => return,
    };
    for gpc in gpcs {
        let gpc_id = gpc.get("GPC id").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
        let tpcs: Vec<&serde_json::Value> = match gpc.get("TPC states") {
            Some(serde_json::Value::Array(arr)) => arr.iter().collect(),
            Some(obj @ serde_json::Value::Object(_)) => vec![obj],
            _ => continue,
        };
        for tpc in tpcs {
            let tpc_id = tpc.get("TPC id").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
            let unique_pcs = tpc.get("Unique PCs").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
            let addrs: Vec<String> = match tpc.get("GPU PC addresses") {
                Some(serde_json::Value::Array(a)) => a
                    .iter()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .collect(),
                Some(serde_json::Value::String(s)) => vec![s.clone()],
                _ => Vec::new(),
            };
            let counts: Vec<u32> = match tpc.get("PC counts") {
                Some(serde_json::Value::Array(a)) => a
                    .iter()
                    .filter_map(|x| x.as_u64().map(|n| n as u32))
                    .collect(),
                Some(serde_json::Value::Number(n)) => vec![n.as_u64().unwrap_or(1) as u32],
                _ => Vec::new(),
            };
            let mut warps = Vec::new();
            let mut total_warps = 0u32;
            for (idx, addr) in addrs.into_iter().enumerate() {
                let cnt = counts.get(idx).copied().unwrap_or(1);
                total_warps = total_warps.saturating_add(cnt);
                let (sh_name, pc_off) = parse_gpu_pc_address(&addr);
                let (sh_hash_hex, _, _, _) = resolve_shader(sh_name.as_deref());
                warps.push(AftermathTpcPcEntry {
                    gpu_pc_address: addr,
                    shader_name: sh_name,
                    shader_hash_hex: sh_hash_hex,
                    pc_offset_hex: pc_off.map(|o| format!("0x{o:x}")),
                    warp_count: cnt,
                });
            }
            out.push(AftermathTpcWarpState {
                gpc_id,
                tpc_id,
                unique_pcs: unique_pcs.max(warps.len() as u32),
                total_warps,
                warps,
            });
        }
    }
}

fn parse_aftermath_markers_json(v: &serde_json::Value, out: &mut Vec<AftermathEventMarker>) {
    let contexts: Vec<&serde_json::Value> = match v {
        serde_json::Value::Array(arr) => arr.iter().collect(),
        serde_json::Value::Object(m) => match m.get("Context") {
            Some(serde_json::Value::Array(arr)) => arr.iter().collect(),
            Some(inner) => vec![inner],
            None => vec![v],
        },
        _ => return,
    };
    for ctx in contexts {
        let Some(m) = ctx.as_object() else {
            continue;
        };
        let status = m
            .get("Status")
            .and_then(|x| x.as_str())
            .unwrap_or("Unknown")
            .to_string();
        let pipe = m.get("Pipe").and_then(|x| x.as_str()).map(str::to_owned);
        let events: Vec<&serde_json::Value> = match m.get("Events") {
            Some(serde_json::Value::Array(arr)) => arr
                .iter()
                .map(|e| e.get("Event").unwrap_or(e))
                .collect(),
            Some(obj @ serde_json::Value::Object(em)) => match em.get("Event") {
                Some(serde_json::Value::Array(arr)) => arr.iter().collect(),
                Some(inner) => vec![inner],
                None => vec![obj],
            },
            _ => Vec::new(),
        };
        for ev in events {
            let ev_status = ev
                .get("Status")
                .and_then(|x| x.as_str())
                .map(str::to_owned)
                .unwrap_or_else(|| status.clone());
            let ev_pipe = ev
                .get("Pipe")
                .and_then(|x| x.as_str())
                .map(str::to_owned)
                .or_else(|| pipe.clone());
            let lib_data = ev
                .get("Library")
                .and_then(|l| l.get("Data"))
                .and_then(|d| d.get("Data chunk"))
                .and_then(|c| c.as_array())
                .and_then(|arr| {
                    let bytes: Vec<u8> = arr
                        .iter()
                        .filter_map(|b| b.as_u64().map(|n| n as u8))
                        .take_while(|&b| b != 0)
                        .collect();
                    String::from_utf8(bytes).ok().filter(|s| !s.is_empty())
                });
            let text = lib_data.or_else(|| {
                ev.get("Data")
                    .or_else(|| ev.get("Data chunk"))
                    .and_then(|x| x.as_str())
                    .map(|s| s.trim_end_matches('\0').to_string())
                    .filter(|s| !s.is_empty())
            });
            let ptr = ev
                .get("Pointer")
                .or_else(|| ev.get("Library").and_then(|l| l.get("Pointer")))
                .and_then(|x| {
                    x.as_str()
                        .map(str::to_owned)
                        .or_else(|| x.as_u64().map(|n| format!("0x{n:x}")))
                });
            let decoded_text = text.or_else(|| {
                ptr.as_deref()
                    .and_then(|p| u64::from_str_radix(p.trim_start_matches("0x"), 16).ok())
                    .and_then(decode_checkpoint_marker)
                    .map(|(op_id, is_leave)| {
                        format!("op#{op_id}({})", if is_leave { "leave" } else { "enter" })
                    })
            });
            out.push(AftermathEventMarker {
                context_id: None,
                context_status: ev_status,
                context_type: m
                    .get("Type")
                    .and_then(|x| x.as_str())
                    .unwrap_or("CommandList")
                    .to_string(),
                pipe: ev_pipe,
                marker_text: decoded_text,
                marker_raw_hex: ptr,
            });
        }
    }
}

fn summarize_last_checkpoint_marker(markers: &[AftermathEventMarker]) -> Option<String> {
    // Prefer an Executing context marker; otherwise take the last non-empty marker.
    let best = markers
        .iter()
        .rev()
        .find(|m| {
            m.context_status.eq_ignore_ascii_case("Executing")
                && (m.marker_text.is_some() || m.marker_raw_hex.is_some())
        })
        .or_else(|| {
            markers
                .iter()
                .rev()
                .find(|m| m.marker_text.is_some() || m.marker_raw_hex.is_some())
        })?;
    let label = best
        .marker_text
        .as_deref()
        .or(best.marker_raw_hex.as_deref())?;
    Some(format!("[{}] {}", best.context_status, label))
}

fn parse_json_u64(v: Option<&serde_json::Value>) -> Option<u64> {
    let v = v?;
    if let Some(n) = v.as_u64() {
        return Some(n);
    }
    let s = v.as_str()?.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

// ================================================================================================
// Pure-Rust SPIR-V context inspection (for `--spirv-dir` shader name / entry / context resolution)
// ================================================================================================

fn match_spirv_from_ctx(ctx: &DecodeLookupContext, hash: u64) -> Option<MatchedSpirvContext> {
    let spv_path = ctx.find_spv(hash);
    let idx = ctx.index_meta.get(&hash);
    if spv_path.is_none() && idx.is_none() {
        return None;
    }
    if let Some(path) = spv_path
        && let Ok(bytes) = fs::read(&path)
        && let Some(mut parsed) = inspect_spirv_bytes(&bytes, &path)
    {
        if let Some(meta) = idx {
            if let Some(ref dn) = meta.debug_name {
                parsed.debug_name = Some(dn.clone());
            }
            if let Some(ref st) = meta.stage {
                parsed.stage = Some(st.clone());
            }
            if let Some(ref en) = meta.entry {
                parsed.entry = Some(en.clone());
            }
            parsed.xcl_hash = meta.xcl_hash.clone();
            parsed.prog_hash = meta.prog_hash.clone();
        }
        return Some(parsed);
    }
    idx.map(|meta| MatchedSpirvContext {
        spv_path: meta
            .spv_rel
            .clone()
            .unwrap_or_else(|| format!("{hash:016x}.spv")),
        debug_name: meta.debug_name.clone(),
        stage: meta.stage.clone(),
        entry: meta.entry.clone(),
        execution_model: None,
        local_size: None,
        spirv_version: String::new(),
        word_count: 0,
        instruction_count: 0,
        source_file: None,
        debug_symbols: Vec::new(),
        blake3: String::new(),
        xcl_hash: meta.xcl_hash.clone(),
        prog_hash: meta.prog_hash.clone(),
    })
}

/// Parse a SPIR-V binary in pure Rust to extract entry point, execution model, local workgroup
/// size, SPIR-V version, source filename, and debug symbol names.
pub fn inspect_spirv_bytes(bytes: &[u8], spv_path: &Path) -> Option<MatchedSpirvContext> {
    if bytes.len() < 20 || (bytes.len() & 3) != 0 {
        return None;
    }
    let words: Vec<u32> = bytes
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .collect();
    if words[0] != 0x0723_0203 {
        return None;
    }
    let major = (words[1] >> 16) & 0xFF;
    let minor = (words[1] >> 8) & 0xFF;
    let spirv_version = format!("{major}.{minor}");

    const OP_SOURCE: u16 = 3;
    const OP_NAME: u16 = 5;
    const OP_STRING: u16 = 7;
    const OP_ENTRY_POINT: u16 = 15;
    const OP_EXECUTION_MODE: u16 = 16;
    const EXEC_MODE_LOCAL_SIZE: u32 = 17;

    let mut strings: HashMap<u32, String> = HashMap::new();
    let mut names: Vec<(u32, String)> = Vec::new();
    let mut source_file_id: Option<u32> = None;
    let mut entry: Option<String> = None;
    let mut entry_id: Option<u32> = None;
    let mut exec_model: Option<String> = None;
    let mut local_size: Option<[u32; 3]> = None;
    let mut instruction_count = 0usize;

    let mut i = 5usize;
    while i < words.len() {
        let header = words[i];
        let opcode = (header & 0xFFFF) as u16;
        let wc = (header >> 16) as usize;
        if wc == 0 || i + wc > words.len() {
            break;
        }
        instruction_count += 1;
        let ops = &words[i + 1..i + wc];
        match opcode {
            OP_STRING if ops.len() >= 2 => {
                let s = decode_spirv_literal_string(&ops[1..]);
                if !s.is_empty() {
                    strings.insert(ops[0], s);
                }
            }
            OP_SOURCE if ops.len() >= 3 => {
                if source_file_id.is_none() && ops[2] != 0 {
                    source_file_id = Some(ops[2]);
                }
            }
            OP_NAME if ops.len() >= 2 => {
                let s = decode_spirv_literal_string(&ops[1..]);
                if !s.is_empty() {
                    names.push((ops[0], s));
                }
            }
            OP_ENTRY_POINT if ops.len() >= 3 => {
                if entry.is_none() {
                    exec_model = Some(spirv_execution_model_name(ops[0]).to_string());
                    entry_id = Some(ops[1]);
                    let name = decode_spirv_literal_string(&ops[2..]);
                    if !name.is_empty() {
                        entry = Some(name);
                    }
                }
            }
            OP_EXECUTION_MODE if ops.len() >= 5 && ops[1] == EXEC_MODE_LOCAL_SIZE => {
                local_size = Some([ops[2], ops[3], ops[4]]);
            }
            _ => {}
        }
        i += wc;
    }

    let source_file = source_file_id.and_then(|id| strings.get(&id).cloned());
    let debug_name = entry_id
        .and_then(|eid| names.iter().find(|(id, _)| *id == eid).map(|(_, n)| n.clone()))
        .or_else(|| source_file.clone());
    let mut debug_symbols = Vec::new();
    for (_, n) in names {
        if !debug_symbols.contains(&n) {
            debug_symbols.push(n);
            if debug_symbols.len() >= 8 {
                break;
            }
        }
    }

    let stage = exec_model.as_deref().map(|em| match em {
        "GLCompute" => "COMPUTE".to_string(),
        "Vertex" => "VERTEX".to_string(),
        "Fragment" => "FRAGMENT".to_string(),
        "MeshEXT" | "MeshNV" => "MESH_EXT".to_string(),
        "TaskEXT" | "TaskNV" => "TASK_EXT".to_string(),
        other => other.to_uppercase(),
    });

    Some(MatchedSpirvContext {
        spv_path: spv_path.display().to_string(),
        debug_name,
        stage,
        entry,
        execution_model: exec_model,
        local_size,
        spirv_version,
        word_count: words.len(),
        instruction_count,
        source_file,
        debug_symbols,
        blake3: blake3::hash(bytes).to_hex().to_string(),
        xcl_hash: None,
        prog_hash: None,
    })
}

fn decode_spirv_literal_string(words: &[u32]) -> String {
    let mut bytes = Vec::with_capacity(words.len() * 4);
    for &w in words {
        for b in w.to_le_bytes() {
            if b == 0 {
                return String::from_utf8_lossy(&bytes).into_owned();
            }
            bytes.push(b);
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn spirv_execution_model_name(raw: u32) -> &'static str {
    match raw {
        0 => "Vertex",
        1 => "TessellationControl",
        2 => "TessellationEvaluation",
        3 => "Geometry",
        4 => "Fragment",
        5 => "GLCompute",
        6 => "Kernel",
        5267 => "TaskNV",
        5268 => "MeshNV",
        5313 => "RayGenerationKHR",
        5314 => "IntersectionKHR",
        5315 => "AnyHitKHR",
        5316 => "ClosestHitKHR",
        5317 => "MissKHR",
        5318 => "CallableKHR",
        5364 => "TaskEXT",
        5365 => "MeshEXT",
        _ => "Unknown",
    }
}

// ================================================================================================
// Concise agent-first text formatter (`occam fault decode` + `occam fault-watch`)
// ================================================================================================

pub fn format_aftermath_summary(dump: &AftermathDecodedDump) -> String {
    let mut out = String::new();
    let app = dump
        .base_info
        .application_name
        .as_deref()
        .unwrap_or("<unknown>");
    let adapter = dump
        .base_info
        .adapter_name
        .as_deref()
        .unwrap_or("NVIDIA GPU");
    let drv = dump
        .base_info
        .driver_version
        .as_deref()
        .unwrap_or("?");
    let api = dump
        .base_info
        .graphics_api
        .as_deref()
        .unwrap_or("Vulkan");
    let _ = writeln!(
        out,
        "OCCAM AFTERMATH DECODE | {} (drv {}) | api={} | app={} | dump={}B",
        adapter, drv, api, app, dump.dump_bytes
    );

    if let Some(dev) = &dump.device_info {
        let _ = writeln!(
            out,
            "DEVICE STATE: {} (code={}, adapter_reset={}, engine_reset={})",
            dev.status, dev.status_code, dev.adapter_reset, dev.engine_reset
        );
    } else {
        let _ = writeln!(out, "DEVICE STATE: <unavailable>");
    }

    if let Some(pf) = &dump.page_fault {
        let stage = pf
            .pipeline_stage
            .as_deref()
            .map(|s| format!(" stage={s}"))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "GPU PAGE FAULT: type={} access={} va={} engine={} client={}{stage} resources={}",
            pf.fault_type,
            pf.access_type,
            pf.faulting_gpu_va_hex,
            pf.engine,
            pf.client,
            pf.resources.len()
        );
        for r in pf.resources.iter().take(4) {
            let name = r
                .debug_name
                .as_deref()
                .map(|n| format!(" '{n}'"))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "  RESOURCE: va={} size=0x{:x} handle={}{name} destroyed={} residency={}",
                r.gpu_va_hex, r.size, r.api_resource_hex, r.was_destroyed, r.residency
            );
        }
    }

    if !dump.faulted_warps.is_empty() {
        let _ = writeln!(out, "FAULTED WARPS ({}):", dump.faulted_warps.len());
        for w in dump.faulted_warps.iter().take(8) {
            let hash_s = w
                .binary_hash_hex
                .as_deref()
                .or(w.shader_hash_hex.as_deref())
                .map(|h| format!(" hash={h}"))
                .unwrap_or_default();
            let pc_s = w
                .pc_offset_hex
                .as_deref()
                .map(|p| format!(" pc={p}"))
                .unwrap_or_default();
            let spirv_s = match (&w.matched_shader_name, &w.matched_entry) {
                (Some(n), Some(e)) => format!(" spirv='{n}'({e})"),
                (Some(n), None) => format!(" spirv='{n}'"),
                (None, Some(e)) => format!(" entry={e}"),
                (None, None) => String::new(),
            };
            let _ = writeln!(
                out,
                "  [!] {} | {}{hash_s}{pc_s}{spirv_s}",
                w.fault_name, w.gpu_pc_address
            );
            if let Some(desc) = &w.fault_description {
                let _ = writeln!(out, "      {desc}");
            }
            if let Some(mapping) = &w.shader_mapping {
                let _ = writeln!(out, "      mapping: {}", compact_json(mapping));
            }
        }
    }

    if !dump.active_warps.is_empty() {
        let total_warps: u32 = dump.active_warps.iter().map(|w| w.warp_count).sum();
        let _ = writeln!(
            out,
            "ACTIVE WARPS ({} unique PCs, {} total warps):",
            dump.active_warps.len(),
            total_warps
        );
        for w in dump.active_warps.iter().take(8) {
            let hash_s = w
                .binary_hash_hex
                .as_deref()
                .or(w.shader_hash_hex.as_deref())
                .map(|h| format!(" hash={h}"))
                .unwrap_or_default();
            let pc_s = w
                .pc_offset_hex
                .as_deref()
                .map(|p| format!(" pc={p}"))
                .unwrap_or_default();
            let spirv_s = match (&w.matched_shader_name, &w.matched_entry) {
                (Some(n), Some(e)) => format!(" spirv='{n}'({e})"),
                (Some(n), None) => format!(" spirv='{n}'"),
                (None, Some(e)) => format!(" entry={e}"),
                (None, None) => String::new(),
            };
            let _ = writeln!(
                out,
                "  warps={} | {}{hash_s}{pc_s}{spirv_s}",
                w.warp_count, w.gpu_pc_address
            );
            if let Some(mapping) = &w.shader_mapping {
                let _ = writeln!(out, "      mapping: {}", compact_json(mapping));
            }
        }
    }

    if !dump.gpc_tpc_warps.is_empty() {
        let _ = writeln!(out, "WARPS PER GPC/TPC ({} TPCs):", dump.gpc_tpc_warps.len());
        for tpc in dump.gpc_tpc_warps.iter().take(12) {
            let pcs: Vec<String> = tpc
                .warps
                .iter()
                .take(4)
                .map(|w| format!("{} (x{})", w.gpu_pc_address, w.warp_count))
                .collect();
            let _ = writeln!(
                out,
                "  GPC{} TPC{} (unique_pcs={} warps={}): {}",
                tpc.gpc_id,
                tpc.tpc_id,
                tpc.unique_pcs,
                tpc.total_warps,
                pcs.join(", ")
            );
        }
    }

    if !dump.active_shaders.is_empty() {
        let _ = writeln!(out, "ACTIVE SHADERS ({}):", dump.active_shaders.len());
        for sh in dump.active_shaders.iter().take(8) {
            let name_s = sh
                .shader_name
                .as_deref()
                .map(|n| format!(" name={n}"))
                .unwrap_or_default();
            let bin_s = sh
                .binary_hash_hex
                .as_deref()
                .map(|h| format!(" bin_hash={h}"))
                .unwrap_or_default();
            let sz_s = sh
                .shader_size
                .map(|s| format!(" size={s}B"))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "  {} hash={}{bin_s}{name_s}{sz_s} internal={}",
                sh.shader_type, sh.shader_hash_hex, sh.is_internal
            );
            if let Some(spv) = &sh.matched_spirv {
                let label = spv.debug_name.as_deref().unwrap_or("<unnamed>");
                let entry = spv.entry.as_deref().unwrap_or("?");
                let em = spv.execution_model.as_deref().unwrap_or("?");
                let ls = spv
                    .local_size
                    .map(|[x, y, z]| format!(" local_size=[{x},{y},{z}]"))
                    .unwrap_or_default();
                let src = spv
                    .source_file
                    .as_deref()
                    .map(|s| format!(" src={s}"))
                    .unwrap_or_default();
                let _ = writeln!(
                    out,
                    "    SPIR-V: '{}' entry={} ({em}){ls} spv={} words={} ops={}{src} path={}",
                    label,
                    entry,
                    spv.spirv_version,
                    spv.word_count,
                    spv.instruction_count,
                    spv.spv_path
                );
            }
        }
    }

    if let Some(last) = &dump.last_checkpoint_marker {
        let _ = writeln!(out, "LAST CHECKPOINT MARKER: {last}");
    } else if !dump.event_markers.is_empty() {
        let _ = writeln!(out, "EVENT MARKERS: {} recorded", dump.event_markers.len());
    } else {
        let _ = writeln!(out, "LAST CHECKPOINT MARKER: <none in dump>");
    }

    if let Some(fp) = &dump.fingerprint {
        let _ = writeln!(
            out,
            "FINGERPRINT: {} (quality={})",
            fp.hash_hex, fp.quality
        );
    }
    if let Some(err) = &dump.decode_error {
        let _ = writeln!(out, "DECODE NOTE: {err}");
    }
    out
}

fn compact_json(v: &serde_json::Value) -> String {
    let s = serde_json::to_string(v).unwrap_or_default();
    if s.len() > 240 {
        format!("{}...", &s[..240])
    } else {
        s
    }
}

// ================================================================================================
// Enum/string helpers matching GFSDK_Aftermath_* headers
// ================================================================================================

fn cbuf_to_string(buf: &[c_char]) -> String {
    let bytes: Vec<u8> = buf
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn graphics_api_name(v: u32) -> &'static str {
    match v {
        1 => "D3D10.0",
        2 => "D3D10.1",
        3 => "D3D11.0",
        4 => "D3D11.1",
        5 => "D3D11.2",
        6 => "D3D12",
        7 => "Vulkan",
        _ => "Unknown",
    }
}

fn device_status_name(v: u32) -> &'static str {
    match v {
        0 => "Active",
        1 => "Timeout",
        2 => "OutOfMemory",
        3 => "PageFault",
        4 => "Stopped",
        5 => "Reset",
        6 => "Unknown",
        7 => "DmaFault",
        8 => "DeviceRemovedNoGpuFault",
        _ => "Other",
    }
}

fn fault_type_name(v: u32) -> &'static str {
    match v {
        1 => "AddressTranslationError",
        2 => "IllegalAccessError",
        _ => "Unknown",
    }
}

fn access_type_name(v: u32) -> &'static str {
    match v {
        1 => "Read",
        2 => "Write",
        3 => "Atomic",
        _ => "Unknown",
    }
}

fn engine_name(v: u32) -> &'static str {
    match v {
        1 => "Graphics",
        2 => "GraphicsCompute",
        3 => "Display",
        4 => "CopyEngine",
        5 => "VideoDecoder",
        6 => "VideoEncoder",
        7 => "Other",
        _ => "Unknown",
    }
}

fn client_name(v: u32) -> &'static str {
    match v {
        1 => "HostInterface",
        2 => "FrontEnd",
        3 => "PrimitiveDistributor",
        4 => "GraphicsProcessingCluster",
        5 => "PolymorphEngine",
        6 => "RasterEngine",
        7 => "Rasterizer2D",
        8 => "RenderOutputUnit",
        9 => "TextureProcessingCluster",
        10 => "CopyEngine",
        11 => "VideoDecoder",
        12 => "VideoEncoder",
        13 => "Other",
        _ => "Unknown",
    }
}

fn resource_residency_name(v: u32) -> &'static str {
    match v {
        1 => "FullyResident",
        2 => "Evicted",
        3 => "MemoryFreed",
        4 => "MemoryUnbound",
        _ => "Unknown",
    }
}

fn shader_type_name(v: u32) -> &'static str {
    match v {
        1 => "Vertex",
        2 => "TessControl",
        3 => "TessEval",
        4 => "Geometry",
        5 => "Fragment",
        6 => "Compute",
        7 => "RayGen",
        8 => "Miss",
        9 => "Intersection",
        10 => "AnyHit",
        11 => "ClosestHit",
        12 => "Callable",
        13 => "RayTracingInternal",
        14 => "Mesh",
        15 => "Task",
        _ => "Unknown",
    }
}

fn context_status_name(v: u32) -> &'static str {
    match v {
        0 => "NotStarted",
        1 => "Executing",
        2 => "Finished",
        3 => "Invalid",
        _ => "Unknown",
    }
}

fn context_type_name(v: u32) -> &'static str {
    match v {
        1 => "Immediate",
        2 => "CommandList",
        3 => "Bundle",
        4 => "CommandQueue",
        _ => "Invalid",
    }
}

// ================================================================================================
// Unit tests
// ================================================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn aftermath_ffi_struct_layouts_match_sdk_2026_3_v2_27() {
        assert_eq!(size_of::<ShaderDebugInfoIdentifier>(), 16);
        assert_eq!(size_of::<ShaderBinaryHash>(), 8);
        assert_eq!(size_of::<SpirvCode>(), 16);
        assert_eq!(offset_of!(SpirvCode, p_data), 0);
        assert_eq!(offset_of!(SpirvCode, size), 8);

        assert_eq!(size_of::<RawBaseInfo>(), 296);
        assert_eq!(offset_of!(RawBaseInfo, application_name), 0);
        assert_eq!(offset_of!(RawBaseInfo, creation_date), 128);
        assert_eq!(offset_of!(RawBaseInfo, creation_tick_count), 256);
        assert_eq!(offset_of!(RawBaseInfo, pid), 260);
        assert_eq!(offset_of!(RawBaseInfo, graphics_api), 264);
        assert_eq!(offset_of!(RawBaseInfo, aftermath_enable_tick), 272);
        assert_eq!(offset_of!(RawBaseInfo, dump_tick), 280);
        assert_eq!(offset_of!(RawBaseInfo, dump_epoch_timestamp), 288);

        assert_eq!(size_of::<RawDeviceInfo>(), 12);
        assert_eq!(offset_of!(RawDeviceInfo, status), 0);
        assert_eq!(offset_of!(RawDeviceInfo, adapter_reset), 4);
        assert_eq!(offset_of!(RawDeviceInfo, engine_reset), 8);

        assert_eq!(size_of::<RawSystemInfo>(), 136);
        assert_eq!(offset_of!(RawSystemInfo, os_version), 0);
        assert_eq!(offset_of!(RawSystemInfo, driver_major), 128);
        assert_eq!(offset_of!(RawSystemInfo, driver_minor), 132);

        assert_eq!(size_of::<RawGpuInfo>(), 264);
        assert_eq!(offset_of!(RawGpuInfo, adapter_name), 0);
        assert_eq!(offset_of!(RawGpuInfo, generation_name), 128);
        assert_eq!(offset_of!(RawGpuInfo, adapter_luid), 256);

        assert_eq!(size_of::<RawPageFaultInfo>(), 32);
        assert_eq!(offset_of!(RawPageFaultInfo, faulting_gpu_va), 0);
        assert_eq!(offset_of!(RawPageFaultInfo, fault_type), 8);
        assert_eq!(offset_of!(RawPageFaultInfo, access_type), 12);
        assert_eq!(offset_of!(RawPageFaultInfo, engine), 16);
        assert_eq!(offset_of!(RawPageFaultInfo, client), 20);
        assert_eq!(offset_of!(RawPageFaultInfo, resource_info_count), 24);

        assert_eq!(size_of::<RawResourceInfo>(), 240);
        assert_eq!(offset_of!(RawResourceInfo, gpu_va), 0);
        assert_eq!(offset_of!(RawResourceInfo, size), 8);
        assert_eq!(offset_of!(RawResourceInfo, width), 16);
        assert_eq!(offset_of!(RawResourceInfo, format), 32);
        assert_eq!(offset_of!(RawResourceInfo, api_resource), 40);
        assert_eq!(offset_of!(RawResourceInfo, debug_name), 48);
        assert_eq!(offset_of!(RawResourceInfo, is_buffer_heap), 176);
        assert_eq!(offset_of!(RawResourceInfo, was_destroyed), 192);
        assert_eq!(offset_of!(RawResourceInfo, residency), 196);
        assert_eq!(offset_of!(RawResourceInfo, create_destroy_tick_count), 200);
        assert_eq!(offset_of!(RawResourceInfo, create_tick), 208);
        assert_eq!(offset_of!(RawResourceInfo, destroy_tick), 216);
        assert_eq!(offset_of!(RawResourceInfo, last_make_resident_tick), 224);
        assert_eq!(offset_of!(RawResourceInfo, last_evict_tick), 232);

        assert_eq!(size_of::<RawShaderInfo>(), 24);
        assert_eq!(offset_of!(RawShaderInfo, shader_hash), 0);
        assert_eq!(offset_of!(RawShaderInfo, shader_debug_info_uid), 8);
        assert_eq!(offset_of!(RawShaderInfo, is_internal), 16);
        assert_eq!(offset_of!(RawShaderInfo, shader_type), 20);

        assert_eq!(size_of::<RawEventMarkerInfo>(), 32);
        assert_eq!(offset_of!(RawEventMarkerInfo, context_id), 0);
        assert_eq!(offset_of!(RawEventMarkerInfo, context_status), 8);
        assert_eq!(offset_of!(RawEventMarkerInfo, context_type), 12);
        assert_eq!(offset_of!(RawEventMarkerInfo, marker_data), 16);
        assert_eq!(offset_of!(RawEventMarkerInfo, marker_data_ownership), 24);
        assert_eq!(offset_of!(RawEventMarkerInfo, marker_data_size), 28);
    }

    #[test]
    fn parse_gpu_pc_address_extracts_shader_and_pc_offset() {
        assert_eq!(
            parse_gpu_pc_address("compute_01 @ 0x00000280"),
            (Some("compute_01".into()), Some(0x280))
        );
        assert_eq!(
            parse_gpu_pc_address("0x0000000000000140"),
            (None, Some(0x140))
        );
        assert_eq!(parse_gpu_pc_address("invalid"), (None, None));
    }

    #[test]
    fn pure_rust_spirv_inspector_extracts_entry_stage_and_local_size() {
        // Minimal valid SPIR-V 1.6 compute shader with OpEntryPoint GLCompute "main" + LocalSize 64,1,1
        let words: &[u32] = &[
            0x0723_0203, // magic
            0x0001_0600, // version 1.6
            0,           // generator
            10,          // bound
            0,           // schema
            (6u32 << 16) | 15, // OpEntryPoint (wc=6)
            5,                 // GLCompute
            4,                 // %main
            u32::from_le_bytes(*b"main"),
            0,                 // NUL
            0,                 // interface/pad (actually 5 words needed; let's use exact wc=5!)
        ];
        let _ = words;
        let exact: Vec<u32> = vec![
            0x0723_0203,
            0x0001_0600,
            0,
            10,
            0,
            // OpName %4 "my_compute_kernel\0" (2 + 5 words = 7)
            (7u32 << 16) | 5,
            4,
            u32::from_le_bytes(*b"my_c"),
            u32::from_le_bytes(*b"ompu"),
            u32::from_le_bytes(*b"te_k"),
            u32::from_le_bytes(*b"erne"),
            u32::from_le_bytes(*b"l\0\0\0"),
            // OpEntryPoint GLCompute(5) %4 "main\0" (5 words)
            (5u32 << 16) | 15,
            5,
            4,
            u32::from_le_bytes(*b"main"),
            0,
            // OpExecutionMode %4 LocalSize(17) 64 1 1 (6 words)
            (6u32 << 16) | 16,
            4,
            17,
            64,
            1,
            1,
        ];
        let bytes: Vec<u8> = exact.iter().flat_map(|w| w.to_le_bytes()).collect();
        let ctx = inspect_spirv_bytes(&bytes, Path::new("test.spv")).expect("parse SPIR-V");
        assert_eq!(ctx.spirv_version, "1.6");
        assert_eq!(ctx.entry.as_deref(), Some("main"));
        assert_eq!(ctx.execution_model.as_deref(), Some("GLCompute"));
        assert_eq!(ctx.stage.as_deref(), Some("COMPUTE"));
        assert_eq!(ctx.local_size, Some([64, 1, 1]));
        assert_eq!(ctx.debug_name.as_deref(), Some("my_compute_kernel"));
        assert_eq!(ctx.instruction_count, 3);
    }

    #[test]
    fn merge_sdk_json_extracts_warps_gpc_tpc_markers_and_formats_summary() {
        let sample = serde_json::json!([
            {
                "Base info": {
                    "Application name": "test_app.exe",
                    "Dump date": "Thu Dec 10 2026",
                    "Graphics API": "Vulkan",
                    "PID": 4242
                }
            },
            { "Display driver info": { "Version": "610.74" } },
            { "GPU info": { "Adapter name": "GB203-A", "Adapter LUID": 67620 } },
            {
                "Device info": {
                    "Device state": "PageFault",
                    "Adapter reset occurred": false,
                    "Engine reset occurred": true
                }
            },
            {
                "Page fault info": {
                    "GPU virtual address": "0x7000010100",
                    "Fault type": "AddressTranslationError",
                    "Access type": "Write",
                    "Engine": "GraphicsCompute",
                    "Client": "TextureProcessingCluster",
                    "Pipeline Stage": "Compute"
                }
            },
            {
                "Shader infos": {
                    "Info": {
                        "Shader hash": 5670766216531710917u64,
                        "Shader name": "compute_01",
                        "Shader size": 1024,
                        "Shader type": "Compute"
                    }
                }
            },
            {
                "GPU state": {
                    "GPC states": [
                        {
                            "GPC id": 2,
                            "TPC states": [
                                {
                                    "TPC id": 5,
                                    "Unique PCs": 1,
                                    "GPU PC addresses": ["compute_01 @ 0x00000280"],
                                    "PC counts": [4]
                                }
                            ]
                        }
                    ]
                }
            },
            {
                "Active Warps": [
                    {
                        "GPU PC Address": "compute_01 @ 0x00000280",
                        "Shader mapping": null,
                        "Warp count": 4
                    }
                ]
            },
            {
                "Faulted Warps": [
                    {
                        "Fault Name": "Misaligned Address Error",
                        "Fault Description": "Unaligned memory access.",
                        "Shader GPU PC Address": "compute_01 @ 0x00000220",
                        "Shader mapping": null
                    }
                ]
            },
            {
                "Aftermath markers": {
                    "Context": {
                        "Status": "Executing",
                        "Pipe": "Compute",
                        "Events": {
                            "Event": {
                                "Data": "op#2(enter) vkCmdDispatch [4,1,1]"
                            }
                        }
                    }
                }
            },
            {
                "Fingerprint": { "Hash": 14904861618801765384u64, "Quality": 20 }
            }
        ]);

        let lookup = DecodeLookupContext {
            nvdbg_dirs: Vec::new(),
            spv_by_hash: HashMap::new(),
            index_meta: HashMap::new(),
        };
        let mut decoded = AftermathDecodedDump {
            dump_path: Some("crash_01.nv-gpudmp".into()),
            dump_bytes: 64944,
            json_path: None,
            dll_path: None,
            base_info: AftermathBaseInfo::default(),
            device_info: None,
            page_fault: None,
            active_shaders: Vec::new(),
            active_warps: Vec::new(),
            faulted_warps: Vec::new(),
            gpc_tpc_warps: Vec::new(),
            event_markers: Vec::new(),
            last_checkpoint_marker: None,
            fingerprint: None,
            decode_error: None,
        };
        merge_sdk_json_into_decoded(&sample, &lookup, &mut decoded);
        decoded.last_checkpoint_marker = summarize_last_checkpoint_marker(&decoded.event_markers);

        assert_eq!(decoded.device_info.as_ref().unwrap().status, "PageFault");
        assert_eq!(
            decoded.page_fault.as_ref().unwrap().faulting_gpu_va,
            0x70_0001_0100
        );
        assert_eq!(decoded.faulted_warps.len(), 1);
        assert_eq!(decoded.faulted_warps[0].pc_offset, Some(0x220));
        assert_eq!(
            decoded.faulted_warps[0].shader_hash_hex.as_deref(),
            Some("0x4eb29bd434a893c5")
        );
        assert_eq!(decoded.gpc_tpc_warps.len(), 1);
        assert_eq!(decoded.gpc_tpc_warps[0].gpc_id, 2);
        assert_eq!(decoded.gpc_tpc_warps[0].tpc_id, 5);
        assert_eq!(decoded.gpc_tpc_warps[0].total_warps, 4);
        assert_eq!(
            decoded.last_checkpoint_marker.as_deref(),
            Some("[Executing] op#2(enter) vkCmdDispatch [4,1,1]")
        );

        let text = format_aftermath_summary(&decoded);
        assert!(text.contains("DEVICE STATE: PageFault"));
        assert!(text.contains("0x7000010100"));
        assert!(text.contains("GPC2 TPC5"));
        assert!(text.contains("Misaligned Address Error"));
        assert!(text.contains("pc=0x220"));
        assert!(text.contains("LAST CHECKPOINT MARKER: [Executing] op#2(enter)"));
    }

    #[test]
    fn score_dll_path_prefers_sdk_2026_3_over_older_copies() {
        let sdk = Path::new(
            r"C:\Users\dev\tools\nsight-graphics-2026.4\SDKs\NsightAftermathSDK\2026.3.26197.2318\lib\x64\GFSDK_Aftermath_Lib.x64.dll",
        );
        let old = Path::new(r"C:\Program Files\Unity\Editor\GFSDK_Aftermath_Lib.x64.dll");
        assert!(score_dll_path(sdk) > score_dll_path(old));
    }

    #[test]
    fn strip_vk_vendor_fault_header_detects_nvidia_embedded_gpudmp() {
        let mut raw = vec![0u8; 56 + 16];
        raw[0..4].copy_from_slice(&56u32.to_le_bytes()); // headerSize
        raw[4..8].copy_from_slice(&1u32.to_le_bytes()); // headerVersion = 1
        raw[8..12].copy_from_slice(&0x10DEu32.to_le_bytes()); // NVIDIA vendorID
        raw[56..60].copy_from_slice(&NV_GPUDMP_MAGIC);
        raw[60..64].copy_from_slice(&[1, 2, 3, 4]);

        let stripped = strip_vk_vendor_fault_header(&raw).expect("should strip 56-byte header");
        assert_eq!(stripped.len(), 16);
        assert_eq!(&stripped[0..4], &NV_GPUDMP_MAGIC);
        assert_eq!(&stripped[4..8], &[1, 2, 3, 4]);

        // Already-raw .nv-gpudmp is untouched (returns None).
        assert!(strip_vk_vendor_fault_header(stripped).is_none());
        // Non-gpudmp vendor blob returns None.
        let mut other = raw.clone();
        other[56..60].copy_from_slice(&[0, 0, 0, 0]);
        assert!(strip_vk_vendor_fault_header(&other).is_none());
    }
}
