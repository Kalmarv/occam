//! Zero-bloat Vulkan flight-recorder & GPU fault guard (`OCCAM_FAULT_GUARD=1`).
//!
//! Auto-enables `VK_NV_device_diagnostic_checkpoints` and `VK_EXT_device_fault`,
//! stamps enter/leave 64-bit hardware breadcrumbs around GPU operations, tracks live
//! BDA / sparse / resource lifetimes + recent unbinds in bounded host RAM, and
//! atomically writes `fault_report.json` (+ active faulting shader SPIR-V) on any
//! `VK_ERROR_DEVICE_LOST`.

#![allow(non_snake_case)]

use crate::{
    command_dispatch, device_dispatch, next_device_proc, next_instance_proc, queue_dispatch,
};
use ash::vk::{self, Handle};
use occam_fault::{
    DeviceMeta, FlightRecorder, OpKind, QueueMeta, RecorderConfig, ShaderKind,
    aftermath::{self, AftermathCaptureConfig},
    encode_checkpoint_marker,
    format::{format_oom_summary, format_summary},
    report::{
        CallerStackFrame, MemoryHeapMeta, MemoryTypeMeta, RawDeviceFault, RawFaultAddress,
        RawFaultVendorInfo, RawHeapBudget, RawOomInfo, RawQueueCheckpoint, RawQueueCheckpoints,
        SparseBindEntrySample, SparseSemaphoreOp, shader_stage_name, vk_memory_property_names,
    },
};
use std::{
    collections::HashMap,
    ffi::{CStr, c_char, c_void},
    sync::{
        Arc, Mutex, OnceLock, RwLock,
        atomic::{AtomicBool, Ordering},
    },
};

/// When false (`OCCAM_FAULT_CHECKPOINTS=submits`), skip per-draw/dispatch `vkCmdSetCheckpointNV`
/// calls to reduce CPU/command-buffer overhead on draw-heavy frames while keeping op recording
/// and `VK_EXT_device_fault` VA reverse-lookup active.
fn per_op_checkpoints() -> bool {
    static PER_OP: OnceLock<bool> = OnceLock::new();
    *PER_OP.get_or_init(|| {
        !std::env::var("OCCAM_FAULT_CHECKPOINTS")
            .ok()
            .is_some_and(|v| v.eq_ignore_ascii_case("submits") || v.eq_ignore_ascii_case("off"))
    })
}

pub fn enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var_os("OCCAM_FAULT_GUARD")
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    })
}

/// True when the layer should run purely in lightweight flight-recorder mode
/// (bypassing full SQLite journaling and unsupported-command JSON recording).
pub fn exclusive_mode() -> bool {
    static EXCLUSIVE: OnceLock<bool> = OnceLock::new();
    *EXCLUSIVE.get_or_init(|| enabled() && std::env::var_os("OCCAM_DB").is_none())
}

/// Fast-path armed check (`~0.5 ns` relaxed atomic load from shared-memory control block).
/// Always `true` unless `OCCAM_TIMELINE_CTL` or `OCCAM_TIMELINE_START_QPC` was configured.
#[inline(always)]
pub fn recording_active() -> bool {
    occam_fault::control::global_reader().is_armed()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AftermathMode {
    Off,
    Auto,
    Required,
}

fn aftermath_mode() -> AftermathMode {
    static MODE: OnceLock<AftermathMode> = OnceLock::new();
    *MODE.get_or_init(|| {
        if let Ok(val) = std::env::var("OCCAM_FAULT_AFTERMATH") {
            let trimmed = val.trim();
            if trimmed == "0"
                || trimmed.eq_ignore_ascii_case("false")
                || trimmed.eq_ignore_ascii_case("off")
            {
                return AftermathMode::Off;
            }
            if trimmed.eq_ignore_ascii_case("auto") {
                return AftermathMode::Auto;
            }
            if trimmed == "1"
                || trimmed.eq_ignore_ascii_case("true")
                || trimmed.eq_ignore_ascii_case("on")
            {
                return AftermathMode::Required;
            }
        }
        if std::env::var_os("OCCAM_FAULT_AFTERMATH_DLL").is_some_and(|v| !v.is_empty()) {
            AftermathMode::Required
        } else {
            AftermathMode::Off
        }
    })
}

fn ensure_aftermath_enabled() -> bool {
    let mode = aftermath_mode();
    if mode == AftermathMode::Off {
        return false;
    }
    static INIT: OnceLock<bool> = OnceLock::new();
    *INIT.get_or_init(|| {
        let out_dir = std::env::var_os("OCCAM_FAULT_OUT")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("occam-fault"));
        let dll_path = std::env::var_os("OCCAM_FAULT_AFTERMATH_DLL")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from);
        if mode == AftermathMode::Auto
            && aftermath::find_aftermath_dll(dll_path.as_deref()).is_none()
        {
            return false;
        }
        let app_name = std::env::current_exe()
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap_or_else(|| "vulkan-app".into());
        let marker_resolver: aftermath::MarkerResolver = Arc::new(|marker_id: u64| {
            if let Ok(cell) = recorder_cell().try_lock() {
                cell.describe_checkpoint_marker(marker_id)
            } else {
                None
            }
        });
        match aftermath::enable_vulkan_crash_dumps(AftermathCaptureConfig {
            out_dir,
            dll_path,
            app_name,
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            marker_resolver: Some(marker_resolver),
        }) {
            Ok(_) => true,
            Err(e) => {
                if mode == AftermathMode::Required {
                    eprintln!("[occam-fault] aftermath init failed: {e:#}");
                }
                false
            }
        }
    })
}

fn recorder_cell() -> &'static Mutex<FlightRecorder> {
    static REC: OnceLock<Mutex<FlightRecorder>> = OnceLock::new();
    REC.get_or_init(|| Mutex::new(FlightRecorder::new(RecorderConfig::from_env())))
}

fn recorder() -> std::sync::MutexGuard<'static, FlightRecorder> {
    recorder_cell().lock().unwrap_or_else(|e| e.into_inner())
}

pub struct CachedHotFns {
    pub cmd_bind_shaders_ext: Option<vk::PFN_vkCmdBindShadersEXT>,
    pub cmd_push_constants2: Option<vk::PFN_vkCmdPushConstants2KHR>,
    pub cmd_bind_descriptor_buffers_ext: Option<vk::PFN_vkCmdBindDescriptorBuffersEXT>,
    pub cmd_dispatch_base: Option<vk::PFN_vkCmdDispatchBase>,
    pub cmd_draw_indirect_count: Option<vk::PFN_vkCmdDrawIndirectCount>,
    pub cmd_draw_indexed_indirect_count: Option<vk::PFN_vkCmdDrawIndexedIndirectCount>,
    pub cmd_draw_mesh_tasks_ext: Option<vk::PFN_vkCmdDrawMeshTasksEXT>,
    pub cmd_draw_mesh_tasks_indirect_ext: Option<vk::PFN_vkCmdDrawMeshTasksIndirectEXT>,
    pub cmd_draw_mesh_tasks_indirect_count_ext: Option<vk::PFN_vkCmdDrawMeshTasksIndirectCountEXT>,
    pub cmd_copy_buffer2: Option<vk::PFN_vkCmdCopyBuffer2>,
    pub cmd_copy_image2: Option<vk::PFN_vkCmdCopyImage2>,
    pub cmd_copy_buffer_to_image2: Option<vk::PFN_vkCmdCopyBufferToImage2>,
    pub cmd_copy_image_to_buffer2: Option<vk::PFN_vkCmdCopyImageToBuffer2>,
    pub cmd_blit_image2: Option<vk::PFN_vkCmdBlitImage2>,
    pub cmd_pipeline_barrier2: Option<vk::PFN_vkCmdPipelineBarrier2>,
    pub queue_submit2: Option<vk::PFN_vkQueueSubmit2>,
    pub queue_present_khr: Option<vk::PFN_vkQueuePresentKHR>,
    pub wait_semaphores: Option<vk::PFN_vkWaitSemaphores>,
    pub acquire_next_image_khr: Option<vk::PFN_vkAcquireNextImageKHR>,
    pub acquire_next_image2_khr: Option<vk::PFN_vkAcquireNextImage2KHR>,
}

pub struct DeviceFaultCtx {
    pub physical_device: vk::PhysicalDevice,
    pub checkpoints_enabled: bool,
    pub device_fault_enabled: bool,
    pub memory_budget_supported: bool,
    pub cmd_set_checkpoint_nv: Option<vk::PFN_vkCmdSetCheckpointNV>,
    pub get_queue_checkpoint_data2_nv: Option<vk::PFN_vkGetQueueCheckpointData2NV>,
    pub get_queue_checkpoint_data_nv: Option<vk::PFN_vkGetQueueCheckpointDataNV>,
    pub get_device_fault_info_ext: Option<vk::PFN_vkGetDeviceFaultInfoEXT>,
    pub get_physical_device_memory_properties2:
        Option<vk::PFN_vkGetPhysicalDeviceMemoryProperties2>,
    pub fns: CachedHotFns,
    pub queue_family_checkpoint_masks: Vec<u64>,
    pub cmd_checkpoint_allowed: RwLock<HashMap<u64, bool>>,
    pub pool_families: Mutex<HashMap<u64, u32>>,
    pub fault_captured: AtomicBool,
    pub oom_reported: AtomicBool,
}

#[cfg(windows)]
type PfnRtlGetLastNtStatus = unsafe extern "system" fn() -> i32;

/// Resolve and cache `ntdll!RtlGetLastNtStatus` once during device init so reading it right
/// after `vkAllocateMemory` fails NEVER invokes `GetProcAddress` or clobbers TEB `LastStatusValue`.
#[cfg(windows)]
fn init_and_get_rtl_last_nt_status() -> Option<PfnRtlGetLastNtStatus> {
    static FN: OnceLock<Option<PfnRtlGetLastNtStatus>> = OnceLock::new();
    *FN.get_or_init(|| unsafe {
        unsafe extern "system" {
            fn GetModuleHandleA(lp_module_name: *const c_char) -> *mut c_void;
            fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const c_char) -> *const c_void;
        }
        let ntdll = GetModuleHandleA(c"ntdll.dll".as_ptr());
        if ntdll.is_null() {
            return None;
        }
        let sym = GetProcAddress(ntdll, c"RtlGetLastNtStatus".as_ptr());
        if sym.is_null() {
            None
        } else {
            Some(std::mem::transmute::<*const c_void, PfnRtlGetLastNtStatus>(
                sym,
            ))
        }
    })
}

/// Immediately read Win32 `GetLastError()` and `ntdll!RtlGetLastNtStatus()` before any other
/// OS/allocator call can overwrite thread-local error state.
#[cfg(windows)]
#[inline]
fn capture_os_last_errors_immediately() -> (Option<u32>, Option<u32>) {
    unsafe extern "system" {
        fn GetLastError() -> u32;
    }
    let gle = unsafe { GetLastError() };
    let nt = init_and_get_rtl_last_nt_status().map(|f| unsafe { f() as u32 });
    (Some(gle), nt)
}

#[cfg(not(windows))]
#[inline]
fn capture_os_last_errors_immediately() -> (Option<u32>, Option<u32>) {
    (None, None)
}

/// Capture up to 24 host caller frames with `module+0xRVA` resolution (zero dbghelp/symbol hang).
#[cfg(windows)]
fn capture_caller_stack(skip_frames: u32) -> Vec<CallerStackFrame> {
    unsafe extern "system" {
        fn RtlCaptureStackBackTrace(
            frames_to_skip: u32,
            frames_to_capture: u32,
            back_trace: *mut *mut c_void,
            back_trace_hash: *mut u32,
        ) -> u16;
        fn GetModuleHandleExW(
            dw_flags: u32,
            lp_module_name: *const u16,
            ph_module: *mut *mut c_void,
        ) -> i32;
        fn GetModuleFileNameW(h_module: *mut c_void, lp_filename: *mut u16, n_size: u32) -> u32;
    }
    const GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT: u32 = 0x0000_0002;
    const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: u32 = 0x0000_0004;

    let mut raw: [*mut c_void; 24] = [std::ptr::null_mut(); 24];
    let n = unsafe {
        RtlCaptureStackBackTrace(
            skip_frames,
            raw.len() as u32,
            raw.as_mut_ptr(),
            std::ptr::null_mut(),
        )
    } as usize;

    let mut out = Vec::with_capacity(n);
    let mut name_buf = [0u16; 512];
    for &ptr in &raw[..n] {
        let addr = ptr as usize as u64;
        let mut hmod: *mut c_void = std::ptr::null_mut();
        let (module, module_offset_hex) = unsafe {
            if GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                    | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                ptr.cast::<u16>(),
                &mut hmod,
            ) != 0
                && !hmod.is_null()
            {
                let base = hmod as usize as u64;
                let len =
                    GetModuleFileNameW(hmod, name_buf.as_mut_ptr(), name_buf.len() as u32) as usize;
                let full = if len > 0 {
                    String::from_utf16_lossy(&name_buf[..len.min(name_buf.len())])
                } else {
                    String::new()
                };
                let basename = std::path::Path::new(&full)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(str::to_owned)
                    .filter(|s| !s.is_empty());
                let off = addr.saturating_sub(base);
                (basename, Some(format!("0x{off:x}")))
            } else {
                (None, None)
            }
        };
        out.push(CallerStackFrame {
            address: addr,
            address_hex: format!("0x{addr:x}"),
            module,
            module_offset_hex,
        });
    }
    out
}

#[cfg(not(windows))]
fn capture_caller_stack(_skip_frames: u32) -> Vec<CallerStackFrame> {
    Vec::new()
}

fn device_ctxs_lock() -> &'static RwLock<HashMap<u64, Arc<DeviceFaultCtx>>> {
    static CTXS: OnceLock<RwLock<HashMap<u64, Arc<DeviceFaultCtx>>>> = OnceLock::new();
    CTXS.get_or_init(Default::default)
}

fn device_ctxs_write() -> std::sync::RwLockWriteGuard<'static, HashMap<u64, Arc<DeviceFaultCtx>>> {
    device_ctxs_lock()
        .write()
        .unwrap_or_else(|e| e.into_inner())
}

fn get_device_ctx(device: vk::Device) -> Option<Arc<DeviceFaultCtx>> {
    device_ctxs_lock()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(&device.as_raw())
        .cloned()
}

pub struct PreparedDeviceCreate {
    pub extensions: Vec<*const c_char>,
    pub fault_features: Option<vk::PhysicalDeviceFaultFeaturesEXT<'static>>,
    pub diag_features: Option<vk::PhysicalDeviceDiagnosticsConfigFeaturesNV<'static>>,
    pub diag_create_info: Option<vk::DeviceDiagnosticsConfigCreateInfoNV<'static>>,
    pub checkpoints_enabled: bool,
    pub device_fault_enabled: bool,
    pub aftermath_enabled: bool,
    pub memory_budget_supported: bool,
    pub queue_family_checkpoint_masks: Vec<u64>,
}

/// Inspect physical device support and prepare extension/feature additions for `vkCreateDevice`.
/// The returned `PreparedDeviceCreate` MUST stay alive across the downstream `vkCreateDevice` call!
///
/// # Safety
/// Called from `vkCreateDevice` with the caller's valid `VkDeviceCreateInfo`.
pub unsafe fn prepare_device_create(
    instance: &ash::Instance,
    physical: vk::PhysicalDevice,
    info: &vk::DeviceCreateInfo<'_>,
    can_query_features2: bool,
) -> PreparedDeviceCreate {
    let mut extensions: Vec<*const c_char> =
        if info.enabled_extension_count > 0 && !info.pp_enabled_extension_names.is_null() {
            std::slice::from_raw_parts(
                info.pp_enabled_extension_names,
                info.enabled_extension_count as usize,
            )
            .to_vec()
        } else {
            Vec::new()
        };

    let available = instance
        .enumerate_device_extension_properties(physical)
        .unwrap_or_default();
    let has_avail = |target: &CStr| -> bool {
        available
            .iter()
            .any(|p| CStr::from_ptr(p.extension_name.as_ptr()) == target)
    };
    let already_requested = |exts: &[*const c_char], target: &CStr| -> bool {
        exts.iter()
            .any(|&p| !p.is_null() && CStr::from_ptr(p) == target)
    };

    let cp_ext = c"VK_NV_device_diagnostic_checkpoints";
    let mut checkpoints_enabled = already_requested(&extensions, cp_ext);
    if !checkpoints_enabled && has_avail(cp_ext) {
        extensions.push(cp_ext.as_ptr());
        checkpoints_enabled = true;
    }

    // Query queue family checkpoint masks if supported.
    let mut queue_family_checkpoint_masks = Vec::new();
    if checkpoints_enabled
        && can_query_features2
        && let Some(fp) = next_instance_proc(
            instance.handle(),
            c"vkGetPhysicalDeviceQueueFamilyProperties2",
        )
        .or_else(|| {
            next_instance_proc(
                instance.handle(),
                c"vkGetPhysicalDeviceQueueFamilyProperties2KHR",
            )
        })
    {
        let get_qf2: vk::PFN_vkGetPhysicalDeviceQueueFamilyProperties2 = std::mem::transmute(fp);
        let mut count = 0u32;
        get_qf2(physical, &mut count, std::ptr::null_mut());
        if count > 0 {
            let mut cp_props =
                vec![vk::QueueFamilyCheckpointProperties2NV::default(); count as usize];
            let mut qf_props: Vec<vk::QueueFamilyProperties2<'_>> = cp_props
                .iter_mut()
                .map(|cp| vk::QueueFamilyProperties2::default().push_next(cp))
                .collect();
            get_qf2(physical, &mut count, qf_props.as_mut_ptr());
            queue_family_checkpoint_masks = cp_props
                .iter()
                .map(|cp| cp.checkpoint_execution_stage_mask.as_raw())
                .collect();
        }
    }

    // Auto-enable VK_EXT_device_fault if supported on physical device.
    let fault_ext = c"VK_EXT_device_fault";
    let mut device_fault_enabled = false;
    let mut fault_features: Option<vk::PhysicalDeviceFaultFeaturesEXT<'static>> = None;

    if has_avail(fault_ext)
        && can_query_features2
        && let Some(fp) = next_instance_proc(instance.handle(), c"vkGetPhysicalDeviceFeatures2")
            .or_else(|| next_instance_proc(instance.handle(), c"vkGetPhysicalDeviceFeatures2KHR"))
    {
        let get_f2: vk::PFN_vkGetPhysicalDeviceFeatures2 = std::mem::transmute(fp);
        let mut supported_fault = vk::PhysicalDeviceFaultFeaturesEXT::default();
        let mut f2 = vk::PhysicalDeviceFeatures2::default().push_next(&mut supported_fault);
        get_f2(physical, &mut f2);

        if supported_fault.device_fault != 0 {
            // Check if caller already chained VkPhysicalDeviceFaultFeaturesEXT.
            let mut existing_fault_struct: Option<bool> = None;
            let mut p = info.p_next;
            let mut hops = 0usize;
            while !p.is_null() && hops < 128 {
                let base = &*p.cast::<vk::BaseInStructure<'_>>();
                if base.s_type == vk::StructureType::PHYSICAL_DEVICE_FAULT_FEATURES_EXT {
                    let existing = &*p.cast::<vk::PhysicalDeviceFaultFeaturesEXT<'_>>();
                    existing_fault_struct = Some(existing.device_fault != 0);
                    break;
                }
                p = base.p_next.cast();
                hops += 1;
            }

            match existing_fault_struct {
                Some(true) => {
                    if !already_requested(&extensions, fault_ext) {
                        extensions.push(fault_ext.as_ptr());
                    }
                    device_fault_enabled = true;
                }
                Some(false) => {
                    // Caller explicitly passed PhysicalDeviceFaultFeaturesEXT with device_fault=false;
                    // do not duplicate the struct in pNext.
                }
                None => {
                    if !already_requested(&extensions, fault_ext) {
                        extensions.push(fault_ext.as_ptr());
                    }
                    fault_features = Some(
                        vk::PhysicalDeviceFaultFeaturesEXT::default()
                            .device_fault(true)
                            .device_fault_vendor_binary(
                                supported_fault.device_fault_vendor_binary != 0,
                            ),
                    );
                    device_fault_enabled = true;
                }
            }
        }
    }

    // Auto-enable VK_EXT_memory_budget if supported so OOM reports always include live heap usage/budget.
    let budget_ext = c"VK_EXT_memory_budget";
    let memory_budget_supported = has_avail(budget_ext);
    if memory_budget_supported && !already_requested(&extensions, budget_ext) {
        extensions.push(budget_ext.as_ptr());
    }

    // Opt-in native Aftermath crash dumps + VK_NV_device_diagnostics_config (zero overhead when off).
    let mut diag_features: Option<vk::PhysicalDeviceDiagnosticsConfigFeaturesNV<'static>> = None;
    let mut diag_create_info: Option<vk::DeviceDiagnosticsConfigCreateInfoNV<'static>> = None;
    let mut aftermath_enabled = false;
    if ensure_aftermath_enabled() {
        aftermath_enabled = true;
        let diag_ext = c"VK_NV_device_diagnostics_config";
        if has_avail(diag_ext)
            && can_query_features2
            && let Some(fp) = next_instance_proc(instance.handle(), c"vkGetPhysicalDeviceFeatures2")
                .or_else(|| {
                    next_instance_proc(instance.handle(), c"vkGetPhysicalDeviceFeatures2KHR")
                })
        {
            let get_f2: vk::PFN_vkGetPhysicalDeviceFeatures2 = std::mem::transmute(fp);
            let mut supported_diag = vk::PhysicalDeviceDiagnosticsConfigFeaturesNV::default();
            let mut f2 = vk::PhysicalDeviceFeatures2::default().push_next(&mut supported_diag);
            get_f2(physical, &mut f2);

            if supported_diag.diagnostics_config != 0 {
                let mut has_diag_feat = false;
                let mut has_diag_info = false;
                let mut p = info.p_next;
                let mut hops = 0usize;
                while !p.is_null() && hops < 128 {
                    let base = &*p.cast::<vk::BaseInStructure<'_>>();
                    if base.s_type
                        == vk::StructureType::PHYSICAL_DEVICE_DIAGNOSTICS_CONFIG_FEATURES_NV
                    {
                        has_diag_feat = true;
                    } else if base.s_type
                        == vk::StructureType::DEVICE_DIAGNOSTICS_CONFIG_CREATE_INFO_NV
                    {
                        has_diag_info = true;
                    }
                    p = base.p_next.cast();
                    hops += 1;
                }

                if !already_requested(&extensions, diag_ext) {
                    extensions.push(diag_ext.as_ptr());
                }
                if !has_diag_feat {
                    diag_features = Some(
                        vk::PhysicalDeviceDiagnosticsConfigFeaturesNV::default()
                            .diagnostics_config(true),
                    );
                }
                if !has_diag_info {
                    let mut flags = vk::DeviceDiagnosticsConfigFlagsNV::ENABLE_SHADER_DEBUG_INFO
                        | vk::DeviceDiagnosticsConfigFlagsNV::ENABLE_RESOURCE_TRACKING
                        | vk::DeviceDiagnosticsConfigFlagsNV::ENABLE_SHADER_ERROR_REPORTING;
                    if std::env::var_os("OCCAM_FAULT_AFTERMATH_AUTO_CHECKPOINTS")
                        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                    {
                        flags |= vk::DeviceDiagnosticsConfigFlagsNV::ENABLE_AUTOMATIC_CHECKPOINTS;
                    }
                    diag_create_info =
                        Some(vk::DeviceDiagnosticsConfigCreateInfoNV::default().flags(flags));
                }
            }
        }
    }

    PreparedDeviceCreate {
        extensions,
        fault_features,
        diag_features,
        diag_create_info,
        checkpoints_enabled,
        device_fault_enabled,
        aftermath_enabled,
        memory_budget_supported,
        queue_family_checkpoint_masks,
    }
}

/// # Safety
/// Called right after a successful downstream `vkCreateDevice`, with its live handles.
pub unsafe fn on_device_created(
    device: vk::Device,
    gdpa: vk::PFN_vkGetDeviceProcAddr,
    prepared: &PreparedDeviceCreate,
) {
    let Some(dispatch) = device_dispatch(device) else {
        return;
    };
    let props = dispatch
        .instance
        .get_physical_device_properties(dispatch.physical_device);
    let name = CStr::from_ptr(props.device_name.as_ptr())
        .to_string_lossy()
        .into_owned();
    let mut driver_info = String::new();
    if props.api_version >= vk::API_VERSION_1_2
        && let Some(fp) = next_instance_proc(
            dispatch.instance.handle(),
            c"vkGetPhysicalDeviceProperties2",
        )
    {
        let get_p2: vk::PFN_vkGetPhysicalDeviceProperties2 = std::mem::transmute(fp);
        let mut drv = vk::PhysicalDeviceDriverProperties::default();
        let mut p2 = vk::PhysicalDeviceProperties2::default().push_next(&mut drv);
        get_p2(dispatch.physical_device, &mut p2);
        driver_info = CStr::from_ptr(drv.driver_info.as_ptr())
            .to_string_lossy()
            .into_owned();
    }

    let load = |n: &CStr| gdpa(device, n.as_ptr());
    let cmd_set_checkpoint_nv: Option<vk::PFN_vkCmdSetCheckpointNV> =
        if prepared.checkpoints_enabled {
            load(c"vkCmdSetCheckpointNV").map(|f| std::mem::transmute(f))
        } else {
            None
        };
    let get_queue_checkpoint_data2_nv: Option<vk::PFN_vkGetQueueCheckpointData2NV> =
        if prepared.checkpoints_enabled {
            load(c"vkGetQueueCheckpointData2NV").map(|f| std::mem::transmute(f))
        } else {
            None
        };
    let get_queue_checkpoint_data_nv: Option<vk::PFN_vkGetQueueCheckpointDataNV> =
        if prepared.checkpoints_enabled {
            load(c"vkGetQueueCheckpointDataNV").map(|f| std::mem::transmute(f))
        } else {
            None
        };
    let get_device_fault_info_ext: Option<vk::PFN_vkGetDeviceFaultInfoEXT> =
        if prepared.device_fault_enabled {
            load(c"vkGetDeviceFaultInfoEXT").map(|f| std::mem::transmute(f))
        } else {
            None
        };

    let load_either = |a: &CStr, b: &CStr| load(a).or_else(|| load(b));
    let fns = CachedHotFns {
        cmd_bind_shaders_ext: load(c"vkCmdBindShadersEXT").map(|f| std::mem::transmute(f)),
        cmd_push_constants2: load_either(c"vkCmdPushConstants2", c"vkCmdPushConstants2KHR")
            .map(|f| std::mem::transmute(f)),
        cmd_bind_descriptor_buffers_ext: load(c"vkCmdBindDescriptorBuffersEXT")
            .map(|f| std::mem::transmute(f)),
        cmd_dispatch_base: load_either(c"vkCmdDispatchBase", c"vkCmdDispatchBaseKHR")
            .map(|f| std::mem::transmute(f)),
        cmd_draw_indirect_count: load_either(
            c"vkCmdDrawIndirectCount",
            c"vkCmdDrawIndirectCountKHR",
        )
        .map(|f| std::mem::transmute(f)),
        cmd_draw_indexed_indirect_count: load_either(
            c"vkCmdDrawIndexedIndirectCount",
            c"vkCmdDrawIndexedIndirectCountKHR",
        )
        .map(|f| std::mem::transmute(f)),
        cmd_draw_mesh_tasks_ext: load(c"vkCmdDrawMeshTasksEXT").map(|f| std::mem::transmute(f)),
        cmd_draw_mesh_tasks_indirect_ext: load(c"vkCmdDrawMeshTasksIndirectEXT")
            .map(|f| std::mem::transmute(f)),
        cmd_draw_mesh_tasks_indirect_count_ext: load(c"vkCmdDrawMeshTasksIndirectCountEXT")
            .map(|f| std::mem::transmute(f)),
        cmd_copy_buffer2: load_either(c"vkCmdCopyBuffer2", c"vkCmdCopyBuffer2KHR")
            .map(|f| std::mem::transmute(f)),
        cmd_copy_image2: load_either(c"vkCmdCopyImage2", c"vkCmdCopyImage2KHR")
            .map(|f| std::mem::transmute(f)),
        cmd_copy_buffer_to_image2: load_either(
            c"vkCmdCopyBufferToImage2",
            c"vkCmdCopyBufferToImage2KHR",
        )
        .map(|f| std::mem::transmute(f)),
        cmd_copy_image_to_buffer2: load_either(
            c"vkCmdCopyImageToBuffer2",
            c"vkCmdCopyImageToBuffer2KHR",
        )
        .map(|f| std::mem::transmute(f)),
        cmd_blit_image2: load_either(c"vkCmdBlitImage2", c"vkCmdBlitImage2KHR")
            .map(|f| std::mem::transmute(f)),
        cmd_pipeline_barrier2: load_either(c"vkCmdPipelineBarrier2", c"vkCmdPipelineBarrier2KHR")
            .map(|f| std::mem::transmute(f)),
        queue_submit2: load_either(c"vkQueueSubmit2", c"vkQueueSubmit2KHR")
            .map(|f| std::mem::transmute(f)),
        queue_present_khr: load(c"vkQueuePresentKHR").map(|f| std::mem::transmute(f)),
        wait_semaphores: load_either(c"vkWaitSemaphores", c"vkWaitSemaphoresKHR")
            .map(|f| std::mem::transmute(f)),
        acquire_next_image_khr: load(c"vkAcquireNextImageKHR").map(|f| std::mem::transmute(f)),
        acquire_next_image2_khr: load(c"vkAcquireNextImage2KHR").map(|f| std::mem::transmute(f)),
    };

    #[cfg(windows)]
    let _ = init_and_get_rtl_last_nt_status();

    let get_physical_device_memory_properties2: Option<
        vk::PFN_vkGetPhysicalDeviceMemoryProperties2,
    > = next_instance_proc(
        dispatch.instance.handle(),
        c"vkGetPhysicalDeviceMemoryProperties2",
    )
    .or_else(|| {
        next_instance_proc(
            dispatch.instance.handle(),
            c"vkGetPhysicalDeviceMemoryProperties2KHR",
        )
    })
    .map(|f| std::mem::transmute(f));

    let mem_props = dispatch
        .instance
        .get_physical_device_memory_properties(dispatch.physical_device);
    let memory_heaps: Vec<MemoryHeapMeta> = mem_props.memory_heaps
        [..mem_props.memory_heap_count as usize]
        .iter()
        .enumerate()
        .map(|(idx, h)| MemoryHeapMeta {
            heap_index: idx as u32,
            size: h.size,
            flags: h.flags.as_raw(),
            device_local: h.flags.contains(vk::MemoryHeapFlags::DEVICE_LOCAL),
        })
        .collect();
    let memory_types: Vec<MemoryTypeMeta> = mem_props.memory_types
        [..mem_props.memory_type_count as usize]
        .iter()
        .enumerate()
        .map(|(idx, mt)| MemoryTypeMeta {
            memory_type_index: idx as u32,
            heap_index: mt.heap_index,
            property_flags_raw: mt.property_flags.as_raw(),
            property_flags: vk_memory_property_names(mt.property_flags.as_raw()),
        })
        .collect();

    let ctx = Arc::new(DeviceFaultCtx {
        physical_device: dispatch.physical_device,
        checkpoints_enabled: prepared.checkpoints_enabled && cmd_set_checkpoint_nv.is_some(),
        device_fault_enabled: prepared.device_fault_enabled && get_device_fault_info_ext.is_some(),
        memory_budget_supported: prepared.memory_budget_supported
            && get_physical_device_memory_properties2.is_some(),
        cmd_set_checkpoint_nv,
        get_queue_checkpoint_data2_nv,
        get_queue_checkpoint_data_nv,
        get_device_fault_info_ext,
        get_physical_device_memory_properties2,
        fns,
        queue_family_checkpoint_masks: prepared.queue_family_checkpoint_masks.clone(),
        cmd_checkpoint_allowed: RwLock::new(HashMap::new()),
        pool_families: Mutex::new(HashMap::new()),
        fault_captured: AtomicBool::new(false),
        oom_reported: AtomicBool::new(false),
    });

    recorder().register_device(DeviceMeta {
        handle: device.as_raw(),
        name,
        vendor_id: props.vendor_id,
        device_id: props.device_id,
        driver_version: props.driver_version,
        driver_info,
        api_version: props.api_version,
        checkpoints_enabled: ctx.checkpoints_enabled,
        device_fault_enabled: ctx.device_fault_enabled,
        aftermath_enabled: prepared.aftermath_enabled,
        memory_heaps,
        memory_types,
    });
    device_ctxs_write().insert(device.as_raw(), ctx);
}

pub fn on_device_destroyed(device: vk::Device) {
    device_ctxs_write().remove(&device.as_raw());
    recorder().unregister_device(device.as_raw());
}

pub fn on_queue_retrieved(device: vk::Device, queue: vk::Queue, family: u32, index: u32) {
    let mask = get_device_ctx(device)
        .and_then(|c| {
            c.queue_family_checkpoint_masks
                .get(family as usize)
                .copied()
        })
        .unwrap_or(0);
    recorder().register_queue(QueueMeta {
        handle: queue.as_raw(),
        device: device.as_raw(),
        family,
        index,
        checkpoint_stage_mask: mask,
    });
}

pub fn on_command_buffers_allocated(
    device: vk::Device,
    pool: vk::CommandPool,
    cmds: &[vk::CommandBuffer],
) {
    if per_op_checkpoints() {
        let _ = get_device_ctx(device).map(|ctx| {
            let fam = ctx
                .pool_families
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&pool.as_raw())
                .copied();
            let ok = match fam {
                Some(f) if (f as usize) < ctx.queue_family_checkpoint_masks.len() => {
                    ctx.queue_family_checkpoint_masks[f as usize] != 0
                }
                _ => true,
            };
            let mut map = ctx
                .cmd_checkpoint_allowed
                .write()
                .unwrap_or_else(|e| e.into_inner());
            for c in cmds {
                map.insert(c.as_raw(), ok);
            }
            ok
        });
    }
    if !recording_active() {
        return;
    }
    let raw: Vec<u64> = cmds.iter().map(|c| c.as_raw()).collect();
    recorder().on_allocate_command_buffers(device.as_raw(), &raw);
}

pub fn on_command_buffers_freed(device: vk::Device, cmds: &[vk::CommandBuffer]) {
    if per_op_checkpoints()
        && let Some(ctx) = get_device_ctx(device)
    {
        let mut map = ctx
            .cmd_checkpoint_allowed
            .write()
            .unwrap_or_else(|e| e.into_inner());
        for c in cmds {
            map.remove(&c.as_raw());
        }
    }
    if !recording_active() {
        return;
    }
    let raw: Vec<u64> = cmds.iter().map(|c| c.as_raw()).collect();
    recorder().on_free_command_buffers(&raw);
}

pub fn on_command_pool_destroyed(device: vk::Device, pool: vk::CommandPool) {
    if let Some(ctx) = get_device_ctx(device) {
        ctx.pool_families
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&pool.as_raw());
    }
}

/// Immediately collect `VK_EXT_device_fault` + per-queue `VK_NV_device_diagnostic_checkpoints`
/// and atomically flush `fault_report.json` (+ active faulting shader SPIR-V).
///
/// # Safety
/// `device` is a live device this layer dispatches.
pub unsafe fn on_device_lost(
    device: vk::Device,
    trigger_api: &str,
    trigger_queue: Option<vk::Queue>,
) {
    let Some(ctx) = get_device_ctx(device) else {
        return;
    };
    if ctx.fault_captured.swap(true, Ordering::SeqCst) {
        return;
    }

    // 1. Query VK_EXT_device_fault.
    let mut raw_fault = RawDeviceFault::default();
    if let Some(get_fault) = ctx.get_device_fault_info_ext {
        raw_fault.queried = true;
        let mut counts = vk::DeviceFaultCountsEXT::default();
        let r1 = get_fault(device, &mut counts, std::ptr::null_mut());
        raw_fault.query_result = r1.as_raw();
        if r1 == vk::Result::SUCCESS || r1 == vk::Result::INCOMPLETE {
            let mut addrs =
                vec![vk::DeviceFaultAddressInfoEXT::default(); counts.address_info_count as usize];
            let mut vendors =
                vec![vk::DeviceFaultVendorInfoEXT::default(); counts.vendor_info_count as usize];
            let mut vendor_bin = vec![0u8; counts.vendor_binary_size as usize];
            let mut info = vk::DeviceFaultInfoEXT::default();
            if !addrs.is_empty() {
                info.p_address_infos = addrs.as_mut_ptr();
            }
            if !vendors.is_empty() {
                info.p_vendor_infos = vendors.as_mut_ptr();
            }
            if !vendor_bin.is_empty() {
                info.p_vendor_binary_data = vendor_bin.as_mut_ptr().cast();
            }
            let r2 = get_fault(device, &mut counts, &mut info);
            raw_fault.query_result = r2.as_raw();
            if r2 == vk::Result::SUCCESS || r2 == vk::Result::INCOMPLETE {
                raw_fault.description = cstr_array_to_string(&info.description);
                addrs.truncate(counts.address_info_count as usize);
                vendors.truncate(counts.vendor_info_count as usize);
                vendor_bin.truncate(counts.vendor_binary_size as usize);
                raw_fault.addresses = addrs
                    .into_iter()
                    .map(|a| RawFaultAddress {
                        address_type: a.address_type.as_raw(),
                        reported_address: a.reported_address,
                        address_precision: a.address_precision,
                    })
                    .collect();
                raw_fault.vendor_infos = vendors
                    .into_iter()
                    .map(|v| RawFaultVendorInfo {
                        description: cstr_array_to_string(&v.description),
                        vendor_fault_code: v.vendor_fault_code,
                        vendor_fault_data: v.vendor_fault_data,
                    })
                    .collect();
                raw_fault.vendor_binary = vendor_bin;
            }
        }
    }

    // 2. Query VK_NV_device_diagnostic_checkpoints on EVERY queue of this device.
    let mut queues = recorder().device_queues(device.as_raw());
    if let Some(tq) = trigger_queue
        && !queues.iter().any(|q| q.handle == tq.as_raw())
    {
        queues.push(QueueMeta {
            handle: tq.as_raw(),
            device: device.as_raw(),
            family: 0,
            index: 0,
            checkpoint_stage_mask: u64::MAX,
        });
    }

    let mut raw_queues = Vec::with_capacity(queues.len());
    for qm in &queues {
        let q = vk::Queue::from_raw(qm.handle);
        let mut checkpoints = Vec::new();
        let mut queried = false;

        if let Some(get_cp2) = ctx.get_queue_checkpoint_data2_nv {
            queried = true;
            let mut count = 0u32;
            get_cp2(q, &mut count, std::ptr::null_mut());
            if count > 0 {
                let mut data = vec![vk::CheckpointData2NV::default(); count as usize];
                get_cp2(q, &mut count, data.as_mut_ptr());
                data.truncate(count as usize);
                for d in data {
                    checkpoints.push(RawQueueCheckpoint {
                        stage_mask: d.stage.as_raw(),
                        marker_raw: d.p_checkpoint_marker as usize as u64,
                    });
                }
            }
        }
        if checkpoints.is_empty()
            && let Some(get_cp) = ctx.get_queue_checkpoint_data_nv
        {
            queried = true;
            let mut count = 0u32;
            get_cp(q, &mut count, std::ptr::null_mut());
            if count > 0 {
                let mut data = vec![vk::CheckpointDataNV::default(); count as usize];
                get_cp(q, &mut count, data.as_mut_ptr());
                data.truncate(count as usize);
                for d in data {
                    checkpoints.push(RawQueueCheckpoint {
                        stage_mask: d.stage.as_raw() as u64,
                        marker_raw: d.p_checkpoint_marker as usize as u64,
                    });
                }
            }
        }

        raw_queues.push(RawQueueCheckpoints {
            queue: qm.handle,
            family: Some(qm.family),
            index: Some(qm.index),
            queried,
            checkpoints,
        });
    }

    // 3. Wait for NVIDIA Aftermath crash-dump callback + native decode (NO recorder lock held!).
    let aftermath_section = if aftermath::is_active() {
        let timeout_ms = std::env::var("OCCAM_FAULT_AFTERMATH_TIMEOUT_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(5_000);
        Some(aftermath::wait_for_crash_dump(
            std::time::Duration::from_millis(timeout_ms),
        ))
    } else {
        None
    };

    // 4. Build report, dump active faulting shader SPIR-V(s), and write fault_report.json atomically.
    let result = recorder().build_and_write_fault_report_with_aftermath(
        device.as_raw(),
        trigger_api,
        trigger_queue.map(|q| q.as_raw()),
        &raw_fault,
        &raw_queues,
        aftermath_section,
    );
    match result {
        Ok((report, path)) => {
            let summary = format_summary(&report);
            eprintln!(
                "[occam-fault] captured VK_ERROR_DEVICE_LOST -> {}",
                path.display()
            );
            eprint!("{summary}");
        }
        Err(e) => {
            eprintln!("[occam-fault] failed to write fault_report.json: {e:#}");
        }
    }
}

fn cstr_array_to_string(arr: &[c_char]) -> String {
    let bytes: Vec<u8> = arr
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[inline]
unsafe fn slice<'a, T>(p: *const T, n: u32) -> &'a [T] {
    if n == 0 || p.is_null() {
        &[]
    } else {
        std::slice::from_raw_parts(p, n as usize)
    }
}

#[inline]
unsafe fn next_fn<T: Copy>(device: vk::Device, name: &CStr) -> Option<T> {
    let p = next_device_proc(device, name)?;
    Some(std::mem::transmute_copy(&p))
}

#[inline]
fn checkpoint_fn_for_cmd(
    device: vk::Device,
    cmd: vk::CommandBuffer,
) -> Option<vk::PFN_vkCmdSetCheckpointNV> {
    if !per_op_checkpoints() {
        return None;
    }
    let ctx = get_device_ctx(device)?;
    let set_cp = ctx.cmd_set_checkpoint_nv?;
    let allowed = ctx
        .cmd_checkpoint_allowed
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(&cmd.as_raw())
        .copied()
        .unwrap_or(true);
    allowed.then_some(set_cp)
}

#[inline]
unsafe fn stamp_and_run<F: FnOnce()>(
    device: vk::Device,
    cmd: vk::CommandBuffer,
    kind: OpKind,
    run: F,
) {
    if !recording_active() {
        run();
        return;
    }
    let op_id = recorder().record_op(device.as_raw(), cmd.as_raw(), kind);
    let set_cp = checkpoint_fn_for_cmd(device, cmd);
    if let Some(f) = set_cp {
        f(
            cmd,
            encode_checkpoint_marker(op_id, false) as usize as *const c_void,
        );
    }
    run();
    if let Some(f) = set_cp {
        f(
            cmd,
            encode_checkpoint_marker(op_id, true) as usize as *const c_void,
        );
    }
}

// ============================================================================
// Lightweight Vulkan Hooks (Zero JSON, Zero SQLite during normal execution)
// ============================================================================

unsafe extern "system" fn fg_vkCreateCommandPool(
    device: vk::Device,
    info: *const vk::CommandPoolCreateInfo<'_>,
    alloc: *const vk::AllocationCallbacks<'_>,
    out: *mut vk::CommandPool,
) -> vk::Result {
    let Some(f) = next_fn::<vk::PFN_vkCreateCommandPool>(device, c"vkCreateCommandPool") else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let r = f(device, info, alloc, out);
    if r == vk::Result::SUCCESS
        && !info.is_null()
        && !out.is_null()
        && let Some(ctx) = get_device_ctx(device)
    {
        ctx.pool_families
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((*out).as_raw(), (*info).queue_family_index);
    }
    r
}

unsafe fn on_allocate_memory_oom(
    device: vk::Device,
    result: vk::Result,
    info: *const vk::MemoryAllocateInfo<'_>,
    win32_last_error: Option<u32>,
    nt_last_status: Option<u32>,
) {
    let caller_stack = capture_caller_stack(2);
    let (allocation_size, memory_type_index, allocate_flags, dedicated_buffer, dedicated_image) =
        if !info.is_null() {
            let i = &*info;
            let mut alloc_flags = None;
            let mut ded_buf = None;
            let mut ded_img = None;
            let mut p = i.p_next;
            let mut hops = 0usize;
            while !p.is_null() && hops < 64 {
                let base = &*p.cast::<vk::BaseInStructure<'_>>();
                if base.s_type == vk::StructureType::MEMORY_ALLOCATE_FLAGS_INFO {
                    let f = &*p.cast::<vk::MemoryAllocateFlagsInfo<'_>>();
                    alloc_flags = Some(f.flags.as_raw());
                } else if base.s_type == vk::StructureType::MEMORY_DEDICATED_ALLOCATE_INFO {
                    let d = &*p.cast::<vk::MemoryDedicatedAllocateInfo<'_>>();
                    if d.buffer != vk::Buffer::null() {
                        ded_buf = Some(d.buffer.as_raw());
                    }
                    if d.image != vk::Image::null() {
                        ded_img = Some(d.image.as_raw());
                    }
                }
                p = base.p_next.cast();
                hops += 1;
            }
            (
                i.allocation_size,
                i.memory_type_index,
                alloc_flags,
                ded_buf,
                ded_img,
            )
        } else {
            (0, 0, None, None, None)
        };

    // Query live VK_EXT_memory_budget usage/budget per heap right at OOM time.
    let mut heap_budgets = Vec::new();
    if let Some(ctx) = get_device_ctx(device) {
        if let Some(get_mp2) = ctx.get_physical_device_memory_properties2 {
            let mut budget_props = vk::PhysicalDeviceMemoryBudgetPropertiesEXT::default();
            let mut mp2 = vk::PhysicalDeviceMemoryProperties2::default();
            if ctx.memory_budget_supported {
                mp2.p_next = (&mut budget_props
                    as *mut vk::PhysicalDeviceMemoryBudgetPropertiesEXT<'_>)
                    .cast();
            }
            get_mp2(ctx.physical_device, &mut mp2);
            let count = mp2.memory_properties.memory_heap_count as usize;
            for idx in 0..count {
                let h = mp2.memory_properties.memory_heaps[idx];
                heap_budgets.push(RawHeapBudget {
                    heap_index: idx as u32,
                    size: h.size,
                    device_local: h.flags.contains(vk::MemoryHeapFlags::DEVICE_LOCAL),
                    budget_queried: ctx.memory_budget_supported,
                    usage: ctx
                        .memory_budget_supported
                        .then_some(budget_props.heap_usage[idx]),
                    budget: ctx
                        .memory_budget_supported
                        .then_some(budget_props.heap_budget[idx]),
                });
            }
        } else if let Some(dispatch) = device_dispatch(device) {
            let mp = dispatch
                .instance
                .get_physical_device_memory_properties(ctx.physical_device);
            for idx in 0..mp.memory_heap_count as usize {
                let h = mp.memory_heaps[idx];
                heap_budgets.push(RawHeapBudget {
                    heap_index: idx as u32,
                    size: h.size,
                    device_local: h.flags.contains(vk::MemoryHeapFlags::DEVICE_LOCAL),
                    budget_queried: false,
                    usage: None,
                    budget: None,
                });
            }
        }
    }

    let raw = RawOomInfo {
        vk_result: result.as_raw(),
        allocation_size,
        memory_type_index,
        allocate_flags,
        dedicated_buffer,
        dedicated_image,
        win32_last_error,
        nt_last_status,
        heap_budgets,
        caller_stack,
    };

    let first_oom = get_device_ctx(device)
        .map(|ctx| !ctx.oom_reported.swap(true, Ordering::SeqCst))
        .unwrap_or(true);
    let mut rec = recorder();
    if first_oom {
        if let Ok((report, path)) = rec.capture_and_write_oom(device.as_raw(), &raw) {
            eprintln!("occam-fault: wrote {}", path.display());
            eprint!("{}", format_oom_summary(&report));
        }
    } else {
        // Record subsequent OOMs into recorder.oom_events without spamming disk/stderr.
        let _ = rec.build_oom_report(device.as_raw(), &raw);
    }
}

unsafe extern "system" fn fg_vkAllocateMemory(
    device: vk::Device,
    info: *const vk::MemoryAllocateInfo<'_>,
    alloc: *const vk::AllocationCallbacks<'_>,
    out: *mut vk::DeviceMemory,
) -> vk::Result {
    let Some(f) = next_fn::<vk::PFN_vkAllocateMemory>(device, c"vkAllocateMemory") else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let r = f(device, info, alloc, out);
    if r == vk::Result::SUCCESS {
        if recording_active() && !info.is_null() && !out.is_null() {
            let i = &*info;
            recorder().on_allocate_memory(
                device.as_raw(),
                (*out).as_raw(),
                i.allocation_size,
                i.memory_type_index,
            );
        }
    } else if r == vk::Result::ERROR_OUT_OF_DEVICE_MEMORY
        || r == vk::Result::ERROR_OUT_OF_HOST_MEMORY
    {
        // Capture GetLastError() + RtlGetLastNtStatus() IMMEDIATELY before any other OS/allocator call!
        let (win32_err, nt_status) = capture_os_last_errors_immediately();
        on_allocate_memory_oom(device, r, info, win32_err, nt_status);
    }
    r
}

unsafe extern "system" fn fg_vkFreeMemory(
    device: vk::Device,
    memory: vk::DeviceMemory,
    alloc: *const vk::AllocationCallbacks<'_>,
) {
    if let Some(f) = next_fn::<vk::PFN_vkFreeMemory>(device, c"vkFreeMemory") {
        f(device, memory, alloc);
    }
    if recording_active() && memory != vk::DeviceMemory::null() {
        recorder().on_free_memory(memory.as_raw());
    }
}

unsafe extern "system" fn fg_vkCreateBuffer(
    device: vk::Device,
    info: *const vk::BufferCreateInfo<'_>,
    alloc: *const vk::AllocationCallbacks<'_>,
    out: *mut vk::Buffer,
) -> vk::Result {
    let Some(f) = next_fn::<vk::PFN_vkCreateBuffer>(device, c"vkCreateBuffer") else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let r = f(device, info, alloc, out);
    if r == vk::Result::SUCCESS && recording_active() && !info.is_null() && !out.is_null() {
        let i = &*info;
        let sparse = i.flags.contains(vk::BufferCreateFlags::SPARSE_BINDING)
            || i.flags.contains(vk::BufferCreateFlags::SPARSE_RESIDENCY);
        recorder().on_create_buffer(
            device.as_raw(),
            (*out).as_raw(),
            i.size,
            i.usage.as_raw(),
            i.flags.as_raw(),
            sparse,
        );
    }
    r
}

unsafe extern "system" fn fg_vkDestroyBuffer(
    device: vk::Device,
    buffer: vk::Buffer,
    alloc: *const vk::AllocationCallbacks<'_>,
) {
    if let Some(f) = next_fn::<vk::PFN_vkDestroyBuffer>(device, c"vkDestroyBuffer") {
        f(device, buffer, alloc);
    }
    if recording_active() && buffer != vk::Buffer::null() {
        recorder().on_destroy_buffer(buffer.as_raw());
    }
}

unsafe extern "system" fn fg_vkBindBufferMemory(
    device: vk::Device,
    buffer: vk::Buffer,
    memory: vk::DeviceMemory,
    offset: vk::DeviceSize,
) -> vk::Result {
    let Some(f) = next_fn::<vk::PFN_vkBindBufferMemory>(device, c"vkBindBufferMemory") else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let r = f(device, buffer, memory, offset);
    if r == vk::Result::SUCCESS && recording_active() {
        recorder().on_bind_buffer_memory(buffer.as_raw(), memory.as_raw(), offset);
    }
    r
}

unsafe fn bind_buffer_memory2_impl(
    device: vk::Device,
    count: u32,
    infos: *const vk::BindBufferMemoryInfo<'_>,
    name: &CStr,
) -> vk::Result {
    let Some(f) = next_fn::<vk::PFN_vkBindBufferMemory2>(device, name) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let r = f(device, count, infos);
    if r == vk::Result::SUCCESS && recording_active() {
        let mut rec = recorder();
        for i in slice(infos, count) {
            rec.on_bind_buffer_memory(i.buffer.as_raw(), i.memory.as_raw(), i.memory_offset);
        }
    }
    r
}

unsafe extern "system" fn fg_vkBindBufferMemory2(
    device: vk::Device,
    count: u32,
    infos: *const vk::BindBufferMemoryInfo<'_>,
) -> vk::Result {
    bind_buffer_memory2_impl(device, count, infos, c"vkBindBufferMemory2")
}

unsafe extern "system" fn fg_vkBindBufferMemory2KHR(
    device: vk::Device,
    count: u32,
    infos: *const vk::BindBufferMemoryInfo<'_>,
) -> vk::Result {
    bind_buffer_memory2_impl(device, count, infos, c"vkBindBufferMemory2KHR")
}

unsafe fn get_bda_impl(
    device: vk::Device,
    info: *const vk::BufferDeviceAddressInfo<'_>,
    name: &CStr,
) -> vk::DeviceAddress {
    let Some(f) = next_fn::<vk::PFN_vkGetBufferDeviceAddress>(device, name) else {
        return 0;
    };
    let addr = f(device, info);
    if addr != 0 && recording_active() && !info.is_null() {
        recorder().on_buffer_device_address((*info).buffer.as_raw(), addr);
    }
    addr
}

unsafe extern "system" fn fg_vkGetBufferDeviceAddress(
    device: vk::Device,
    info: *const vk::BufferDeviceAddressInfo<'_>,
) -> vk::DeviceAddress {
    get_bda_impl(device, info, c"vkGetBufferDeviceAddress")
}

unsafe extern "system" fn fg_vkGetBufferDeviceAddressKHR(
    device: vk::Device,
    info: *const vk::BufferDeviceAddressInfo<'_>,
) -> vk::DeviceAddress {
    get_bda_impl(device, info, c"vkGetBufferDeviceAddressKHR")
}

unsafe extern "system" fn fg_vkGetBufferDeviceAddressEXT(
    device: vk::Device,
    info: *const vk::BufferDeviceAddressInfo<'_>,
) -> vk::DeviceAddress {
    get_bda_impl(device, info, c"vkGetBufferDeviceAddressEXT")
}

unsafe extern "system" fn fg_vkCreateImage(
    device: vk::Device,
    info: *const vk::ImageCreateInfo<'_>,
    alloc: *const vk::AllocationCallbacks<'_>,
    out: *mut vk::Image,
) -> vk::Result {
    let Some(f) = next_fn::<vk::PFN_vkCreateImage>(device, c"vkCreateImage") else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let r = f(device, info, alloc, out);
    if r == vk::Result::SUCCESS && recording_active() && !info.is_null() && !out.is_null() {
        let i = &*info;
        recorder().on_create_image(
            device.as_raw(),
            (*out).as_raw(),
            i.format.as_raw(),
            [i.extent.width, i.extent.height, i.extent.depth],
            i.usage.as_raw(),
            i.flags.as_raw(),
        );
    }
    r
}

unsafe extern "system" fn fg_vkDestroyImage(
    device: vk::Device,
    image: vk::Image,
    alloc: *const vk::AllocationCallbacks<'_>,
) {
    if let Some(f) = next_fn::<vk::PFN_vkDestroyImage>(device, c"vkDestroyImage") {
        f(device, image, alloc);
    }
    if recording_active() && image != vk::Image::null() {
        recorder().on_destroy_image(image.as_raw());
    }
}

unsafe extern "system" fn fg_vkBindImageMemory(
    device: vk::Device,
    image: vk::Image,
    memory: vk::DeviceMemory,
    offset: vk::DeviceSize,
) -> vk::Result {
    let Some(f) = next_fn::<vk::PFN_vkBindImageMemory>(device, c"vkBindImageMemory") else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let r = f(device, image, memory, offset);
    if r == vk::Result::SUCCESS && recording_active() {
        recorder().on_bind_image_memory(image.as_raw(), memory.as_raw(), offset);
    }
    r
}

unsafe fn bind_image_memory2_impl(
    device: vk::Device,
    count: u32,
    infos: *const vk::BindImageMemoryInfo<'_>,
    name: &CStr,
) -> vk::Result {
    let Some(f) = next_fn::<vk::PFN_vkBindImageMemory2>(device, name) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let r = f(device, count, infos);
    if r == vk::Result::SUCCESS && recording_active() {
        let mut rec = recorder();
        for i in slice(infos, count) {
            rec.on_bind_image_memory(i.image.as_raw(), i.memory.as_raw(), i.memory_offset);
        }
    }
    r
}

unsafe extern "system" fn fg_vkBindImageMemory2(
    device: vk::Device,
    count: u32,
    infos: *const vk::BindImageMemoryInfo<'_>,
) -> vk::Result {
    bind_image_memory2_impl(device, count, infos, c"vkBindImageMemory2")
}

unsafe extern "system" fn fg_vkBindImageMemory2KHR(
    device: vk::Device,
    count: u32,
    infos: *const vk::BindImageMemoryInfo<'_>,
) -> vk::Result {
    bind_image_memory2_impl(device, count, infos, c"vkBindImageMemory2KHR")
}

unsafe extern "system" fn fg_vkSetDebugUtilsObjectNameEXT(
    device: vk::Device,
    info: *const vk::DebugUtilsObjectNameInfoEXT<'_>,
) -> vk::Result {
    // VK_EXT_debug_utils is an instance extension, so some loaders/ICDs only resolve
    // vkSetDebugUtilsObjectNameEXT via vkGetInstanceProcAddr rather than vkGetDeviceProcAddr.
    let next_pfn =
        next_fn::<vk::PFN_vkSetDebugUtilsObjectNameEXT>(device, c"vkSetDebugUtilsObjectNameEXT")
            .or_else(|| {
                let d = device_dispatch(device)?;
                let p = next_instance_proc(d.instance.handle(), c"vkSetDebugUtilsObjectNameEXT")?;
                Some(std::mem::transmute_copy(&p))
            });
    let r = match next_pfn {
        Some(f) => f(device, info),
        None => vk::Result::SUCCESS,
    };
    if r == vk::Result::SUCCESS && recording_active() && !info.is_null() {
        let i = &*info;
        if !i.p_object_name.is_null() && i.object_handle != 0 {
            let name = CStr::from_ptr(i.p_object_name)
                .to_string_lossy()
                .into_owned();
            if aftermath::is_active() {
                aftermath::update_shader_debug_name(i.object_handle, &name);
            }
            recorder().set_debug_name(i.object_handle, name);
        }
    }
    r
}

// ---- Shaders & Pipelines ----

unsafe extern "system" fn fg_vkCreateShaderModule(
    device: vk::Device,
    info: *const vk::ShaderModuleCreateInfo<'_>,
    alloc: *const vk::AllocationCallbacks<'_>,
    out: *mut vk::ShaderModule,
) -> vk::Result {
    let Some(f) = next_fn::<vk::PFN_vkCreateShaderModule>(device, c"vkCreateShaderModule") else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let r = f(device, info, alloc, out);
    if r == vk::Result::SUCCESS && recording_active() && !info.is_null() && !out.is_null() {
        let i = &*info;
        let code = if i.code_size > 0 && !i.p_code.is_null() {
            std::slice::from_raw_parts(i.p_code.cast::<u8>(), i.code_size)
        } else {
            &[]
        };
        let blake3 = recorder().on_create_shader(
            device.as_raw(),
            (*out).as_raw(),
            ShaderKind::Module,
            0,
            String::new(),
            vk::ShaderCodeTypeEXT::SPIRV.as_raw() as u32,
            code,
        );
        if aftermath::is_active() && !code.is_empty() {
            aftermath::register_spirv((*out).as_raw(), "", "", None, &blake3, code);
        }
    }
    r
}

unsafe extern "system" fn fg_vkDestroyShaderModule(
    device: vk::Device,
    shader: vk::ShaderModule,
    alloc: *const vk::AllocationCallbacks<'_>,
) {
    if let Some(f) = next_fn::<vk::PFN_vkDestroyShaderModule>(device, c"vkDestroyShaderModule") {
        f(device, shader, alloc);
    }
    if recording_active() && shader != vk::ShaderModule::null() {
        recorder().on_destroy_shader(shader.as_raw());
    }
}

unsafe extern "system" fn fg_vkCreateShadersEXT(
    device: vk::Device,
    count: u32,
    infos: *const vk::ShaderCreateInfoEXT<'_>,
    alloc: *const vk::AllocationCallbacks<'_>,
    out: *mut vk::ShaderEXT,
) -> vk::Result {
    let Some(f) = next_fn::<vk::PFN_vkCreateShadersEXT>(device, c"vkCreateShadersEXT") else {
        return vk::Result::ERROR_EXTENSION_NOT_PRESENT;
    };
    let r = f(device, count, infos, alloc, out);
    if recording_active() && !infos.is_null() && !out.is_null() {
        let mut rec = recorder();
        for (i, &sh) in slice(infos, count).iter().zip(slice(out, count)) {
            if sh == vk::ShaderEXT::null() {
                continue;
            }
            let code = if i.code_size > 0 && !i.p_code.is_null() {
                std::slice::from_raw_parts(i.p_code.cast::<u8>(), i.code_size)
            } else {
                &[]
            };
            let entry = if i.p_name.is_null() {
                String::new()
            } else {
                CStr::from_ptr(i.p_name).to_string_lossy().into_owned()
            };
            let blake3 = rec.on_create_shader(
                device.as_raw(),
                sh.as_raw(),
                ShaderKind::Object,
                i.stage.as_raw(),
                entry.clone(),
                i.code_type.as_raw() as u32,
                code,
            );
            if aftermath::is_active()
                && i.code_type == vk::ShaderCodeTypeEXT::SPIRV
                && !code.is_empty()
            {
                let stage_s = shader_stage_name(i.stage.as_raw());
                aftermath::register_spirv(sh.as_raw(), &stage_s, &entry, None, &blake3, code);
            }
        }
    }
    r
}

unsafe extern "system" fn fg_vkDestroyShaderEXT(
    device: vk::Device,
    shader: vk::ShaderEXT,
    alloc: *const vk::AllocationCallbacks<'_>,
) {
    if let Some(f) = next_fn::<vk::PFN_vkDestroyShaderEXT>(device, c"vkDestroyShaderEXT") {
        f(device, shader, alloc);
    }
    if recording_active() && shader != vk::ShaderEXT::null() {
        recorder().on_destroy_shader(shader.as_raw());
    }
}

unsafe extern "system" fn fg_vkCreateComputePipelines(
    device: vk::Device,
    cache: vk::PipelineCache,
    count: u32,
    infos: *const vk::ComputePipelineCreateInfo<'_>,
    alloc: *const vk::AllocationCallbacks<'_>,
    out: *mut vk::Pipeline,
) -> vk::Result {
    let Some(f) = next_fn::<vk::PFN_vkCreateComputePipelines>(device, c"vkCreateComputePipelines")
    else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let r = f(device, cache, count, infos, alloc, out);
    if recording_active() && !infos.is_null() && !out.is_null() {
        let mut rec = recorder();
        for (i, &pipe) in slice(infos, count).iter().zip(slice(out, count)) {
            if pipe == vk::Pipeline::null() {
                continue;
            }
            let entry = if i.stage.p_name.is_null() {
                String::new()
            } else {
                CStr::from_ptr(i.stage.p_name)
                    .to_string_lossy()
                    .into_owned()
            };
            if aftermath::is_active() {
                let stage_s = shader_stage_name(i.stage.stage.as_raw());
                aftermath::update_shader_stage_entry(i.stage.module.as_raw(), &stage_s, &entry);
            }
            rec.on_create_pipeline(
                device.as_raw(),
                pipe.as_raw(),
                vk::PipelineBindPoint::COMPUTE.as_raw() as u32,
                vec![(i.stage.stage.as_raw(), i.stage.module.as_raw(), entry)],
            );
        }
    }
    r
}

unsafe extern "system" fn fg_vkCreateGraphicsPipelines(
    device: vk::Device,
    cache: vk::PipelineCache,
    count: u32,
    infos: *const vk::GraphicsPipelineCreateInfo<'_>,
    alloc: *const vk::AllocationCallbacks<'_>,
    out: *mut vk::Pipeline,
) -> vk::Result {
    let Some(f) =
        next_fn::<vk::PFN_vkCreateGraphicsPipelines>(device, c"vkCreateGraphicsPipelines")
    else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let r = f(device, cache, count, infos, alloc, out);
    if recording_active() && !infos.is_null() && !out.is_null() {
        let mut rec = recorder();
        for (i, &pipe) in slice(infos, count).iter().zip(slice(out, count)) {
            if pipe == vk::Pipeline::null() {
                continue;
            }
            let stages: Vec<(u32, u64, String)> = slice(i.p_stages, i.stage_count)
                .iter()
                .map(|s| {
                    let entry = if s.p_name.is_null() {
                        String::new()
                    } else {
                        CStr::from_ptr(s.p_name).to_string_lossy().into_owned()
                    };
                    if aftermath::is_active() {
                        let stage_s = shader_stage_name(s.stage.as_raw());
                        aftermath::update_shader_stage_entry(s.module.as_raw(), &stage_s, &entry);
                    }
                    (s.stage.as_raw(), s.module.as_raw(), entry)
                })
                .collect();
            rec.on_create_pipeline(
                device.as_raw(),
                pipe.as_raw(),
                vk::PipelineBindPoint::GRAPHICS.as_raw() as u32,
                stages,
            );
        }
    }
    r
}

unsafe extern "system" fn fg_vkDestroyPipeline(
    device: vk::Device,
    pipeline: vk::Pipeline,
    alloc: *const vk::AllocationCallbacks<'_>,
) {
    if let Some(f) = next_fn::<vk::PFN_vkDestroyPipeline>(device, c"vkDestroyPipeline") {
        f(device, pipeline, alloc);
    }
    if recording_active() && pipeline != vk::Pipeline::null() {
        recorder().on_destroy_pipeline(pipeline.as_raw());
    }
}

// ---- Command Buffer Recording ----

unsafe extern "system" fn fg_vkBeginCommandBuffer(
    cmd: vk::CommandBuffer,
    info: *const vk::CommandBufferBeginInfo<'_>,
) -> vk::Result {
    let Some(d) = command_dispatch(cmd) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let r = (d.table.fp_v1_0().begin_command_buffer)(cmd, info);
    if r == vk::Result::SUCCESS && recording_active() {
        recorder().on_begin_command_buffer(d.table.handle().as_raw(), cmd.as_raw());
    }
    r
}

unsafe extern "system" fn fg_vkEndCommandBuffer(cmd: vk::CommandBuffer) -> vk::Result {
    let Some(d) = command_dispatch(cmd) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let r = (d.table.fp_v1_0().end_command_buffer)(cmd);
    if r == vk::Result::SUCCESS && recording_active() {
        recorder().on_end_command_buffer(cmd.as_raw());
    }
    r
}

unsafe extern "system" fn fg_vkResetCommandBuffer(
    cmd: vk::CommandBuffer,
    flags: vk::CommandBufferResetFlags,
) -> vk::Result {
    let Some(d) = command_dispatch(cmd) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let r = (d.table.fp_v1_0().reset_command_buffer)(cmd, flags);
    if r == vk::Result::SUCCESS && recording_active() {
        recorder().on_reset_command_buffer(cmd.as_raw());
    }
    r
}

unsafe extern "system" fn fg_vkResetCommandPool(
    device: vk::Device,
    pool: vk::CommandPool,
    flags: vk::CommandPoolResetFlags,
) -> vk::Result {
    let Some(d) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let r = (d.table.fp_v1_0().reset_command_pool)(device, pool, flags);
    if r == vk::Result::SUCCESS && recording_active() {
        let mut rec = recorder();
        for cmd in crate::pool_commands(device, pool) {
            rec.on_reset_command_buffer(cmd.as_raw());
        }
    }
    r
}

unsafe extern "system" fn fg_vkCmdBindPipeline(
    cmd: vk::CommandBuffer,
    bind_point: vk::PipelineBindPoint,
    pipeline: vk::Pipeline,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    if recording_active() {
        recorder().on_bind_pipeline(cmd.as_raw(), bind_point.as_raw() as u32, pipeline.as_raw());
    }
    (d.table.fp_v1_0().cmd_bind_pipeline)(cmd, bind_point, pipeline);
}

unsafe extern "system" fn fg_vkCmdBindShadersEXT(
    cmd: vk::CommandBuffer,
    stage_count: u32,
    p_stages: *const vk::ShaderStageFlags,
    p_shaders: *const vk::ShaderEXT,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    let Some(f) = get_device_ctx(d.table.handle()).and_then(|c| c.fns.cmd_bind_shaders_ext) else {
        return;
    };
    if recording_active() {
        let stages: Vec<u32> = slice(p_stages, stage_count)
            .iter()
            .map(|s| s.as_raw())
            .collect();
        let shaders: Vec<u64> = if p_shaders.is_null() {
            vec![0u64; stage_count as usize]
        } else {
            slice(p_shaders, stage_count)
                .iter()
                .map(|s| s.as_raw())
                .collect()
        };
        recorder().on_bind_shaders(cmd.as_raw(), &stages, &shaders);
    }
    f(cmd, stage_count, p_stages, p_shaders);
}

unsafe extern "system" fn fg_vkCmdPushConstants(
    cmd: vk::CommandBuffer,
    layout: vk::PipelineLayout,
    stages: vk::ShaderStageFlags,
    offset: u32,
    size: u32,
    values: *const c_void,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    if recording_active() && size > 0 && !values.is_null() {
        let data = std::slice::from_raw_parts(values.cast::<u8>(), size as usize);
        recorder().on_push_constants(cmd.as_raw(), stages.as_raw(), offset, data);
    }
    (d.table.fp_v1_0().cmd_push_constants)(cmd, layout, stages, offset, size, values);
}

unsafe fn push_constants2_impl(
    cmd: vk::CommandBuffer,
    info: *const vk::PushConstantsInfoKHR<'_>,
    name: &CStr,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    let Some(f) = get_device_ctx(d.table.handle())
        .and_then(|c| c.fns.cmd_push_constants2)
        .or_else(|| next_fn::<vk::PFN_vkCmdPushConstants2KHR>(d.table.handle(), name))
    else {
        return;
    };
    if recording_active() && !info.is_null() {
        let i = &*info;
        if i.size > 0 && !i.p_values.is_null() {
            let data = std::slice::from_raw_parts(i.p_values.cast::<u8>(), i.size as usize);
            recorder().on_push_constants(cmd.as_raw(), i.stage_flags.as_raw(), i.offset, data);
        }
    }
    f(cmd, info);
}

unsafe extern "system" fn fg_vkCmdPushConstants2(
    cmd: vk::CommandBuffer,
    info: *const vk::PushConstantsInfoKHR<'_>,
) {
    push_constants2_impl(cmd, info, c"vkCmdPushConstants2");
}

unsafe extern "system" fn fg_vkCmdPushConstants2KHR(
    cmd: vk::CommandBuffer,
    info: *const vk::PushConstantsInfoKHR<'_>,
) {
    push_constants2_impl(cmd, info, c"vkCmdPushConstants2KHR");
}

unsafe extern "system" fn fg_vkCmdBindDescriptorBuffersEXT(
    cmd: vk::CommandBuffer,
    count: u32,
    infos: *const vk::DescriptorBufferBindingInfoEXT<'_>,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    let Some(f) =
        get_device_ctx(d.table.handle()).and_then(|c| c.fns.cmd_bind_descriptor_buffers_ext)
    else {
        return;
    };
    if recording_active() {
        let addrs: Vec<u64> = slice(infos, count).iter().map(|i| i.address).collect();
        recorder().on_bind_descriptor_buffers(cmd.as_raw(), &addrs);
    }
    f(cmd, count, infos);
}

unsafe extern "system" fn fg_vkCmdExecuteCommands(
    cmd: vk::CommandBuffer,
    count: u32,
    buffers: *const vk::CommandBuffer,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    if recording_active() {
        let raw: Vec<u64> = slice(buffers, count).iter().map(|b| b.as_raw()).collect();
        recorder().on_execute_commands(cmd.as_raw(), &raw);
    }
    (d.table.fp_v1_0().cmd_execute_commands)(cmd, count, buffers);
}

// ---- Checkpointed GPU Ops (Enter + Op + Leave) ----

unsafe extern "system" fn fg_vkCmdDispatch(cmd: vk::CommandBuffer, x: u32, y: u32, z: u32) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    stamp_and_run(
        d.table.handle(),
        cmd,
        OpKind::Dispatch { groups: [x, y, z] },
        || {
            (d.table.fp_v1_0().cmd_dispatch)(cmd, x, y, z);
        },
    );
}

unsafe extern "system" fn fg_vkCmdDispatchIndirect(
    cmd: vk::CommandBuffer,
    buffer: vk::Buffer,
    offset: vk::DeviceSize,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    stamp_and_run(
        d.table.handle(),
        cmd,
        OpKind::DispatchIndirect {
            buffer: buffer.as_raw(),
            offset,
        },
        || {
            (d.table.fp_v1_0().cmd_dispatch_indirect)(cmd, buffer, offset);
        },
    );
}

unsafe fn dispatch_base_impl(
    cmd: vk::CommandBuffer,
    bx: u32,
    by: u32,
    bz: u32,
    x: u32,
    y: u32,
    z: u32,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    let Some(f) = get_device_ctx(d.table.handle()).and_then(|c| c.fns.cmd_dispatch_base) else {
        return;
    };
    stamp_and_run(
        d.table.handle(),
        cmd,
        OpKind::DispatchBase {
            base: [bx, by, bz],
            groups: [x, y, z],
        },
        || f(cmd, bx, by, bz, x, y, z),
    );
}

unsafe extern "system" fn fg_vkCmdDispatchBase(
    cmd: vk::CommandBuffer,
    bx: u32,
    by: u32,
    bz: u32,
    x: u32,
    y: u32,
    z: u32,
) {
    dispatch_base_impl(cmd, bx, by, bz, x, y, z);
}

unsafe extern "system" fn fg_vkCmdDispatchBaseKHR(
    cmd: vk::CommandBuffer,
    bx: u32,
    by: u32,
    bz: u32,
    x: u32,
    y: u32,
    z: u32,
) {
    dispatch_base_impl(cmd, bx, by, bz, x, y, z);
}

unsafe extern "system" fn fg_vkCmdDraw(
    cmd: vk::CommandBuffer,
    vertices: u32,
    instances: u32,
    first_vertex: u32,
    first_instance: u32,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    stamp_and_run(
        d.table.handle(),
        cmd,
        OpKind::Draw {
            vertices,
            instances,
            first_vertex,
            first_instance,
        },
        || (d.table.fp_v1_0().cmd_draw)(cmd, vertices, instances, first_vertex, first_instance),
    );
}

unsafe extern "system" fn fg_vkCmdDrawIndexed(
    cmd: vk::CommandBuffer,
    indices: u32,
    instances: u32,
    first_index: u32,
    vertex_offset: i32,
    first_instance: u32,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    stamp_and_run(
        d.table.handle(),
        cmd,
        OpKind::DrawIndexed {
            indices,
            instances,
            first_index,
            vertex_offset,
            first_instance,
        },
        || {
            (d.table.fp_v1_0().cmd_draw_indexed)(
                cmd,
                indices,
                instances,
                first_index,
                vertex_offset,
                first_instance,
            );
        },
    );
}

unsafe extern "system" fn fg_vkCmdDrawIndirect(
    cmd: vk::CommandBuffer,
    buffer: vk::Buffer,
    offset: vk::DeviceSize,
    count: u32,
    stride: u32,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    stamp_and_run(
        d.table.handle(),
        cmd,
        OpKind::DrawIndirect {
            buffer: buffer.as_raw(),
            offset,
            count,
            stride,
        },
        || (d.table.fp_v1_0().cmd_draw_indirect)(cmd, buffer, offset, count, stride),
    );
}

unsafe extern "system" fn fg_vkCmdDrawIndexedIndirect(
    cmd: vk::CommandBuffer,
    buffer: vk::Buffer,
    offset: vk::DeviceSize,
    count: u32,
    stride: u32,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    stamp_and_run(
        d.table.handle(),
        cmd,
        OpKind::DrawIndexedIndirect {
            buffer: buffer.as_raw(),
            offset,
            count,
            stride,
        },
        || (d.table.fp_v1_0().cmd_draw_indexed_indirect)(cmd, buffer, offset, count, stride),
    );
}

/// The arguments of `vkCmdDraw[Indexed]IndirectCount` after the command buffer.
struct IndirectCount {
    buffer: vk::Buffer,
    offset: vk::DeviceSize,
    count_buffer: vk::Buffer,
    count_offset: vk::DeviceSize,
    max_count: u32,
    stride: u32,
}

unsafe fn draw_indirect_count_impl(cmd: vk::CommandBuffer, args: IndirectCount, indexed: bool) {
    let IndirectCount {
        buffer,
        offset,
        count_buffer,
        count_offset,
        max_count,
        stride,
    } = args;
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    let Some(ctx) = get_device_ctx(d.table.handle()) else {
        return;
    };
    let f = if indexed {
        ctx.fns.cmd_draw_indexed_indirect_count
    } else {
        ctx.fns.cmd_draw_indirect_count
    };
    let Some(f) = f else {
        return;
    };
    let kind = if indexed {
        OpKind::DrawIndexedIndirectCount {
            buffer: buffer.as_raw(),
            offset,
            count_buffer: count_buffer.as_raw(),
            count_offset,
            max_count,
            stride,
        }
    } else {
        OpKind::DrawIndirectCount {
            buffer: buffer.as_raw(),
            offset,
            count_buffer: count_buffer.as_raw(),
            count_offset,
            max_count,
            stride,
        }
    };
    stamp_and_run(d.table.handle(), cmd, kind, || {
        f(
            cmd,
            buffer,
            offset,
            count_buffer,
            count_offset,
            max_count,
            stride,
        );
    });
}

unsafe extern "system" fn fg_vkCmdDrawIndirectCount(
    cmd: vk::CommandBuffer,
    buffer: vk::Buffer,
    offset: vk::DeviceSize,
    count_buffer: vk::Buffer,
    count_offset: vk::DeviceSize,
    max_count: u32,
    stride: u32,
) {
    draw_indirect_count_impl(
        cmd,
        IndirectCount {
            buffer,
            offset,
            count_buffer,
            count_offset,
            max_count,
            stride,
        },
        false,
    );
}

unsafe extern "system" fn fg_vkCmdDrawIndirectCountKHR(
    cmd: vk::CommandBuffer,
    buffer: vk::Buffer,
    offset: vk::DeviceSize,
    count_buffer: vk::Buffer,
    count_offset: vk::DeviceSize,
    max_count: u32,
    stride: u32,
) {
    draw_indirect_count_impl(
        cmd,
        IndirectCount {
            buffer,
            offset,
            count_buffer,
            count_offset,
            max_count,
            stride,
        },
        false,
    );
}

unsafe extern "system" fn fg_vkCmdDrawIndexedIndirectCount(
    cmd: vk::CommandBuffer,
    buffer: vk::Buffer,
    offset: vk::DeviceSize,
    count_buffer: vk::Buffer,
    count_offset: vk::DeviceSize,
    max_count: u32,
    stride: u32,
) {
    draw_indirect_count_impl(
        cmd,
        IndirectCount {
            buffer,
            offset,
            count_buffer,
            count_offset,
            max_count,
            stride,
        },
        true,
    );
}

unsafe extern "system" fn fg_vkCmdDrawIndexedIndirectCountKHR(
    cmd: vk::CommandBuffer,
    buffer: vk::Buffer,
    offset: vk::DeviceSize,
    count_buffer: vk::Buffer,
    count_offset: vk::DeviceSize,
    max_count: u32,
    stride: u32,
) {
    draw_indirect_count_impl(
        cmd,
        IndirectCount {
            buffer,
            offset,
            count_buffer,
            count_offset,
            max_count,
            stride,
        },
        true,
    );
}

unsafe extern "system" fn fg_vkCmdDrawMeshTasksEXT(cmd: vk::CommandBuffer, x: u32, y: u32, z: u32) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    let Some(f) = get_device_ctx(d.table.handle()).and_then(|c| c.fns.cmd_draw_mesh_tasks_ext)
    else {
        return;
    };
    stamp_and_run(
        d.table.handle(),
        cmd,
        OpKind::DrawMeshTasks { groups: [x, y, z] },
        || f(cmd, x, y, z),
    );
}

unsafe extern "system" fn fg_vkCmdDrawMeshTasksIndirectEXT(
    cmd: vk::CommandBuffer,
    buffer: vk::Buffer,
    offset: vk::DeviceSize,
    count: u32,
    stride: u32,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    let Some(f) =
        get_device_ctx(d.table.handle()).and_then(|c| c.fns.cmd_draw_mesh_tasks_indirect_ext)
    else {
        return;
    };
    stamp_and_run(
        d.table.handle(),
        cmd,
        OpKind::DrawMeshTasksIndirect {
            buffer: buffer.as_raw(),
            offset,
            count,
            stride,
        },
        || f(cmd, buffer, offset, count, stride),
    );
}

unsafe extern "system" fn fg_vkCmdDrawMeshTasksIndirectCountEXT(
    cmd: vk::CommandBuffer,
    buffer: vk::Buffer,
    offset: vk::DeviceSize,
    count_buffer: vk::Buffer,
    count_offset: vk::DeviceSize,
    max_count: u32,
    stride: u32,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    let Some(f) =
        get_device_ctx(d.table.handle()).and_then(|c| c.fns.cmd_draw_mesh_tasks_indirect_count_ext)
    else {
        return;
    };
    stamp_and_run(
        d.table.handle(),
        cmd,
        OpKind::DrawMeshTasksIndirectCount {
            buffer: buffer.as_raw(),
            offset,
            count_buffer: count_buffer.as_raw(),
            count_offset,
            max_count,
            stride,
        },
        || {
            f(
                cmd,
                buffer,
                offset,
                count_buffer,
                count_offset,
                max_count,
                stride,
            )
        },
    );
}

unsafe extern "system" fn fg_vkCmdCopyBuffer(
    cmd: vk::CommandBuffer,
    src: vk::Buffer,
    dst: vk::Buffer,
    count: u32,
    regions: *const vk::BufferCopy,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    let first = slice(regions, count).first().copied();
    stamp_and_run(
        d.table.handle(),
        cmd,
        OpKind::CopyBuffer {
            src: src.as_raw(),
            dst: dst.as_raw(),
            regions: count,
            first_src_offset: first.map_or(0, |r| r.src_offset),
            first_dst_offset: first.map_or(0, |r| r.dst_offset),
            first_size: first.map_or(0, |r| r.size),
        },
        || (d.table.fp_v1_0().cmd_copy_buffer)(cmd, src, dst, count, regions),
    );
}

unsafe fn copy_buffer2_impl(
    cmd: vk::CommandBuffer,
    info: *const vk::CopyBufferInfo2<'_>,
    _name: &CStr,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    let Some(f) = get_device_ctx(d.table.handle()).and_then(|c| c.fns.cmd_copy_buffer2) else {
        return;
    };
    let i = &*info;
    let first = slice(i.p_regions, i.region_count).first();
    stamp_and_run(
        d.table.handle(),
        cmd,
        OpKind::CopyBuffer {
            src: i.src_buffer.as_raw(),
            dst: i.dst_buffer.as_raw(),
            regions: i.region_count,
            first_src_offset: first.map_or(0, |r| r.src_offset),
            first_dst_offset: first.map_or(0, |r| r.dst_offset),
            first_size: first.map_or(0, |r| r.size),
        },
        || f(cmd, info),
    );
}

unsafe extern "system" fn fg_vkCmdCopyBuffer2(
    cmd: vk::CommandBuffer,
    info: *const vk::CopyBufferInfo2<'_>,
) {
    copy_buffer2_impl(cmd, info, c"vkCmdCopyBuffer2");
}

unsafe extern "system" fn fg_vkCmdCopyBuffer2KHR(
    cmd: vk::CommandBuffer,
    info: *const vk::CopyBufferInfo2<'_>,
) {
    copy_buffer2_impl(cmd, info, c"vkCmdCopyBuffer2KHR");
}

unsafe extern "system" fn fg_vkCmdCopyImage(
    cmd: vk::CommandBuffer,
    src: vk::Image,
    src_layout: vk::ImageLayout,
    dst: vk::Image,
    dst_layout: vk::ImageLayout,
    count: u32,
    regions: *const vk::ImageCopy,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    stamp_and_run(
        d.table.handle(),
        cmd,
        OpKind::CopyImage {
            src: src.as_raw(),
            dst: dst.as_raw(),
            regions: count,
        },
        || {
            (d.table.fp_v1_0().cmd_copy_image)(
                cmd, src, src_layout, dst, dst_layout, count, regions,
            )
        },
    );
}

unsafe fn copy_image2_impl(
    cmd: vk::CommandBuffer,
    info: *const vk::CopyImageInfo2<'_>,
    _name: &CStr,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    let Some(f) = get_device_ctx(d.table.handle()).and_then(|c| c.fns.cmd_copy_image2) else {
        return;
    };
    let i = &*info;
    stamp_and_run(
        d.table.handle(),
        cmd,
        OpKind::CopyImage {
            src: i.src_image.as_raw(),
            dst: i.dst_image.as_raw(),
            regions: i.region_count,
        },
        || f(cmd, info),
    );
}

unsafe extern "system" fn fg_vkCmdCopyImage2(
    cmd: vk::CommandBuffer,
    info: *const vk::CopyImageInfo2<'_>,
) {
    copy_image2_impl(cmd, info, c"vkCmdCopyImage2");
}

unsafe extern "system" fn fg_vkCmdCopyImage2KHR(
    cmd: vk::CommandBuffer,
    info: *const vk::CopyImageInfo2<'_>,
) {
    copy_image2_impl(cmd, info, c"vkCmdCopyImage2KHR");
}

unsafe extern "system" fn fg_vkCmdCopyBufferToImage(
    cmd: vk::CommandBuffer,
    src: vk::Buffer,
    dst: vk::Image,
    dst_layout: vk::ImageLayout,
    count: u32,
    regions: *const vk::BufferImageCopy,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    stamp_and_run(
        d.table.handle(),
        cmd,
        OpKind::CopyBufferToImage {
            src: src.as_raw(),
            dst: dst.as_raw(),
            regions: count,
        },
        || {
            (d.table.fp_v1_0().cmd_copy_buffer_to_image)(cmd, src, dst, dst_layout, count, regions);
        },
    );
}

unsafe fn copy_buf_to_img2_impl(
    cmd: vk::CommandBuffer,
    info: *const vk::CopyBufferToImageInfo2<'_>,
    _name: &CStr,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    let Some(f) = get_device_ctx(d.table.handle()).and_then(|c| c.fns.cmd_copy_buffer_to_image2)
    else {
        return;
    };
    let i = &*info;
    stamp_and_run(
        d.table.handle(),
        cmd,
        OpKind::CopyBufferToImage {
            src: i.src_buffer.as_raw(),
            dst: i.dst_image.as_raw(),
            regions: i.region_count,
        },
        || f(cmd, info),
    );
}

unsafe extern "system" fn fg_vkCmdCopyBufferToImage2(
    cmd: vk::CommandBuffer,
    info: *const vk::CopyBufferToImageInfo2<'_>,
) {
    copy_buf_to_img2_impl(cmd, info, c"vkCmdCopyBufferToImage2");
}

unsafe extern "system" fn fg_vkCmdCopyBufferToImage2KHR(
    cmd: vk::CommandBuffer,
    info: *const vk::CopyBufferToImageInfo2<'_>,
) {
    copy_buf_to_img2_impl(cmd, info, c"vkCmdCopyBufferToImage2KHR");
}

unsafe extern "system" fn fg_vkCmdCopyImageToBuffer(
    cmd: vk::CommandBuffer,
    src: vk::Image,
    src_layout: vk::ImageLayout,
    dst: vk::Buffer,
    count: u32,
    regions: *const vk::BufferImageCopy,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    stamp_and_run(
        d.table.handle(),
        cmd,
        OpKind::CopyImageToBuffer {
            src: src.as_raw(),
            dst: dst.as_raw(),
            regions: count,
        },
        || {
            (d.table.fp_v1_0().cmd_copy_image_to_buffer)(cmd, src, src_layout, dst, count, regions);
        },
    );
}

unsafe fn copy_img_to_buf2_impl(
    cmd: vk::CommandBuffer,
    info: *const vk::CopyImageToBufferInfo2<'_>,
    _name: &CStr,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    let Some(f) = get_device_ctx(d.table.handle()).and_then(|c| c.fns.cmd_copy_image_to_buffer2)
    else {
        return;
    };
    let i = &*info;
    stamp_and_run(
        d.table.handle(),
        cmd,
        OpKind::CopyImageToBuffer {
            src: i.src_image.as_raw(),
            dst: i.dst_buffer.as_raw(),
            regions: i.region_count,
        },
        || f(cmd, info),
    );
}

unsafe extern "system" fn fg_vkCmdCopyImageToBuffer2(
    cmd: vk::CommandBuffer,
    info: *const vk::CopyImageToBufferInfo2<'_>,
) {
    copy_img_to_buf2_impl(cmd, info, c"vkCmdCopyImageToBuffer2");
}

unsafe extern "system" fn fg_vkCmdCopyImageToBuffer2KHR(
    cmd: vk::CommandBuffer,
    info: *const vk::CopyImageToBufferInfo2<'_>,
) {
    copy_img_to_buf2_impl(cmd, info, c"vkCmdCopyImageToBuffer2KHR");
}

unsafe extern "system" fn fg_vkCmdBlitImage(
    cmd: vk::CommandBuffer,
    src: vk::Image,
    src_layout: vk::ImageLayout,
    dst: vk::Image,
    dst_layout: vk::ImageLayout,
    count: u32,
    regions: *const vk::ImageBlit,
    filter: vk::Filter,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    stamp_and_run(
        d.table.handle(),
        cmd,
        OpKind::BlitImage {
            src: src.as_raw(),
            dst: dst.as_raw(),
            regions: count,
        },
        || {
            (d.table.fp_v1_0().cmd_blit_image)(
                cmd, src, src_layout, dst, dst_layout, count, regions, filter,
            );
        },
    );
}

unsafe fn blit_image2_impl(
    cmd: vk::CommandBuffer,
    info: *const vk::BlitImageInfo2<'_>,
    _name: &CStr,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    let Some(f) = get_device_ctx(d.table.handle()).and_then(|c| c.fns.cmd_blit_image2) else {
        return;
    };
    let i = &*info;
    stamp_and_run(
        d.table.handle(),
        cmd,
        OpKind::BlitImage {
            src: i.src_image.as_raw(),
            dst: i.dst_image.as_raw(),
            regions: i.region_count,
        },
        || f(cmd, info),
    );
}

unsafe extern "system" fn fg_vkCmdBlitImage2(
    cmd: vk::CommandBuffer,
    info: *const vk::BlitImageInfo2<'_>,
) {
    blit_image2_impl(cmd, info, c"vkCmdBlitImage2");
}

unsafe extern "system" fn fg_vkCmdBlitImage2KHR(
    cmd: vk::CommandBuffer,
    info: *const vk::BlitImageInfo2<'_>,
) {
    blit_image2_impl(cmd, info, c"vkCmdBlitImage2KHR");
}

unsafe extern "system" fn fg_vkCmdFillBuffer(
    cmd: vk::CommandBuffer,
    dst: vk::Buffer,
    offset: vk::DeviceSize,
    size: vk::DeviceSize,
    data: u32,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    stamp_and_run(
        d.table.handle(),
        cmd,
        OpKind::FillBuffer {
            dst: dst.as_raw(),
            offset,
            size,
            data,
        },
        || (d.table.fp_v1_0().cmd_fill_buffer)(cmd, dst, offset, size, data),
    );
}

unsafe extern "system" fn fg_vkCmdUpdateBuffer(
    cmd: vk::CommandBuffer,
    dst: vk::Buffer,
    offset: vk::DeviceSize,
    size: vk::DeviceSize,
    data: *const c_void,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    stamp_and_run(
        d.table.handle(),
        cmd,
        OpKind::UpdateBuffer {
            dst: dst.as_raw(),
            offset,
            size,
        },
        || (d.table.fp_v1_0().cmd_update_buffer)(cmd, dst, offset, size, data),
    );
}

unsafe extern "system" fn fg_vkCmdClearColorImage(
    cmd: vk::CommandBuffer,
    image: vk::Image,
    layout: vk::ImageLayout,
    color: *const vk::ClearColorValue,
    count: u32,
    ranges: *const vk::ImageSubresourceRange,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    stamp_and_run(
        d.table.handle(),
        cmd,
        OpKind::ClearColorImage {
            image: image.as_raw(),
        },
        || (d.table.fp_v1_0().cmd_clear_color_image)(cmd, image, layout, color, count, ranges),
    );
}

unsafe extern "system" fn fg_vkCmdClearDepthStencilImage(
    cmd: vk::CommandBuffer,
    image: vk::Image,
    layout: vk::ImageLayout,
    ds: *const vk::ClearDepthStencilValue,
    count: u32,
    ranges: *const vk::ImageSubresourceRange,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    stamp_and_run(
        d.table.handle(),
        cmd,
        OpKind::ClearDepthStencilImage {
            image: image.as_raw(),
        },
        || {
            (d.table.fp_v1_0().cmd_clear_depth_stencil_image)(
                cmd, image, layout, ds, count, ranges,
            );
        },
    );
}

unsafe extern "system" fn fg_vkCmdClearAttachments(
    cmd: vk::CommandBuffer,
    attachment_count: u32,
    attachments: *const vk::ClearAttachment,
    rect_count: u32,
    rects: *const vk::ClearRect,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    stamp_and_run(
        d.table.handle(),
        cmd,
        OpKind::ClearAttachments {
            attachment_count,
            rect_count,
        },
        || {
            (d.table.fp_v1_0().cmd_clear_attachments)(
                cmd,
                attachment_count,
                attachments,
                rect_count,
                rects,
            );
        },
    );
}

unsafe extern "system" fn fg_vkCmdPipelineBarrier(
    cmd: vk::CommandBuffer,
    src_stage: vk::PipelineStageFlags,
    dst_stage: vk::PipelineStageFlags,
    flags: vk::DependencyFlags,
    memory_count: u32,
    memory_barriers: *const vk::MemoryBarrier<'_>,
    buffer_count: u32,
    buffer_barriers: *const vk::BufferMemoryBarrier<'_>,
    image_count: u32,
    image_barriers: *const vk::ImageMemoryBarrier<'_>,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    stamp_and_run(
        d.table.handle(),
        cmd,
        OpKind::PipelineBarrier {
            src_stage: src_stage.as_raw() as u64,
            dst_stage: dst_stage.as_raw() as u64,
            memory_barriers: memory_count,
            buffer_barriers: buffer_count,
            image_barriers: image_count,
        },
        || {
            (d.table.fp_v1_0().cmd_pipeline_barrier)(
                cmd,
                src_stage,
                dst_stage,
                flags,
                memory_count,
                memory_barriers,
                buffer_count,
                buffer_barriers,
                image_count,
                image_barriers,
            );
        },
    );
}

unsafe fn pipeline_barrier2_impl(
    cmd: vk::CommandBuffer,
    info: *const vk::DependencyInfo<'_>,
    name: &CStr,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    let Some(f) = get_device_ctx(d.table.handle()).and_then(|c| c.fns.cmd_pipeline_barrier2) else {
        return;
    };
    if !recording_active() {
        f(cmd, info);
        return;
    }
    let _ = name;
    let i = &*info;
    let mut src_stage = 0u64;
    let mut dst_stage = 0u64;
    for b in slice(i.p_memory_barriers, i.memory_barrier_count) {
        src_stage |= b.src_stage_mask.as_raw();
        dst_stage |= b.dst_stage_mask.as_raw();
    }
    for b in slice(i.p_buffer_memory_barriers, i.buffer_memory_barrier_count) {
        src_stage |= b.src_stage_mask.as_raw();
        dst_stage |= b.dst_stage_mask.as_raw();
    }
    for b in slice(i.p_image_memory_barriers, i.image_memory_barrier_count) {
        src_stage |= b.src_stage_mask.as_raw();
        dst_stage |= b.dst_stage_mask.as_raw();
    }
    stamp_and_run(
        d.table.handle(),
        cmd,
        OpKind::PipelineBarrier {
            src_stage,
            dst_stage,
            memory_barriers: i.memory_barrier_count,
            buffer_barriers: i.buffer_memory_barrier_count,
            image_barriers: i.image_memory_barrier_count,
        },
        || f(cmd, info),
    );
}

unsafe extern "system" fn fg_vkCmdPipelineBarrier2(
    cmd: vk::CommandBuffer,
    info: *const vk::DependencyInfo<'_>,
) {
    pipeline_barrier2_impl(cmd, info, c"vkCmdPipelineBarrier2");
}

unsafe extern "system" fn fg_vkCmdPipelineBarrier2KHR(
    cmd: vk::CommandBuffer,
    info: *const vk::DependencyInfo<'_>,
) {
    pipeline_barrier2_impl(cmd, info, c"vkCmdPipelineBarrier2KHR");
}

// ---- Queue Submissions, Sparse Binds & Waits (VK_ERROR_DEVICE_LOST triggers) ----

unsafe extern "system" fn fg_vkQueueSubmit(
    queue: vk::Queue,
    count: u32,
    infos: *const vk::SubmitInfo<'_>,
    fence: vk::Fence,
) -> vk::Result {
    let Some(d) = queue_dispatch(queue) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    if !recording_active() {
        let r = (d.table.fp_v1_0().queue_submit)(queue, count, infos, fence);
        if r == vk::Result::ERROR_DEVICE_LOST {
            on_device_lost(d.table.handle(), "vkQueueSubmit", Some(queue));
        }
        return r;
    }
    let cmds: Vec<u64> = slice(infos, count)
        .iter()
        .flat_map(|i| {
            slice(i.p_command_buffers, i.command_buffer_count)
                .iter()
                .map(|c| c.as_raw())
        })
        .collect();
    let enter_qpc = occam_fault::qpc_now();
    let r = (d.table.fp_v1_0().queue_submit)(queue, count, infos, fence);
    let exit_qpc = occam_fault::qpc_now();
    recorder().on_queue_submit_timed(
        d.table.handle().as_raw(),
        queue.as_raw(),
        "vkQueueSubmit",
        &cmds,
        r.as_raw(),
        enter_qpc,
        exit_qpc,
    );
    if r == vk::Result::ERROR_DEVICE_LOST {
        on_device_lost(d.table.handle(), "vkQueueSubmit", Some(queue));
    }
    r
}

unsafe fn queue_submit2_impl(
    queue: vk::Queue,
    count: u32,
    infos: *const vk::SubmitInfo2<'_>,
    fence: vk::Fence,
    name: &CStr,
    api_label: &'static str,
) -> vk::Result {
    let Some(d) = queue_dispatch(queue) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(f) = get_device_ctx(d.table.handle()).and_then(|c| c.fns.queue_submit2) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let _ = name;
    if !recording_active() {
        let r = f(queue, count, infos, fence);
        if r == vk::Result::ERROR_DEVICE_LOST {
            on_device_lost(d.table.handle(), api_label, Some(queue));
        }
        return r;
    }
    let cmds: Vec<u64> = slice(infos, count)
        .iter()
        .flat_map(|i| {
            slice(i.p_command_buffer_infos, i.command_buffer_info_count)
                .iter()
                .map(|c| c.command_buffer.as_raw())
        })
        .collect();
    let enter_qpc = occam_fault::qpc_now();
    let r = f(queue, count, infos, fence);
    let exit_qpc = occam_fault::qpc_now();
    recorder().on_queue_submit_timed(
        d.table.handle().as_raw(),
        queue.as_raw(),
        api_label,
        &cmds,
        r.as_raw(),
        enter_qpc,
        exit_qpc,
    );
    if r == vk::Result::ERROR_DEVICE_LOST {
        on_device_lost(d.table.handle(), api_label, Some(queue));
    }
    r
}

unsafe extern "system" fn fg_vkQueueSubmit2(
    queue: vk::Queue,
    count: u32,
    infos: *const vk::SubmitInfo2<'_>,
    fence: vk::Fence,
) -> vk::Result {
    queue_submit2_impl(
        queue,
        count,
        infos,
        fence,
        c"vkQueueSubmit2",
        "vkQueueSubmit2",
    )
}

unsafe extern "system" fn fg_vkQueueSubmit2KHR(
    queue: vk::Queue,
    count: u32,
    infos: *const vk::SubmitInfo2<'_>,
    fence: vk::Fence,
) -> vk::Result {
    queue_submit2_impl(
        queue,
        count,
        infos,
        fence,
        c"vkQueueSubmit2KHR",
        "vkQueueSubmit2KHR",
    )
}

unsafe extern "system" fn fg_vkQueueBindSparse(
    queue: vk::Queue,
    count: u32,
    infos: *const vk::BindSparseInfo<'_>,
    fence: vk::Fence,
) -> vk::Result {
    let Some(d) = queue_dispatch(queue) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    if !recording_active() {
        let r = (d.table.fp_v1_0().queue_bind_sparse)(queue, count, infos, fence);
        if r == vk::Result::ERROR_DEVICE_LOST {
            on_device_lost(d.table.handle(), "vkQueueBindSparse", Some(queue));
        }
        return r;
    }
    let enter_qpc = occam_fault::qpc_now();
    let r = (d.table.fp_v1_0().queue_bind_sparse)(queue, count, infos, fence);
    let exit_qpc = occam_fault::qpc_now();

    const MAX_ENTRY_SAMPLES: usize = 8;
    let mut buffer_bind_count: u32 = 0;
    let mut image_opaque_bind_count: u32 = 0;
    let mut image_bind_count: u32 = 0;
    let mut unbind_count: u32 = 0;
    let mut wait_semaphores: Vec<SparseSemaphoreOp> = Vec::new();
    let mut signal_semaphores: Vec<SparseSemaphoreOp> = Vec::new();
    let mut unbind_samples: Vec<SparseBindEntrySample> = Vec::new();
    let mut bind_samples: Vec<SparseBindEntrySample> = Vec::new();

    for batch in slice(infos, count) {
        // Check pNext chain for VkTimelineSemaphoreSubmitInfo.
        let mut wait_vals: &[u64] = &[];
        let mut sig_vals: &[u64] = &[];
        let mut p = batch.p_next;
        let mut hops = 0usize;
        while !p.is_null() && hops < 64 {
            let base = &*p.cast::<vk::BaseInStructure<'_>>();
            if base.s_type == vk::StructureType::TIMELINE_SEMAPHORE_SUBMIT_INFO {
                let ts = &*p.cast::<vk::TimelineSemaphoreSubmitInfo<'_>>();
                wait_vals = slice(ts.p_wait_semaphore_values, ts.wait_semaphore_value_count);
                sig_vals = slice(
                    ts.p_signal_semaphore_values,
                    ts.signal_semaphore_value_count,
                );
                break;
            }
            p = base.p_next.cast();
            hops += 1;
        }
        for (i, sem) in slice(batch.p_wait_semaphores, batch.wait_semaphore_count)
            .iter()
            .enumerate()
        {
            if wait_semaphores.len() < 16 {
                let raw = sem.as_raw();
                wait_semaphores.push(SparseSemaphoreOp {
                    semaphore: raw,
                    semaphore_hex: format!("0x{raw:x}"),
                    timeline_value: wait_vals.get(i).copied(),
                });
            }
        }
        for (i, sem) in slice(batch.p_signal_semaphores, batch.signal_semaphore_count)
            .iter()
            .enumerate()
        {
            if signal_semaphores.len() < 16 {
                let raw = sem.as_raw();
                signal_semaphores.push(SparseSemaphoreOp {
                    semaphore: raw,
                    semaphore_hex: format!("0x{raw:x}"),
                    timeline_value: sig_vals.get(i).copied(),
                });
            }
        }

        for bb in slice(batch.p_buffer_binds, batch.buffer_bind_count) {
            for b in slice(bb.p_binds, bb.bind_count) {
                buffer_bind_count = buffer_bind_count.saturating_add(1);
                let is_unbind = b.memory == vk::DeviceMemory::null();
                if is_unbind {
                    unbind_count = unbind_count.saturating_add(1);
                }
                let bucket = if is_unbind {
                    &mut unbind_samples
                } else {
                    &mut bind_samples
                };
                if bucket.len() < MAX_ENTRY_SAMPLES {
                    let res = bb.buffer.as_raw();
                    let mem = b.memory.as_raw();
                    bucket.push(SparseBindEntrySample {
                        kind: "buffer".into(),
                        resource: res,
                        resource_hex: format!("0x{res:x}"),
                        debug_name: None,
                        va_start: None,
                        va_start_hex: None,
                        resource_offset: b.resource_offset,
                        size: b.size,
                        memory: mem,
                        memory_hex: format!("0x{mem:x}"),
                        memory_offset: b.memory_offset,
                        is_unbind,
                    });
                }
            }
        }
        for ib in slice(batch.p_image_opaque_binds, batch.image_opaque_bind_count) {
            for b in slice(ib.p_binds, ib.bind_count) {
                image_opaque_bind_count = image_opaque_bind_count.saturating_add(1);
                let is_unbind = b.memory == vk::DeviceMemory::null();
                if is_unbind {
                    unbind_count = unbind_count.saturating_add(1);
                }
                let bucket = if is_unbind {
                    &mut unbind_samples
                } else {
                    &mut bind_samples
                };
                if bucket.len() < MAX_ENTRY_SAMPLES {
                    let res = ib.image.as_raw();
                    let mem = b.memory.as_raw();
                    bucket.push(SparseBindEntrySample {
                        kind: "image_opaque".into(),
                        resource: res,
                        resource_hex: format!("0x{res:x}"),
                        debug_name: None,
                        va_start: None,
                        va_start_hex: None,
                        resource_offset: b.resource_offset,
                        size: b.size,
                        memory: mem,
                        memory_hex: format!("0x{mem:x}"),
                        memory_offset: b.memory_offset,
                        is_unbind,
                    });
                }
            }
        }
        for ib in slice(batch.p_image_binds, batch.image_bind_count) {
            for b in slice(ib.p_binds, ib.bind_count) {
                image_bind_count = image_bind_count.saturating_add(1);
                let is_unbind = b.memory == vk::DeviceMemory::null();
                if is_unbind {
                    unbind_count = unbind_count.saturating_add(1);
                }
                let bucket = if is_unbind {
                    &mut unbind_samples
                } else {
                    &mut bind_samples
                };
                if bucket.len() < MAX_ENTRY_SAMPLES {
                    let res = ib.image.as_raw();
                    let mem = b.memory.as_raw();
                    let extent_vol = (b.extent.width as u64)
                        .saturating_mul(b.extent.height as u64)
                        .saturating_mul(b.extent.depth as u64);
                    bucket.push(SparseBindEntrySample {
                        kind: "image".into(),
                        resource: res,
                        resource_hex: format!("0x{res:x}"),
                        debug_name: None,
                        va_start: None,
                        va_start_hex: None,
                        resource_offset: b.subresource.mip_level as u64,
                        size: extent_vol,
                        memory: mem,
                        memory_hex: format!("0x{mem:x}"),
                        memory_offset: b.memory_offset,
                        is_unbind,
                    });
                }
            }
        }
    }

    // Prioritize unbind entries first, then fill remaining sample slots with regular binds.
    let mut entries = unbind_samples;
    for b in bind_samples {
        if entries.len() >= MAX_ENTRY_SAMPLES {
            break;
        }
        entries.push(b);
    }

    {
        let mut rec = recorder();
        rec.on_queue_bind_sparse(
            d.table.handle().as_raw(),
            queue.as_raw(),
            fence.as_raw(),
            count,
            buffer_bind_count,
            image_opaque_bind_count,
            image_bind_count,
            unbind_count,
            wait_semaphores,
            signal_semaphores,
            entries,
            r.as_raw(),
            enter_qpc,
            exit_qpc,
        );
        if r == vk::Result::SUCCESS || r == vk::Result::ERROR_DEVICE_LOST {
            for batch in slice(infos, count) {
                for bb in slice(batch.p_buffer_binds, batch.buffer_bind_count) {
                    for b in slice(bb.p_binds, bb.bind_count) {
                        rec.on_sparse_buffer_bind(
                            queue.as_raw(),
                            bb.buffer.as_raw(),
                            b.resource_offset,
                            b.size,
                            b.memory.as_raw(),
                            b.memory_offset,
                            b.flags.as_raw(),
                        );
                    }
                }
                for ib in slice(batch.p_image_opaque_binds, batch.image_opaque_bind_count) {
                    for b in slice(ib.p_binds, ib.bind_count) {
                        if b.memory == vk::DeviceMemory::null() {
                            rec.on_sparse_image_unbind(
                                queue.as_raw(),
                                ib.image.as_raw(),
                                true,
                                b.resource_offset,
                                b.size,
                            );
                        }
                    }
                }
                for ib in slice(batch.p_image_binds, batch.image_bind_count) {
                    for b in slice(ib.p_binds, ib.bind_count) {
                        if b.memory == vk::DeviceMemory::null() {
                            rec.on_sparse_image_unbind(
                                queue.as_raw(),
                                ib.image.as_raw(),
                                false,
                                0,
                                0,
                            );
                        }
                    }
                }
            }
        }
    }
    if r == vk::Result::ERROR_DEVICE_LOST {
        on_device_lost(d.table.handle(), "vkQueueBindSparse", Some(queue));
    }
    r
}

unsafe extern "system" fn fg_vkQueuePresentKHR(
    queue: vk::Queue,
    info: *const vk::PresentInfoKHR<'_>,
) -> vk::Result {
    let Some(d) = queue_dispatch(queue) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(f) = get_device_ctx(d.table.handle()).and_then(|c| c.fns.queue_present_khr) else {
        return vk::Result::ERROR_EXTENSION_NOT_PRESENT;
    };
    if !recording_active() {
        let r = f(queue, info);
        if r == vk::Result::ERROR_DEVICE_LOST {
            on_device_lost(d.table.handle(), "vkQueuePresentKHR", Some(queue));
        }
        return r;
    }
    let swapchain_count = if info.is_null() {
        0
    } else {
        (*info).swapchain_count
    };
    let enter_qpc = occam_fault::qpc_now();
    let r = f(queue, info);
    let exit_qpc = occam_fault::qpc_now();
    recorder().on_queue_present_timed(
        queue.as_raw(),
        swapchain_count,
        r.as_raw(),
        enter_qpc,
        exit_qpc,
    );
    if r == vk::Result::ERROR_DEVICE_LOST {
        on_device_lost(d.table.handle(), "vkQueuePresentKHR", Some(queue));
    }
    r
}

unsafe extern "system" fn fg_vkQueueWaitIdle(queue: vk::Queue) -> vk::Result {
    let Some(d) = queue_dispatch(queue) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let r = (d.table.fp_v1_0().queue_wait_idle)(queue);
    if r == vk::Result::ERROR_DEVICE_LOST {
        on_device_lost(d.table.handle(), "vkQueueWaitIdle", Some(queue));
    }
    r
}

unsafe extern "system" fn fg_vkDeviceWaitIdle(device: vk::Device) -> vk::Result {
    let Some(d) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let r = (d.table.fp_v1_0().device_wait_idle)(device);
    if r == vk::Result::ERROR_DEVICE_LOST {
        on_device_lost(device, "vkDeviceWaitIdle", None);
    }
    r
}

unsafe extern "system" fn fg_vkWaitForFences(
    device: vk::Device,
    count: u32,
    fences: *const vk::Fence,
    wait_all: vk::Bool32,
    timeout: u64,
) -> vk::Result {
    let Some(d) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let r = (d.table.fp_v1_0().wait_for_fences)(device, count, fences, wait_all, timeout);
    if r == vk::Result::ERROR_DEVICE_LOST {
        on_device_lost(device, "vkWaitForFences", None);
    }
    r
}

unsafe extern "system" fn fg_vkGetFenceStatus(device: vk::Device, fence: vk::Fence) -> vk::Result {
    let Some(d) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let r = (d.table.fp_v1_0().get_fence_status)(device, fence);
    if r == vk::Result::ERROR_DEVICE_LOST {
        on_device_lost(device, "vkGetFenceStatus", None);
    }
    r
}

unsafe fn wait_semaphores_impl(
    device: vk::Device,
    info: *const vk::SemaphoreWaitInfo<'_>,
    timeout: u64,
    _name: &CStr,
    label: &str,
) -> vk::Result {
    let Some(f) = get_device_ctx(device).and_then(|c| c.fns.wait_semaphores) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let r = f(device, info, timeout);
    if r == vk::Result::ERROR_DEVICE_LOST {
        on_device_lost(device, label, None);
    }
    r
}

unsafe extern "system" fn fg_vkWaitSemaphores(
    device: vk::Device,
    info: *const vk::SemaphoreWaitInfo<'_>,
    timeout: u64,
) -> vk::Result {
    wait_semaphores_impl(
        device,
        info,
        timeout,
        c"vkWaitSemaphores",
        "vkWaitSemaphores",
    )
}

unsafe extern "system" fn fg_vkWaitSemaphoresKHR(
    device: vk::Device,
    info: *const vk::SemaphoreWaitInfo<'_>,
    timeout: u64,
) -> vk::Result {
    wait_semaphores_impl(
        device,
        info,
        timeout,
        c"vkWaitSemaphoresKHR",
        "vkWaitSemaphoresKHR",
    )
}

unsafe extern "system" fn fg_vkAcquireNextImageKHR(
    device: vk::Device,
    swapchain: vk::SwapchainKHR,
    timeout: u64,
    semaphore: vk::Semaphore,
    fence: vk::Fence,
    index: *mut u32,
) -> vk::Result {
    let Some(f) = get_device_ctx(device).and_then(|c| c.fns.acquire_next_image_khr) else {
        return vk::Result::ERROR_EXTENSION_NOT_PRESENT;
    };
    let r = f(device, swapchain, timeout, semaphore, fence, index);
    if r == vk::Result::ERROR_DEVICE_LOST {
        on_device_lost(device, "vkAcquireNextImageKHR", None);
    }
    r
}

unsafe extern "system" fn fg_vkAcquireNextImage2KHR(
    device: vk::Device,
    info: *const vk::AcquireNextImageInfoKHR<'_>,
    index: *mut u32,
) -> vk::Result {
    let Some(f) = get_device_ctx(device).and_then(|c| c.fns.acquire_next_image2_khr) else {
        return vk::Result::ERROR_EXTENSION_NOT_PRESENT;
    };
    let r = f(device, info, index);
    if r == vk::Result::ERROR_DEVICE_LOST {
        on_device_lost(device, "vkAcquireNextImage2KHR", None);
    }
    r
}

pub fn resolve(name: &CStr) -> vk::PFN_vkVoidFunction {
    macro_rules! routes {
        ($($vk:ident => $fn:ident),* $(,)?) => {
            match name.to_bytes() {
                $(s if s == stringify!($vk).as_bytes() => Some(unsafe {
                    std::mem::transmute::<*const (), unsafe extern "system" fn()>($fn as *const ())
                }),)*
                _ => None,
            }
        }
    }
    routes!(
        vkCreateCommandPool => fg_vkCreateCommandPool,
        vkAllocateMemory => fg_vkAllocateMemory,
        vkFreeMemory => fg_vkFreeMemory,
        vkCreateBuffer => fg_vkCreateBuffer,
        vkDestroyBuffer => fg_vkDestroyBuffer,
        vkBindBufferMemory => fg_vkBindBufferMemory,
        vkBindBufferMemory2 => fg_vkBindBufferMemory2,
        vkBindBufferMemory2KHR => fg_vkBindBufferMemory2KHR,
        vkGetBufferDeviceAddress => fg_vkGetBufferDeviceAddress,
        vkGetBufferDeviceAddressKHR => fg_vkGetBufferDeviceAddressKHR,
        vkGetBufferDeviceAddressEXT => fg_vkGetBufferDeviceAddressEXT,
        vkCreateImage => fg_vkCreateImage,
        vkDestroyImage => fg_vkDestroyImage,
        vkBindImageMemory => fg_vkBindImageMemory,
        vkBindImageMemory2 => fg_vkBindImageMemory2,
        vkBindImageMemory2KHR => fg_vkBindImageMemory2KHR,
        vkSetDebugUtilsObjectNameEXT => fg_vkSetDebugUtilsObjectNameEXT,
        vkCreateShaderModule => fg_vkCreateShaderModule,
        vkDestroyShaderModule => fg_vkDestroyShaderModule,
        vkCreateShadersEXT => fg_vkCreateShadersEXT,
        vkDestroyShaderEXT => fg_vkDestroyShaderEXT,
        vkCreateComputePipelines => fg_vkCreateComputePipelines,
        vkCreateGraphicsPipelines => fg_vkCreateGraphicsPipelines,
        vkDestroyPipeline => fg_vkDestroyPipeline,
        vkBeginCommandBuffer => fg_vkBeginCommandBuffer,
        vkEndCommandBuffer => fg_vkEndCommandBuffer,
        vkResetCommandBuffer => fg_vkResetCommandBuffer,
        vkResetCommandPool => fg_vkResetCommandPool,
        vkCmdBindPipeline => fg_vkCmdBindPipeline,
        vkCmdBindShadersEXT => fg_vkCmdBindShadersEXT,
        vkCmdPushConstants => fg_vkCmdPushConstants,
        vkCmdPushConstants2 => fg_vkCmdPushConstants2,
        vkCmdPushConstants2KHR => fg_vkCmdPushConstants2KHR,
        vkCmdBindDescriptorBuffersEXT => fg_vkCmdBindDescriptorBuffersEXT,
        vkCmdExecuteCommands => fg_vkCmdExecuteCommands,
        vkCmdDispatch => fg_vkCmdDispatch,
        vkCmdDispatchIndirect => fg_vkCmdDispatchIndirect,
        vkCmdDispatchBase => fg_vkCmdDispatchBase,
        vkCmdDispatchBaseKHR => fg_vkCmdDispatchBaseKHR,
        vkCmdDraw => fg_vkCmdDraw,
        vkCmdDrawIndexed => fg_vkCmdDrawIndexed,
        vkCmdDrawIndirect => fg_vkCmdDrawIndirect,
        vkCmdDrawIndexedIndirect => fg_vkCmdDrawIndexedIndirect,
        vkCmdDrawIndirectCount => fg_vkCmdDrawIndirectCount,
        vkCmdDrawIndirectCountKHR => fg_vkCmdDrawIndirectCountKHR,
        vkCmdDrawIndexedIndirectCount => fg_vkCmdDrawIndexedIndirectCount,
        vkCmdDrawIndexedIndirectCountKHR => fg_vkCmdDrawIndexedIndirectCountKHR,
        vkCmdDrawMeshTasksEXT => fg_vkCmdDrawMeshTasksEXT,
        vkCmdDrawMeshTasksIndirectEXT => fg_vkCmdDrawMeshTasksIndirectEXT,
        vkCmdDrawMeshTasksIndirectCountEXT => fg_vkCmdDrawMeshTasksIndirectCountEXT,
        vkCmdCopyBuffer => fg_vkCmdCopyBuffer,
        vkCmdCopyBuffer2 => fg_vkCmdCopyBuffer2,
        vkCmdCopyBuffer2KHR => fg_vkCmdCopyBuffer2KHR,
        vkCmdCopyImage => fg_vkCmdCopyImage,
        vkCmdCopyImage2 => fg_vkCmdCopyImage2,
        vkCmdCopyImage2KHR => fg_vkCmdCopyImage2KHR,
        vkCmdCopyBufferToImage => fg_vkCmdCopyBufferToImage,
        vkCmdCopyBufferToImage2 => fg_vkCmdCopyBufferToImage2,
        vkCmdCopyBufferToImage2KHR => fg_vkCmdCopyBufferToImage2KHR,
        vkCmdCopyImageToBuffer => fg_vkCmdCopyImageToBuffer,
        vkCmdCopyImageToBuffer2 => fg_vkCmdCopyImageToBuffer2,
        vkCmdCopyImageToBuffer2KHR => fg_vkCmdCopyImageToBuffer2KHR,
        vkCmdBlitImage => fg_vkCmdBlitImage,
        vkCmdBlitImage2 => fg_vkCmdBlitImage2,
        vkCmdBlitImage2KHR => fg_vkCmdBlitImage2KHR,
        vkCmdFillBuffer => fg_vkCmdFillBuffer,
        vkCmdUpdateBuffer => fg_vkCmdUpdateBuffer,
        vkCmdClearColorImage => fg_vkCmdClearColorImage,
        vkCmdClearDepthStencilImage => fg_vkCmdClearDepthStencilImage,
        vkCmdClearAttachments => fg_vkCmdClearAttachments,
        vkCmdPipelineBarrier => fg_vkCmdPipelineBarrier,
        vkCmdPipelineBarrier2 => fg_vkCmdPipelineBarrier2,
        vkCmdPipelineBarrier2KHR => fg_vkCmdPipelineBarrier2KHR,
        vkQueueSubmit => fg_vkQueueSubmit,
        vkQueueSubmit2 => fg_vkQueueSubmit2,
        vkQueueSubmit2KHR => fg_vkQueueSubmit2KHR,
        vkQueueBindSparse => fg_vkQueueBindSparse,
        vkQueuePresentKHR => fg_vkQueuePresentKHR,
        vkQueueWaitIdle => fg_vkQueueWaitIdle,
        vkDeviceWaitIdle => fg_vkDeviceWaitIdle,
        vkWaitForFences => fg_vkWaitForFences,
        vkGetFenceStatus => fg_vkGetFenceStatus,
        vkWaitSemaphores => fg_vkWaitSemaphores,
        vkWaitSemaphoresKHR => fg_vkWaitSemaphoresKHR,
        vkAcquireNextImageKHR => fg_vkAcquireNextImageKHR,
        vkAcquireNextImage2KHR => fg_vkAcquireNextImage2KHR,
    )
}
