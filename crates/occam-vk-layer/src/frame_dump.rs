//! Zero-bloat single-frame Vulkan visual debugger (`OCCAM_FRAME_DUMP=1`).
//!
//! While unarmed (present frames `1..N-1`), hot command-buffer hooks perform a single
//! `AtomicBool::load(Ordering::Relaxed)` and tail-call straight into the driver with zero
//! locks, zero staging allocations, zero GPU copies, and zero disk I/O.
//!
//! During target present frame `N` (from present `N-1` completion through present `N`):
//! - Tracks every dynamic rendering pass (`vkCmdBeginRendering`..`EndRendering`), legacy
//!   render pass, compute dispatch (`vkCmdDispatch*`), clear/copy/blit/resolve, and swapchain
//!   present, along with bound `VkShaderEXT` / `VkPipeline` debug names.
//! - Hooks `vkCmdPipelineBarrier2` (`VkImageMemoryBarrier2`) and legacy `vkCmdPipelineBarrier`
//!   to automatically detect compute storage image writes even under `VK_EXT_descriptor_buffer`
//!   (and hides `VK_KHR_unified_image_layouts` by default so engines like `xcl-vk` expose
//!   per-image barriers without modifying the app).
//! - Copies written targets to host-cached staging buffers, computes NaN/Inf/min/max/mean
//!   stats and `--pixel X,Y` history, optionally exports tonemapped PNGs, and writes atomic
//!   `frame_dump.json` + `summary.txt`.

#![allow(non_snake_case)]

use crate::{
    command_dispatch, device_dispatch, next_device_proc, next_instance_proc, queue_dispatch,
};
use ash::vk::{self, Handle};
use occam_vk_frame::dump::{
    FrameDumpConfig, FrameDumpMode, FrameDumpReport, FramePassRecord, PassAttachmentCapture,
    PassKind, ShaderBindingSummary, analyze_image, build_png_filename, format_info,
    primary_shader_label, write_frame_dump_outputs, write_png,
};
use std::{
    collections::{HashMap, HashSet},
    ffi::{CStr, c_char, c_void},
    sync::{
        Arc, Mutex, OnceLock, RwLock,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    },
};

pub fn enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var_os("OCCAM_FRAME_DUMP")
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    })
}

/// True when the layer should run exclusively in lightweight frame-dump mode
/// (bypassing full SQLite journaling and unsupported-command JSON recording).
pub fn exclusive_mode() -> bool {
    static EXCLUSIVE: OnceLock<bool> = OnceLock::new();
    *EXCLUSIVE.get_or_init(|| {
        enabled() && !crate::fault_guard::enabled() && std::env::var_os("OCCAM_DB").is_none()
    })
}

pub fn config() -> &'static FrameDumpConfig {
    static CFG: OnceLock<FrameDumpConfig> = OnceLock::new();
    CFG.get_or_init(FrameDumpConfig::from_env)
}

pub fn hide_unified_layouts() -> bool {
    enabled() && config().hide_unified_layouts
}

static PRESENT_COUNT: AtomicU64 = AtomicU64::new(0);
static ARMED: AtomicBool = AtomicBool::new(false);
static ARMED_INIT: OnceLock<()> = OnceLock::new();

#[inline]
pub fn is_armed() -> bool {
    ARMED_INIT.get_or_init(|| {
        let initial = config().is_target_frame(1);
        ARMED.store(initial, Ordering::Release);
    });
    ARMED.load(Ordering::Relaxed)
}

#[inline]
fn current_frame_1based() -> u64 {
    PRESENT_COUNT.load(Ordering::Acquire) + 1
}

fn update_armed_for_present_count(presents_completed: u64) {
    let next_frame = presents_completed + 1;
    let next_armed = config().is_target_frame(next_frame);
    ARMED.store(next_armed, Ordering::Release);
}

#[derive(Clone)]
struct ImageMeta {
    format: vk::Format,
    extent: vk::Extent3D,
    samples: vk::SampleCountFlags,
    image_type: vk::ImageType,
    usage: vk::ImageUsageFlags,
    supports_transfer_src: bool,
    debug_name: Option<String>,
}

#[derive(Clone)]
struct ImageViewMeta {
    image: u64,
    view_format: vk::Format,
    base_mip_level: u32,
    base_array_layer: u32,
}

#[derive(Clone)]
struct SwapchainMeta {
    format: vk::Format,
    extent: vk::Extent2D,
    supports_transfer_src: bool,
    images: Vec<u64>,
}

#[derive(Clone)]
struct FramebufferMeta {
    attachments: Vec<u64>,
}

#[derive(Clone)]
struct RenderPassMeta {
    final_layouts: Vec<vk::ImageLayout>,
    is_depth: Vec<bool>,
}

#[derive(Clone)]
struct ShaderMeta {
    debug_name: Option<String>,
}

#[derive(Clone)]
struct PipelineMeta {
    debug_name: Option<String>,
}

struct StagingAlloc {
    buffer: vk::Buffer,
    memory: vk::DeviceMemory,
    size: u64,
}

struct PendingCapture {
    role: String,
    image_handle: u64,
    image_name: Option<String>,
    view_handle: Option<u64>,
    format: vk::Format,
    width: u32,
    height: u32,
    mip_level: u32,
    array_layer: u32,
    layout: String,
    staging: StagingAlloc,
}

struct PendingPass {
    seq: u32,
    kind: PassKind,
    submit_index: u32,
    draw_count: u32,
    dispatch_count: u32,
    dispatch_groups: Option<[u32; 3]>,
    dispatch_indirect: bool,
    viewport: Option<[f32; 4]>,
    scissor: Option<[i32; 4]>,
    shaders: Vec<ShaderBindingSummary>,
    pipeline_name: Option<String>,
    barrier_detail: Option<String>,
    captures: Vec<PendingCapture>,
}

#[derive(Clone)]
struct ActiveAttachment {
    role: String,
    view_handle: u64,
    image_handle: u64,
    format: vk::Format,
    mip_level: u32,
    array_layer: u32,
    layout: vk::ImageLayout,
    is_depth: bool,
}

struct ActiveRenderPass {
    kind: PassKind,
    attachments: Vec<ActiveAttachment>,
    draw_count: u32,
    shaders_seen: Vec<ShaderBindingSummary>,
    pipeline_name: Option<String>,
    viewport: Option<[f32; 4]>,
    scissor: Option<[i32; 4]>,
}

#[derive(Clone, Default)]
struct LastComputeInfo {
    dispatch_count: u32,
    groups: Option<[u32; 3]>,
    indirect: bool,
    shader: Option<ShaderBindingSummary>,
    pipeline_name: Option<String>,
}

#[derive(Default)]
struct CmdFrameState {
    bound_shaders: HashMap<&'static str, u64>,
    bound_gfx_pipeline: Option<u64>,
    bound_compute_pipeline: Option<u64>,
    viewport: Option<[f32; 4]>,
    scissor: Option<[i32; 4]>,
    active_pass: Option<ActiveRenderPass>,
    last_compute: LastComputeInfo,
    /// Dedup key for `Passes` mode: images already snapshotted since the last dispatch.
    snapshotted_since_dispatch: HashSet<(u64, u32, u32)>,
    pending_passes: Vec<PendingPass>,
    pending_staging_bytes: u64,
}

struct CachedDeviceFns {
    cmd_bind_shaders_ext: Option<vk::PFN_vkCmdBindShadersEXT>,
    cmd_begin_rendering: Option<vk::PFN_vkCmdBeginRendering>,
    cmd_end_rendering: Option<vk::PFN_vkCmdEndRendering>,
    cmd_begin_render_pass2: Option<vk::PFN_vkCmdBeginRenderPass2>,
    cmd_end_render_pass2: Option<vk::PFN_vkCmdEndRenderPass2>,
    cmd_pipeline_barrier2: Option<vk::PFN_vkCmdPipelineBarrier2>,
    cmd_copy_image2: Option<vk::PFN_vkCmdCopyImage2>,
    cmd_blit_image2: Option<vk::PFN_vkCmdBlitImage2>,
    cmd_resolve_image2: Option<vk::PFN_vkCmdResolveImage2>,
    cmd_draw_indirect_count: Option<vk::PFN_vkCmdDrawIndirectCount>,
    cmd_draw_indexed_indirect_count: Option<vk::PFN_vkCmdDrawIndexedIndirectCount>,
    cmd_draw_mesh_tasks_ext: Option<vk::PFN_vkCmdDrawMeshTasksEXT>,
    cmd_draw_mesh_tasks_indirect_ext: Option<vk::PFN_vkCmdDrawMeshTasksIndirectEXT>,
    cmd_draw_mesh_tasks_indirect_count_ext: Option<vk::PFN_vkCmdDrawMeshTasksIndirectCountEXT>,
    cmd_dispatch_base: Option<vk::PFN_vkCmdDispatchBase>,
    cmd_set_viewport_with_count: Option<vk::PFN_vkCmdSetViewportWithCount>,
    cmd_set_scissor_with_count: Option<vk::PFN_vkCmdSetScissorWithCount>,
    create_shaders_ext: Option<vk::PFN_vkCreateShadersEXT>,
    destroy_shader_ext: Option<vk::PFN_vkDestroyShaderEXT>,
    create_render_pass2: Option<vk::PFN_vkCreateRenderPass2>,
    create_swapchain_khr: Option<vk::PFN_vkCreateSwapchainKHR>,
    destroy_swapchain_khr: Option<vk::PFN_vkDestroySwapchainKHR>,
    get_swapchain_images_khr: Option<vk::PFN_vkGetSwapchainImagesKHR>,
    queue_submit2: Option<vk::PFN_vkQueueSubmit2>,
    queue_present_khr: Option<vk::PFN_vkQueuePresentKHR>,
    set_debug_utils_object_name_ext: Option<vk::PFN_vkSetDebugUtilsObjectNameEXT>,
}

struct DeviceFrameCtx {
    device: vk::Device,
    physical_device: vk::PhysicalDevice,
    device_name: String,
    mem_props: vk::PhysicalDeviceMemoryProperties,
    queue_family_flags: Vec<vk::QueueFlags>,
    fns: CachedDeviceFns,

    // Lightweight metadata tables (maintained across all frames)
    format_transfer_src_cache: RwLock<HashMap<(i32, i32), bool>>,
    images: RwLock<HashMap<u64, ImageMeta>>,
    image_views: RwLock<HashMap<u64, ImageViewMeta>>,
    swapchains: RwLock<HashMap<u64, SwapchainMeta>>,
    framebuffers: RwLock<HashMap<u64, FramebufferMeta>>,
    render_passes: RwLock<HashMap<u64, RenderPassMeta>>,
    shaders: RwLock<HashMap<u64, ShaderMeta>>,
    pipelines: RwLock<HashMap<u64, PipelineMeta>>,
    pool_families: RwLock<HashMap<u64, u32>>,
    cmd_families: RwLock<HashMap<u64, u32>>,
    queue_families: RwLock<HashMap<u64, u32>>,

    // Armed-frame state (untouched when !is_armed())
    next_pass_seq: AtomicU32,
    submit_counter: AtomicU32,
    captures_this_frame: AtomicU32,
    skipped_captures_this_frame: AtomicU32,
    cmd_states: Mutex<HashMap<u64, CmdFrameState>>,
    submitted_pending: Mutex<Vec<PendingPass>>,
    submitted_staging_bytes: AtomicU64,
    /// Already-analyzed passes flushed early mid-frame to cap staging RAM.
    flushed_passes: Mutex<Vec<FramePassRecord>>,
    last_swapchain_extent: Mutex<Option<[u32; 2]>>,
    /// One-shot command pool per queue family for swapchain present readback.
    oneshot_pools: Mutex<HashMap<u32, vk::CommandPool>>,
}

fn devices_map() -> &'static RwLock<HashMap<u64, Arc<DeviceFrameCtx>>> {
    static MAP: OnceLock<RwLock<HashMap<u64, Arc<DeviceFrameCtx>>>> = OnceLock::new();
    MAP.get_or_init(Default::default)
}

fn device_ctx(device: vk::Device) -> Option<Arc<DeviceFrameCtx>> {
    devices_map()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(&device.as_raw())
        .cloned()
}

fn cmd_ctx(cmd: vk::CommandBuffer) -> Option<(Arc<crate::DeviceDispatch>, Arc<DeviceFrameCtx>)> {
    let d = command_dispatch(cmd)?;
    let ctx = device_ctx(d.table.handle())?;
    Some((d, ctx))
}

fn queue_ctx(queue: vk::Queue) -> Option<(Arc<crate::DeviceDispatch>, Arc<DeviceFrameCtx>)> {
    let d = queue_dispatch(queue)?;
    let ctx = device_ctx(d.table.handle())?;
    Some((d, ctx))
}

fn stage_short_name(stage: vk::ShaderStageFlags) -> &'static str {
    if stage.contains(vk::ShaderStageFlags::COMPUTE) {
        "CS"
    } else if stage.contains(vk::ShaderStageFlags::FRAGMENT) {
        "FS"
    } else if stage.contains(vk::ShaderStageFlags::VERTEX) {
        "VS"
    } else if stage.contains(vk::ShaderStageFlags::MESH_EXT) {
        "MS"
    } else if stage.contains(vk::ShaderStageFlags::TASK_EXT) {
        "TS"
    } else if stage.contains(vk::ShaderStageFlags::GEOMETRY) {
        "GS"
    } else if stage.contains(vk::ShaderStageFlags::TESSELLATION_CONTROL) {
        "TCS"
    } else if stage.contains(vk::ShaderStageFlags::TESSELLATION_EVALUATION) {
        "TES"
    } else {
        "SH"
    }
}

fn layout_short_name(layout: vk::ImageLayout) -> String {
    match layout {
        vk::ImageLayout::UNDEFINED => "UNDEFINED".into(),
        vk::ImageLayout::GENERAL => "GENERAL".into(),
        vk::ImageLayout::COLOR_ATTACHMENT_OPTIMAL => "COLOR_ATTACHMENT".into(),
        vk::ImageLayout::DEPTH_STENCIL_ATTACHMENT_OPTIMAL => "DEPTH_STENCIL_ATTACHMENT".into(),
        vk::ImageLayout::DEPTH_STENCIL_READ_ONLY_OPTIMAL => "DEPTH_STENCIL_READ_ONLY".into(),
        vk::ImageLayout::SHADER_READ_ONLY_OPTIMAL => "SHADER_READ_ONLY".into(),
        vk::ImageLayout::TRANSFER_SRC_OPTIMAL => "TRANSFER_SRC".into(),
        vk::ImageLayout::TRANSFER_DST_OPTIMAL => "TRANSFER_DST".into(),
        vk::ImageLayout::PRESENT_SRC_KHR => "PRESENT_SRC".into(),
        vk::ImageLayout::ATTACHMENT_OPTIMAL => "ATTACHMENT_OPTIMAL".into(),
        vk::ImageLayout::READ_ONLY_OPTIMAL => "READ_ONLY_OPTIMAL".into(),
        other => format!("{other:?}"),
    }
}

/// # Safety
/// Called right after a successful downstream `vkCreateDevice`, with its live handles.
pub unsafe fn on_device_created(
    device: vk::Device,
    physical: vk::PhysicalDevice,
    instance: &ash::Instance,
    gdpa: vk::PFN_vkGetDeviceProcAddr,
) {
    // Ensure initial armed state is initialized before first command buffer.
    let _ = is_armed();

    let props = instance.get_physical_device_properties(physical);
    let device_name = CStr::from_ptr(props.device_name.as_ptr())
        .to_string_lossy()
        .into_owned();
    let mem_props = instance.get_physical_device_memory_properties(physical);
    let qfamilies = instance.get_physical_device_queue_family_properties(physical);
    let queue_family_flags: Vec<vk::QueueFlags> = qfamilies.iter().map(|q| q.queue_flags).collect();

    macro_rules! load_opt {
        ($ty:ty, $($name:expr),+) => {{
            let mut found: Option<$ty> = None;
            $(
                if found.is_none() {
                    if let Some(p) = (gdpa)(device, $name.as_ptr()) {
                        found = Some(std::mem::transmute::<unsafe extern "system" fn(), $ty>(p));
                    }
                }
            )+
            found
        }};
    }

    let fns = CachedDeviceFns {
        cmd_bind_shaders_ext: load_opt!(vk::PFN_vkCmdBindShadersEXT, c"vkCmdBindShadersEXT"),
        cmd_begin_rendering: load_opt!(
            vk::PFN_vkCmdBeginRendering,
            c"vkCmdBeginRendering",
            c"vkCmdBeginRenderingKHR"
        ),
        cmd_end_rendering: load_opt!(
            vk::PFN_vkCmdEndRendering,
            c"vkCmdEndRendering",
            c"vkCmdEndRenderingKHR"
        ),
        cmd_begin_render_pass2: load_opt!(
            vk::PFN_vkCmdBeginRenderPass2,
            c"vkCmdBeginRenderPass2",
            c"vkCmdBeginRenderPass2KHR"
        ),
        cmd_end_render_pass2: load_opt!(
            vk::PFN_vkCmdEndRenderPass2,
            c"vkCmdEndRenderPass2",
            c"vkCmdEndRenderPass2KHR"
        ),
        cmd_pipeline_barrier2: load_opt!(
            vk::PFN_vkCmdPipelineBarrier2,
            c"vkCmdPipelineBarrier2",
            c"vkCmdPipelineBarrier2KHR"
        ),
        cmd_copy_image2: load_opt!(
            vk::PFN_vkCmdCopyImage2,
            c"vkCmdCopyImage2",
            c"vkCmdCopyImage2KHR"
        ),
        cmd_blit_image2: load_opt!(
            vk::PFN_vkCmdBlitImage2,
            c"vkCmdBlitImage2",
            c"vkCmdBlitImage2KHR"
        ),
        cmd_resolve_image2: load_opt!(
            vk::PFN_vkCmdResolveImage2,
            c"vkCmdResolveImage2",
            c"vkCmdResolveImage2KHR"
        ),
        cmd_draw_indirect_count: load_opt!(
            vk::PFN_vkCmdDrawIndirectCount,
            c"vkCmdDrawIndirectCount",
            c"vkCmdDrawIndirectCountKHR"
        ),
        cmd_draw_indexed_indirect_count: load_opt!(
            vk::PFN_vkCmdDrawIndexedIndirectCount,
            c"vkCmdDrawIndexedIndirectCount",
            c"vkCmdDrawIndexedIndirectCountKHR"
        ),
        cmd_draw_mesh_tasks_ext: load_opt!(vk::PFN_vkCmdDrawMeshTasksEXT, c"vkCmdDrawMeshTasksEXT"),
        cmd_draw_mesh_tasks_indirect_ext: load_opt!(
            vk::PFN_vkCmdDrawMeshTasksIndirectEXT,
            c"vkCmdDrawMeshTasksIndirectEXT"
        ),
        cmd_draw_mesh_tasks_indirect_count_ext: load_opt!(
            vk::PFN_vkCmdDrawMeshTasksIndirectCountEXT,
            c"vkCmdDrawMeshTasksIndirectCountEXT"
        ),
        cmd_dispatch_base: load_opt!(
            vk::PFN_vkCmdDispatchBase,
            c"vkCmdDispatchBase",
            c"vkCmdDispatchBaseKHR"
        ),
        cmd_set_viewport_with_count: load_opt!(
            vk::PFN_vkCmdSetViewportWithCount,
            c"vkCmdSetViewportWithCount",
            c"vkCmdSetViewportWithCountEXT"
        ),
        cmd_set_scissor_with_count: load_opt!(
            vk::PFN_vkCmdSetScissorWithCount,
            c"vkCmdSetScissorWithCount",
            c"vkCmdSetScissorWithCountEXT"
        ),
        create_shaders_ext: load_opt!(vk::PFN_vkCreateShadersEXT, c"vkCreateShadersEXT"),
        destroy_shader_ext: load_opt!(vk::PFN_vkDestroyShaderEXT, c"vkDestroyShaderEXT"),
        create_render_pass2: load_opt!(
            vk::PFN_vkCreateRenderPass2,
            c"vkCreateRenderPass2",
            c"vkCreateRenderPass2KHR"
        ),
        create_swapchain_khr: load_opt!(vk::PFN_vkCreateSwapchainKHR, c"vkCreateSwapchainKHR"),
        destroy_swapchain_khr: load_opt!(vk::PFN_vkDestroySwapchainKHR, c"vkDestroySwapchainKHR"),
        get_swapchain_images_khr: load_opt!(
            vk::PFN_vkGetSwapchainImagesKHR,
            c"vkGetSwapchainImagesKHR"
        ),
        queue_submit2: load_opt!(
            vk::PFN_vkQueueSubmit2,
            c"vkQueueSubmit2",
            c"vkQueueSubmit2KHR"
        ),
        queue_present_khr: load_opt!(vk::PFN_vkQueuePresentKHR, c"vkQueuePresentKHR"),
        set_debug_utils_object_name_ext: load_opt!(
            vk::PFN_vkSetDebugUtilsObjectNameEXT,
            c"vkSetDebugUtilsObjectNameEXT"
        ),
    };

    let ctx = Arc::new(DeviceFrameCtx {
        device,
        physical_device: physical,
        device_name,
        mem_props,
        queue_family_flags,
        fns,
        format_transfer_src_cache: Default::default(),
        images: Default::default(),
        image_views: Default::default(),
        swapchains: Default::default(),
        framebuffers: Default::default(),
        render_passes: Default::default(),
        shaders: Default::default(),
        pipelines: Default::default(),
        pool_families: Default::default(),
        cmd_families: Default::default(),
        queue_families: Default::default(),
        next_pass_seq: AtomicU32::new(1),
        submit_counter: AtomicU32::new(0),
        captures_this_frame: AtomicU32::new(0),
        skipped_captures_this_frame: AtomicU32::new(0),
        cmd_states: Default::default(),
        submitted_pending: Default::default(),
        submitted_staging_bytes: AtomicU64::new(0),
        flushed_passes: Default::default(),
        last_swapchain_extent: Default::default(),
        oneshot_pools: Default::default(),
    });

    devices_map()
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .insert(device.as_raw(), ctx);
}

/// # Safety
/// Called from `vkDestroyDevice` before the downstream call, with a live device.
pub unsafe fn on_device_destroyed(device: vk::Device) {
    let ctx = devices_map()
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&device.as_raw());
    let Some(ctx) = ctx else { return };
    let Some(d) = device_dispatch(device) else {
        return;
    };
    // Free any remaining staging allocations and one-shot pools before destroying device.
    let pending = std::mem::take(
        &mut *ctx
            .submitted_pending
            .lock()
            .unwrap_or_else(|e| e.into_inner()),
    );
    for p in pending {
        for c in p.captures {
            destroy_staging(&d.table, &c.staging);
        }
    }
    let mut cmds = ctx.cmd_states.lock().unwrap_or_else(|e| e.into_inner());
    for (_, st) in cmds.drain() {
        for p in st.pending_passes {
            for c in p.captures {
                destroy_staging(&d.table, &c.staging);
            }
        }
    }
    let mut pools = ctx.oneshot_pools.lock().unwrap_or_else(|e| e.into_inner());
    for (_, pool) in pools.drain() {
        (d.table.fp_v1_0().destroy_command_pool)(device, pool, std::ptr::null());
    }
}

pub fn on_queue_retrieved(device: vk::Device, queue: vk::Queue, family: u32) {
    if let Some(ctx) = device_ctx(device) {
        ctx.queue_families
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(queue.as_raw(), family);
    }
}

pub fn on_command_buffers_allocated(
    device: vk::Device,
    pool: vk::CommandPool,
    cmds: &[vk::CommandBuffer],
) {
    if let Some(ctx) = device_ctx(device) {
        let fam = ctx
            .pool_families
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&pool.as_raw())
            .copied()
            .unwrap_or(0);
        let mut cf = ctx.cmd_families.write().unwrap_or_else(|e| e.into_inner());
        for c in cmds {
            cf.insert(c.as_raw(), fam);
        }
    }
}

/// # Safety
/// Called from `vkFreeCommandBuffers` with the handles being freed.
pub unsafe fn on_command_buffers_freed(device: vk::Device, cmds: &[vk::CommandBuffer]) {
    let Some(ctx) = device_ctx(device) else {
        return;
    };
    {
        let mut cf = ctx.cmd_families.write().unwrap_or_else(|e| e.into_inner());
        for c in cmds {
            cf.remove(&c.as_raw());
        }
    }
    let removed: Vec<CmdFrameState> = {
        let mut map = ctx.cmd_states.lock().unwrap_or_else(|e| e.into_inner());
        cmds.iter()
            .filter_map(|c| map.remove(&c.as_raw()))
            .collect()
    };
    if !removed.is_empty()
        && let Some(d) = device_dispatch(device)
    {
        for st in removed {
            for p in st.pending_passes {
                for c in p.captures {
                    destroy_staging(&d.table, &c.staging);
                }
            }
        }
    }
}

pub fn on_command_pool_destroyed(device: vk::Device, pool: vk::CommandPool) {
    if let Some(ctx) = device_ctx(device) {
        ctx.pool_families
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&pool.as_raw());
    }
}

/// Filter out `VK_KHR_unified_image_layouts` during device extension enumeration when
/// `hide_unified_layouts()` is active so engines like `xcl-vk` emit per-image
/// `VkImageMemoryBarrier2` barriers for compute storage writes.
///
/// # Safety
/// Called from `vkCreateDevice` with the caller's valid `VkDeviceCreateInfo`.
pub unsafe fn filter_device_extensions(
    next: vk::PFN_vkEnumerateDeviceExtensionProperties,
    physical: vk::PhysicalDevice,
    layer_name: *const c_char,
    count: *mut u32,
    props: *mut vk::ExtensionProperties,
) -> vk::Result {
    if !hide_unified_layouts() || !layer_name.is_null() || count.is_null() {
        return next(physical, layer_name, count, props);
    }
    let mut total: u32 = 0;
    let r = next(physical, layer_name, &mut total, std::ptr::null_mut());
    if r != vk::Result::SUCCESS {
        return r;
    }
    let mut all = vec![vk::ExtensionProperties::default(); total as usize];
    let r = next(physical, layer_name, &mut total, all.as_mut_ptr());
    if r != vk::Result::SUCCESS && r != vk::Result::INCOMPLETE {
        return r;
    }
    all.truncate(total as usize);
    all.retain(|e| CStr::from_ptr(e.extension_name.as_ptr()) != c"VK_KHR_unified_image_layouts");
    if props.is_null() {
        *count = all.len() as u32;
        return vk::Result::SUCCESS;
    }
    let cap = *count as usize;
    let copy_n = cap.min(all.len());
    std::ptr::copy_nonoverlapping(all.as_ptr(), props, copy_n);
    *count = copy_n as u32;
    if cap < all.len() {
        vk::Result::INCOMPLETE
    } else {
        vk::Result::SUCCESS
    }
}

unsafe fn find_host_staging_memory_type(
    mem_props: &vk::PhysicalDeviceMemoryProperties,
    type_bits: u32,
) -> Option<u32> {
    let cached = vk::MemoryPropertyFlags::HOST_VISIBLE
        | vk::MemoryPropertyFlags::HOST_COHERENT
        | vk::MemoryPropertyFlags::HOST_CACHED;
    for i in 0..mem_props.memory_type_count {
        if (type_bits & (1u32 << i)) != 0
            && mem_props.memory_types[i as usize]
                .property_flags
                .contains(cached)
        {
            return Some(i);
        }
    }
    let coherent = vk::MemoryPropertyFlags::HOST_VISIBLE | vk::MemoryPropertyFlags::HOST_COHERENT;
    (0..mem_props.memory_type_count).find(|&i| {
        (type_bits & (1u32 << i)) != 0
            && mem_props.memory_types[i as usize]
                .property_flags
                .contains(coherent)
    })
}

unsafe fn allocate_staging(
    dev: &ash::Device,
    mem_props: &vk::PhysicalDeviceMemoryProperties,
    size: u64,
) -> Option<StagingAlloc> {
    let device = dev.handle();
    let bci = vk::BufferCreateInfo::default()
        .size(size.max(16))
        .usage(vk::BufferUsageFlags::TRANSFER_DST)
        .sharing_mode(vk::SharingMode::EXCLUSIVE);
    let mut buffer = vk::Buffer::null();
    if (dev.fp_v1_0().create_buffer)(device, &bci, std::ptr::null(), &mut buffer)
        != vk::Result::SUCCESS
    {
        return None;
    }
    let mut req = vk::MemoryRequirements::default();
    (dev.fp_v1_0().get_buffer_memory_requirements)(device, buffer, &mut req);
    let Some(mem_type) = find_host_staging_memory_type(mem_props, req.memory_type_bits) else {
        (dev.fp_v1_0().destroy_buffer)(device, buffer, std::ptr::null());
        return None;
    };
    let mai = vk::MemoryAllocateInfo::default()
        .allocation_size(req.size)
        .memory_type_index(mem_type);
    let mut memory = vk::DeviceMemory::null();
    if (dev.fp_v1_0().allocate_memory)(device, &mai, std::ptr::null(), &mut memory)
        != vk::Result::SUCCESS
    {
        (dev.fp_v1_0().destroy_buffer)(device, buffer, std::ptr::null());
        return None;
    }
    if (dev.fp_v1_0().bind_buffer_memory)(device, buffer, memory, 0) != vk::Result::SUCCESS {
        (dev.fp_v1_0().free_memory)(device, memory, std::ptr::null());
        (dev.fp_v1_0().destroy_buffer)(device, buffer, std::ptr::null());
        return None;
    }
    Some(StagingAlloc {
        buffer,
        memory,
        size,
    })
}

unsafe fn destroy_staging(dev: &ash::Device, s: &StagingAlloc) {
    let device = dev.handle();
    (dev.fp_v1_0().destroy_buffer)(device, s.buffer, std::ptr::null());
    (dev.fp_v1_0().free_memory)(device, s.memory, std::ptr::null());
}

fn format_supports_transfer_src(
    d: &crate::DeviceDispatch,
    ctx: &DeviceFrameCtx,
    format: vk::Format,
    tiling: vk::ImageTiling,
) -> bool {
    let key = (format.as_raw(), tiling.as_raw());
    if let Some(&cached) = ctx
        .format_transfer_src_cache
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(&key)
    {
        return cached;
    }
    let props = unsafe {
        d.instance
            .get_physical_device_format_properties(ctx.physical_device, format)
    };
    let features = if tiling == vk::ImageTiling::LINEAR {
        props.linear_tiling_features
    } else {
        props.optimal_tiling_features
    };
    let ok = features.contains(vk::FormatFeatureFlags::TRANSFER_SRC);
    ctx.format_transfer_src_cache
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key, ok);
    ok
}

fn cmd_supports_transfer(ctx: &DeviceFrameCtx, cmd: vk::CommandBuffer) -> bool {
    let fam = ctx
        .cmd_families
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(&cmd.as_raw())
        .copied()
        .unwrap_or(0);
    ctx.queue_family_flags
        .get(fam as usize)
        .copied()
        .unwrap_or(vk::QueueFlags::GRAPHICS)
        .intersects(vk::QueueFlags::GRAPHICS | vk::QueueFlags::COMPUTE | vk::QueueFlags::TRANSFER)
}

fn can_capture_image(meta: &ImageMeta, fmt: vk::Format, is_depth: bool) -> bool {
    let cfg = config();
    if is_depth && !cfg.include_depth {
        return false;
    }
    if meta.image_type != vk::ImageType::TYPE_2D || meta.samples != vk::SampleCountFlags::TYPE_1 {
        return false;
    }
    if !meta.supports_transfer_src {
        return false;
    }
    let max_dim = meta.extent.width.max(meta.extent.height);
    if cfg.min_extent > 0 && max_dim < cfg.min_extent {
        return false;
    }
    format_info(fmt).is_some()
}

/// One image subresource in the layout it is in now.
#[derive(Clone, Copy)]
struct Subresource {
    image: u64,
    mip_level: u32,
    array_layer: u32,
    layout: vk::ImageLayout,
    is_depth: bool,
}

/// Record a layout-preserving `vkCmdCopyImageToBuffer` into a freshly allocated staging buffer.
/// Must ONLY be called OUTSIDE a render pass on a transfer-capable command buffer!
unsafe fn record_image_readback(
    d: &crate::DeviceDispatch,
    ctx: &DeviceFrameCtx,
    cmd: vk::CommandBuffer,
    role: String,
    view_handle: Option<u64>,
    format: vk::Format,
    sub: Subresource,
) -> Option<PendingCapture> {
    let Subresource {
        image: image_handle,
        mip_level,
        array_layer,
        layout: current_layout,
        is_depth,
    } = sub;
    if matches!(
        current_layout,
        vk::ImageLayout::UNDEFINED | vk::ImageLayout::PREINITIALIZED
    ) {
        return None;
    }
    let cfg = config();
    if cfg.max_captures_per_frame > 0
        && ctx.captures_this_frame.load(Ordering::Relaxed) as usize >= cfg.max_captures_per_frame
    {
        ctx.skipped_captures_this_frame
            .fetch_add(1, Ordering::Relaxed);
        return None;
    }
    let meta = ctx
        .images
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(&image_handle)
        .cloned()?;
    if !can_capture_image(&meta, format, is_depth) {
        return None;
    }
    let finfo = format_info(format)?;
    let w = (meta.extent.width >> mip_level).max(1);
    let h = (meta.extent.height >> mip_level).max(1);
    let byte_size = (w as u64)
        .checked_mul(h as u64)?
        .checked_mul(finfo.bytes_per_pixel as u64)?;
    let staging = allocate_staging(&d.table, &ctx.mem_props, byte_size)?;

    let image = vk::Image::from_raw(image_handle);
    let subrange = vk::ImageSubresourceRange {
        aspect_mask: finfo.copy_aspect,
        base_mip_level: mip_level,
        level_count: 1,
        base_array_layer: array_layer,
        layer_count: 1,
    };

    // Use GENERAL directly if already GENERAL (spec-valid for vkCmdCopyImageToBuffer!),
    // otherwise transition current_layout -> TRANSFER_SRC_OPTIMAL -> current_layout.
    let copy_layout = if current_layout == vk::ImageLayout::GENERAL {
        vk::ImageLayout::GENERAL
    } else {
        vk::ImageLayout::TRANSFER_SRC_OPTIMAL
    };

    let pre_barrier = vk::ImageMemoryBarrier::default()
        .src_access_mask(vk::AccessFlags::MEMORY_WRITE)
        .dst_access_mask(vk::AccessFlags::TRANSFER_READ)
        .old_layout(current_layout)
        .new_layout(copy_layout)
        .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
        .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
        .image(image)
        .subresource_range(subrange);
    (d.table.fp_v1_0().cmd_pipeline_barrier)(
        cmd,
        vk::PipelineStageFlags::ALL_COMMANDS,
        vk::PipelineStageFlags::TRANSFER,
        vk::DependencyFlags::empty(),
        0,
        std::ptr::null(),
        0,
        std::ptr::null(),
        1,
        &pre_barrier,
    );

    let region = vk::BufferImageCopy {
        buffer_offset: 0,
        buffer_row_length: 0,
        buffer_image_height: 0,
        image_subresource: vk::ImageSubresourceLayers {
            aspect_mask: finfo.copy_aspect,
            mip_level,
            base_array_layer: array_layer,
            layer_count: 1,
        },
        image_offset: vk::Offset3D { x: 0, y: 0, z: 0 },
        image_extent: vk::Extent3D {
            width: w,
            height: h,
            depth: 1,
        },
    };
    (d.table.fp_v1_0().cmd_copy_image_to_buffer)(
        cmd,
        image,
        copy_layout,
        staging.buffer,
        1,
        &region,
    );

    // Ensure host visibility of buffer writes + restore original image layout.
    let buf_barrier = vk::BufferMemoryBarrier::default()
        .src_access_mask(vk::AccessFlags::TRANSFER_WRITE)
        .dst_access_mask(vk::AccessFlags::HOST_READ)
        .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
        .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
        .buffer(staging.buffer)
        .offset(0)
        .size(vk::WHOLE_SIZE);
    let post_barrier = vk::ImageMemoryBarrier::default()
        .src_access_mask(vk::AccessFlags::TRANSFER_READ)
        .dst_access_mask(vk::AccessFlags::MEMORY_READ | vk::AccessFlags::MEMORY_WRITE)
        .old_layout(copy_layout)
        .new_layout(current_layout)
        .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
        .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
        .image(image)
        .subresource_range(subrange);
    (d.table.fp_v1_0().cmd_pipeline_barrier)(
        cmd,
        vk::PipelineStageFlags::TRANSFER,
        vk::PipelineStageFlags::ALL_COMMANDS | vk::PipelineStageFlags::HOST,
        vk::DependencyFlags::empty(),
        0,
        std::ptr::null(),
        1,
        &buf_barrier,
        1,
        &post_barrier,
    );

    ctx.captures_this_frame.fetch_add(1, Ordering::Relaxed);
    Some(PendingCapture {
        role,
        image_handle,
        image_name: meta.debug_name,
        view_handle,
        format,
        width: w,
        height: h,
        mip_level,
        array_layer,
        layout: layout_short_name(current_layout),
        staging,
    })
}

fn snapshot_shaders_for_cmd(
    ctx: &DeviceFrameCtx,
    bound: &HashMap<&'static str, u64>,
    compute_only: bool,
) -> Vec<ShaderBindingSummary> {
    let shaders = ctx.shaders.read().unwrap_or_else(|e| e.into_inner());
    let order: &[&str] = if compute_only {
        &["CS"]
    } else {
        &["TS", "MS", "VS", "TCS", "TES", "GS", "FS"]
    };
    let mut out = Vec::new();
    for &st in order {
        if let Some(&handle) = bound.get(st)
            && handle != 0
        {
            let name = shaders.get(&handle).and_then(|m| m.debug_name.clone());
            out.push(ShaderBindingSummary {
                stage: st.to_string(),
                handle_hex: format!("0x{handle:x}"),
                debug_name: name,
            });
        }
    }
    out
}

fn pipeline_name_for_handle(ctx: &DeviceFrameCtx, handle: Option<u64>) -> Option<String> {
    let h = handle?;
    if h == 0 {
        return None;
    }
    let pipes = ctx.pipelines.read().unwrap_or_else(|e| e.into_inner());
    Some(
        pipes
            .get(&h)
            .and_then(|p| p.debug_name.clone())
            .unwrap_or_else(|| format!("pipe_0x{h:x}")),
    )
}

/// Analyze GPU-completed pending passes on CPU, write optional PNGs, and free staging buffers.
unsafe fn finalize_pending_passes(
    d: &crate::DeviceDispatch,
    ctx: &DeviceFrameCtx,
    pending: Vec<PendingPass>,
    frame_index: u64,
    swapchain_extent: Option<[u32; 2]>,
) -> Vec<FramePassRecord> {
    let cfg = config();
    let multi_frame = cfg.target_frames.len() > 1;
    let png_dir = if multi_frame {
        cfg.out_dir.join(format!("frame_{frame_index}_pngs"))
    } else {
        cfg.out_dir.join("pngs")
    };

    let mut out = Vec::with_capacity(pending.len());
    for p in pending {
        let mut rec = FramePassRecord {
            seq: p.seq,
            kind: p.kind,
            submit_index: p.submit_index,
            draw_count: p.draw_count,
            dispatch_count: p.dispatch_count,
            dispatch_groups: p.dispatch_groups,
            dispatch_indirect: p.dispatch_indirect,
            viewport: p.viewport,
            scissor: p.scissor,
            shaders: p.shaders,
            pipeline_name: p.pipeline_name,
            barrier_detail: p.barrier_detail,
            captures: Vec::with_capacity(p.captures.len()),
        };
        let shader_label = primary_shader_label(&rec);

        for c in p.captures {
            let mut ptr: *mut c_void = std::ptr::null_mut();
            let map_res = (d.table.fp_v1_0().map_memory)(
                ctx.device,
                c.staging.memory,
                0,
                c.staging.size,
                vk::MemoryMapFlags::empty(),
                &mut ptr,
            );
            if map_res == vk::Result::SUCCESS && !ptr.is_null() {
                let bytes = std::slice::from_raw_parts(ptr as *const u8, c.staging.size as usize);
                if let Ok((stats, pixels)) = analyze_image(
                    c.format,
                    c.width,
                    c.height,
                    bytes,
                    &cfg.pixels,
                    swapchain_extent,
                ) {
                    let fmt_name = format_info(c.format).map(|f| f.name).unwrap_or("UNKNOWN");
                    let mut png_rel = None;
                    if cfg.dump_pngs {
                        let fname = build_png_filename(
                            rec.seq,
                            rec.kind,
                            &shader_label,
                            &c.role,
                            c.width,
                            c.height,
                            fmt_name,
                        );
                        let full_png = png_dir.join(&fname);
                        if write_png(
                            &full_png,
                            c.format,
                            c.width,
                            c.height,
                            bytes,
                            cfg.nan_overlay,
                        )
                        .is_ok()
                        {
                            let prefix = if multi_frame {
                                format!("frame_{frame_index}_pngs/")
                            } else {
                                "pngs/".to_string()
                            };
                            png_rel = Some(format!("{prefix}{fname}"));
                        }
                    }
                    rec.captures.push(PassAttachmentCapture {
                        role: c.role,
                        image_hex: format!("0x{:x}", c.image_handle),
                        image_name: c.image_name,
                        view_hex: c.view_handle.map(|v| format!("0x{v:x}")),
                        format: fmt_name.to_string(),
                        width: c.width,
                        height: c.height,
                        mip_level: c.mip_level,
                        array_layer: c.array_layer,
                        layout: c.layout,
                        stats,
                        pixels,
                        png_file: png_rel,
                    });
                }
                (d.table.fp_v1_0().unmap_memory)(ctx.device, c.staging.memory);
            }
            destroy_staging(&d.table, &c.staging);
        }

        if !rec.captures.is_empty() {
            out.push(rec);
        }
    }
    out
}

/// Capture the presented swapchain image with a tiny one-shot command buffer (called only on target frame N after `vkDeviceWaitIdle`).
unsafe fn capture_presented_swapchain_image(
    d: &crate::DeviceDispatch,
    ctx: &DeviceFrameCtx,
    present_queue: vk::Queue,
    image_handle: u64,
    format: vk::Format,
) -> Option<PendingPass> {
    let fam = ctx
        .queue_families
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(&present_queue.as_raw())
        .copied()
        .unwrap_or(0);
    let qflags = ctx
        .queue_family_flags
        .get(fam as usize)
        .copied()
        .unwrap_or(vk::QueueFlags::GRAPHICS);
    if !qflags
        .intersects(vk::QueueFlags::GRAPHICS | vk::QueueFlags::COMPUTE | vk::QueueFlags::TRANSFER)
    {
        return None;
    }

    let pool = {
        let mut pools = ctx.oneshot_pools.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&existing) = pools.get(&fam) {
            existing
        } else {
            let pci = vk::CommandPoolCreateInfo::default()
                .queue_family_index(fam)
                .flags(vk::CommandPoolCreateFlags::TRANSIENT);
            let mut p = vk::CommandPool::null();
            if (d.table.fp_v1_0().create_command_pool)(ctx.device, &pci, std::ptr::null(), &mut p)
                != vk::Result::SUCCESS
            {
                return None;
            }
            pools.insert(fam, p);
            p
        }
    };

    let ai = vk::CommandBufferAllocateInfo::default()
        .command_pool(pool)
        .level(vk::CommandBufferLevel::PRIMARY)
        .command_buffer_count(1);
    let mut cmd = vk::CommandBuffer::null();
    if (d.table.fp_v1_0().allocate_command_buffers)(ctx.device, &ai, &mut cmd)
        != vk::Result::SUCCESS
    {
        return None;
    }

    let bi =
        vk::CommandBufferBeginInfo::default().flags(vk::CommandBufferUsageFlags::ONE_TIME_SUBMIT);
    if (d.table.fp_v1_0().begin_command_buffer)(cmd, &bi) != vk::Result::SUCCESS {
        (d.table.fp_v1_0().free_command_buffers)(ctx.device, pool, 1, &cmd);
        return None;
    }

    let cap = record_image_readback(
        d,
        ctx,
        cmd,
        "swapchain".to_string(),
        None,
        format,
        Subresource {
            image: image_handle,
            mip_level: 0,
            array_layer: 0,
            layout: vk::ImageLayout::PRESENT_SRC_KHR,
            is_depth: false,
        },
    );
    let _ = (d.table.fp_v1_0().end_command_buffer)(cmd);

    let Some(cap) = cap else {
        (d.table.fp_v1_0().free_command_buffers)(ctx.device, pool, 1, &cmd);
        return None;
    };

    let si = vk::SubmitInfo::default().command_buffers(std::slice::from_ref(&cmd));
    let sub_res = (d.table.fp_v1_0().queue_submit)(present_queue, 1, &si, vk::Fence::null());
    if sub_res == vk::Result::SUCCESS {
        let _ = (d.table.fp_v1_0().queue_wait_idle)(present_queue);
    }
    (d.table.fp_v1_0().free_command_buffers)(ctx.device, pool, 1, &cmd);

    if sub_res != vk::Result::SUCCESS {
        destroy_staging(&d.table, &cap.staging);
        return None;
    }

    let seq = ctx.next_pass_seq.fetch_add(1, Ordering::Relaxed);
    let submit_index = ctx.submit_counter.load(Ordering::Relaxed);
    Some(PendingPass {
        seq,
        kind: PassKind::Present,
        submit_index,
        draw_count: 0,
        dispatch_count: 0,
        dispatch_groups: None,
        dispatch_indirect: false,
        viewport: None,
        scissor: None,
        shaders: Vec::new(),
        pipeline_name: Some("swapchain_present".to_string()),
        barrier_detail: None,
        captures: vec![cap],
    })
}

// ============================================================================
// Metadata hooks (always lightweight across all frames)
// ============================================================================

unsafe extern "system" fn fd_vkCreateCommandPool(
    device: vk::Device,
    info: *const vk::CommandPoolCreateInfo,
    alloc: *const vk::AllocationCallbacks,
    out: *mut vk::CommandPool,
) -> vk::Result {
    let Some(d) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let r = (d.table.fp_v1_0().create_command_pool)(device, info, alloc, out);
    if r == vk::Result::SUCCESS
        && !info.is_null()
        && !out.is_null()
        && let Some(ctx) = device_ctx(device)
    {
        ctx.pool_families
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert((*out).as_raw(), (*info).queue_family_index);
    }
    r
}

unsafe extern "system" fn fd_vkCreateImage(
    device: vk::Device,
    info: *const vk::ImageCreateInfo,
    alloc: *const vk::AllocationCallbacks,
    out: *mut vk::Image,
) -> vk::Result {
    let Some(d) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    if info.is_null() {
        return (d.table.fp_v1_0().create_image)(device, info, alloc, out);
    }
    let ctx = device_ctx(device);
    let mut modified = *info;
    let mut supports_transfer_src = modified.usage.contains(vk::ImageUsageFlags::TRANSFER_SRC);
    if !supports_transfer_src
        && modified.image_type == vk::ImageType::TYPE_2D
        && modified.samples == vk::SampleCountFlags::TYPE_1
        && !modified
            .usage
            .contains(vk::ImageUsageFlags::TRANSIENT_ATTACHMENT)
        && let Some(ref c) = ctx
        && format_supports_transfer_src(&d, c, modified.format, modified.tiling)
    {
        modified.usage |= vk::ImageUsageFlags::TRANSFER_SRC;
        supports_transfer_src = true;
    }
    let mut r = (d.table.fp_v1_0().create_image)(device, &modified, alloc, out);
    if r != vk::Result::SUCCESS && modified.usage != (*info).usage {
        // Fallback to original flags if driver rejected added TRANSFER_SRC (e.g. external/format list)
        supports_transfer_src = (*info).usage.contains(vk::ImageUsageFlags::TRANSFER_SRC);
        r = (d.table.fp_v1_0().create_image)(device, info, alloc, out);
    }
    if r == vk::Result::SUCCESS
        && !out.is_null()
        && let Some(c) = ctx
    {
        c.images.write().unwrap_or_else(|e| e.into_inner()).insert(
            (*out).as_raw(),
            ImageMeta {
                format: (*info).format,
                extent: (*info).extent,
                samples: (*info).samples,
                image_type: (*info).image_type,
                usage: if supports_transfer_src {
                    modified.usage
                } else {
                    (*info).usage
                },
                supports_transfer_src,
                debug_name: None,
            },
        );
    }
    r
}

unsafe extern "system" fn fd_vkDestroyImage(
    device: vk::Device,
    image: vk::Image,
    alloc: *const vk::AllocationCallbacks,
) {
    if let Some(ctx) = device_ctx(device) {
        ctx.images
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&image.as_raw());
    }
    if let Some(d) = device_dispatch(device) {
        (d.table.fp_v1_0().destroy_image)(device, image, alloc);
    }
}

unsafe extern "system" fn fd_vkCreateImageView(
    device: vk::Device,
    info: *const vk::ImageViewCreateInfo,
    alloc: *const vk::AllocationCallbacks,
    out: *mut vk::ImageView,
) -> vk::Result {
    let Some(d) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let r = (d.table.fp_v1_0().create_image_view)(device, info, alloc, out);
    if r == vk::Result::SUCCESS
        && !info.is_null()
        && !out.is_null()
        && let Some(ctx) = device_ctx(device)
    {
        ctx.image_views
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                (*out).as_raw(),
                ImageViewMeta {
                    image: (*info).image.as_raw(),
                    view_format: (*info).format,
                    base_mip_level: (*info).subresource_range.base_mip_level,
                    base_array_layer: (*info).subresource_range.base_array_layer,
                },
            );
    }
    r
}

unsafe extern "system" fn fd_vkDestroyImageView(
    device: vk::Device,
    view: vk::ImageView,
    alloc: *const vk::AllocationCallbacks,
) {
    if let Some(ctx) = device_ctx(device) {
        ctx.image_views
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&view.as_raw());
    }
    if let Some(d) = device_dispatch(device) {
        (d.table.fp_v1_0().destroy_image_view)(device, view, alloc);
    }
}

unsafe extern "system" fn fd_vkCreateFramebuffer(
    device: vk::Device,
    info: *const vk::FramebufferCreateInfo,
    alloc: *const vk::AllocationCallbacks,
    out: *mut vk::Framebuffer,
) -> vk::Result {
    let Some(d) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let r = (d.table.fp_v1_0().create_framebuffer)(device, info, alloc, out);
    if r == vk::Result::SUCCESS
        && !info.is_null()
        && !out.is_null()
        && let Some(ctx) = device_ctx(device)
    {
        let atts = if (*info).attachment_count > 0 && !(*info).p_attachments.is_null() {
            std::slice::from_raw_parts((*info).p_attachments, (*info).attachment_count as usize)
                .iter()
                .map(|v| v.as_raw())
                .collect()
        } else {
            Vec::new()
        };
        ctx.framebuffers
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert((*out).as_raw(), FramebufferMeta { attachments: atts });
    }
    r
}

unsafe extern "system" fn fd_vkDestroyFramebuffer(
    device: vk::Device,
    fb: vk::Framebuffer,
    alloc: *const vk::AllocationCallbacks,
) {
    if let Some(ctx) = device_ctx(device) {
        ctx.framebuffers
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&fb.as_raw());
    }
    if let Some(d) = device_dispatch(device) {
        (d.table.fp_v1_0().destroy_framebuffer)(device, fb, alloc);
    }
}

unsafe extern "system" fn fd_vkCreateRenderPass(
    device: vk::Device,
    info: *const vk::RenderPassCreateInfo,
    alloc: *const vk::AllocationCallbacks,
    out: *mut vk::RenderPass,
) -> vk::Result {
    let Some(d) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let r = (d.table.fp_v1_0().create_render_pass)(device, info, alloc, out);
    if r == vk::Result::SUCCESS
        && !info.is_null()
        && !out.is_null()
        && let Some(ctx) = device_ctx(device)
    {
        let mut final_layouts = Vec::new();
        let mut is_depth = Vec::new();
        if (*info).attachment_count > 0 && !(*info).p_attachments.is_null() {
            let atts = std::slice::from_raw_parts(
                (*info).p_attachments,
                (*info).attachment_count as usize,
            );
            for a in atts {
                final_layouts.push(a.final_layout);
                is_depth.push(format_info(a.format).is_some_and(|f| f.is_depth));
            }
        }
        ctx.render_passes
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                (*out).as_raw(),
                RenderPassMeta {
                    final_layouts,
                    is_depth,
                },
            );
    }
    r
}

unsafe extern "system" fn fd_vkCreateRenderPass2(
    device: vk::Device,
    info: *const vk::RenderPassCreateInfo2,
    alloc: *const vk::AllocationCallbacks,
    out: *mut vk::RenderPass,
) -> vk::Result {
    let Some(ctx) = device_ctx(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(f) = ctx.fns.create_render_pass2 else {
        return vk::Result::ERROR_EXTENSION_NOT_PRESENT;
    };
    let r = f(device, info, alloc, out);
    if r == vk::Result::SUCCESS && !info.is_null() && !out.is_null() {
        let mut final_layouts = Vec::new();
        let mut is_depth = Vec::new();
        if (*info).attachment_count > 0 && !(*info).p_attachments.is_null() {
            let atts = std::slice::from_raw_parts(
                (*info).p_attachments,
                (*info).attachment_count as usize,
            );
            for a in atts {
                final_layouts.push(a.final_layout);
                is_depth.push(format_info(a.format).is_some_and(|f| f.is_depth));
            }
        }
        ctx.render_passes
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                (*out).as_raw(),
                RenderPassMeta {
                    final_layouts,
                    is_depth,
                },
            );
    }
    r
}

unsafe extern "system" fn fd_vkDestroyRenderPass(
    device: vk::Device,
    rp: vk::RenderPass,
    alloc: *const vk::AllocationCallbacks,
) {
    if let Some(ctx) = device_ctx(device) {
        ctx.render_passes
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&rp.as_raw());
    }
    if let Some(d) = device_dispatch(device) {
        (d.table.fp_v1_0().destroy_render_pass)(device, rp, alloc);
    }
}

unsafe extern "system" fn fd_vkCreateSwapchainKHR(
    device: vk::Device,
    info: *const vk::SwapchainCreateInfoKHR,
    alloc: *const vk::AllocationCallbacks,
    out: *mut vk::SwapchainKHR,
) -> vk::Result {
    let Some(ctx) = device_ctx(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(f) = ctx.fns.create_swapchain_khr else {
        return vk::Result::ERROR_EXTENSION_NOT_PRESENT;
    };
    if info.is_null() {
        return f(device, info, alloc, out);
    }
    let mut modified = *info;
    let mut supports_transfer_src = modified
        .image_usage
        .contains(vk::ImageUsageFlags::TRANSFER_SRC);
    if !supports_transfer_src {
        modified.image_usage |= vk::ImageUsageFlags::TRANSFER_SRC;
        supports_transfer_src = true;
    }
    let mut r = f(device, &modified, alloc, out);
    if r != vk::Result::SUCCESS && modified.image_usage != (*info).image_usage {
        supports_transfer_src = (*info)
            .image_usage
            .contains(vk::ImageUsageFlags::TRANSFER_SRC);
        r = f(device, info, alloc, out);
    }
    if r == vk::Result::SUCCESS && !out.is_null() {
        let ext = (*info).image_extent;
        *ctx.last_swapchain_extent
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some([ext.width, ext.height]);
        ctx.swapchains
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                (*out).as_raw(),
                SwapchainMeta {
                    format: (*info).image_format,
                    extent: ext,
                    supports_transfer_src,
                    images: Vec::new(),
                },
            );
    }
    r
}

unsafe extern "system" fn fd_vkGetSwapchainImagesKHR(
    device: vk::Device,
    swapchain: vk::SwapchainKHR,
    count: *mut u32,
    images: *mut vk::Image,
) -> vk::Result {
    let Some(ctx) = device_ctx(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(f) = ctx.fns.get_swapchain_images_khr else {
        return vk::Result::ERROR_EXTENSION_NOT_PRESENT;
    };
    let r = f(device, swapchain, count, images);
    if (r == vk::Result::SUCCESS || r == vk::Result::INCOMPLETE)
        && !count.is_null()
        && !images.is_null()
    {
        let slice = std::slice::from_raw_parts(images, *count as usize);
        let meta_opt = {
            let mut scs = ctx.swapchains.write().unwrap_or_else(|e| e.into_inner());
            if let Some(sc) = scs.get_mut(&swapchain.as_raw()) {
                sc.images = slice.iter().map(|i| i.as_raw()).collect();
                Some(sc.clone())
            } else {
                None
            }
        };
        if let Some(sc) = meta_opt {
            let mut imgs = ctx.images.write().unwrap_or_else(|e| e.into_inner());
            for (idx, &img) in slice.iter().enumerate() {
                imgs.insert(
                    img.as_raw(),
                    ImageMeta {
                        format: sc.format,
                        extent: vk::Extent3D {
                            width: sc.extent.width,
                            height: sc.extent.height,
                            depth: 1,
                        },
                        samples: vk::SampleCountFlags::TYPE_1,
                        image_type: vk::ImageType::TYPE_2D,
                        usage: if sc.supports_transfer_src {
                            vk::ImageUsageFlags::COLOR_ATTACHMENT
                                | vk::ImageUsageFlags::TRANSFER_SRC
                        } else {
                            vk::ImageUsageFlags::COLOR_ATTACHMENT
                        },
                        supports_transfer_src: sc.supports_transfer_src,
                        debug_name: Some(format!("swapchain[{idx}]")),
                    },
                );
            }
        }
    }
    r
}

unsafe extern "system" fn fd_vkDestroySwapchainKHR(
    device: vk::Device,
    swapchain: vk::SwapchainKHR,
    alloc: *const vk::AllocationCallbacks,
) {
    if let Some(ctx) = device_ctx(device) {
        if let Some(sc) = ctx
            .swapchains
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&swapchain.as_raw())
        {
            let mut imgs = ctx.images.write().unwrap_or_else(|e| e.into_inner());
            for img in sc.images {
                imgs.remove(&img);
            }
        }
        if let Some(f) = ctx.fns.destroy_swapchain_khr {
            f(device, swapchain, alloc);
        }
    }
}

unsafe extern "system" fn fd_vkCreateShadersEXT(
    device: vk::Device,
    create_info_count: u32,
    create_infos: *const vk::ShaderCreateInfoEXT,
    alloc: *const vk::AllocationCallbacks,
    shaders: *mut vk::ShaderEXT,
) -> vk::Result {
    let Some(ctx) = device_ctx(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(f) = ctx.fns.create_shaders_ext else {
        return vk::Result::ERROR_EXTENSION_NOT_PRESENT;
    };
    let r = f(device, create_info_count, create_infos, alloc, shaders);
    if r == vk::Result::SUCCESS && !create_infos.is_null() && !shaders.is_null() {
        let infos = std::slice::from_raw_parts(create_infos, create_info_count as usize);
        let outs = std::slice::from_raw_parts(shaders, create_info_count as usize);
        let mut map = ctx.shaders.write().unwrap_or_else(|e| e.into_inner());
        for (_ci, &sh) in infos.iter().zip(outs.iter()) {
            if sh != vk::ShaderEXT::null() {
                map.insert(sh.as_raw(), ShaderMeta { debug_name: None });
            }
        }
    }
    r
}

unsafe extern "system" fn fd_vkDestroyShaderEXT(
    device: vk::Device,
    shader: vk::ShaderEXT,
    alloc: *const vk::AllocationCallbacks,
) {
    if let Some(ctx) = device_ctx(device) {
        ctx.shaders
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&shader.as_raw());
        if let Some(f) = ctx.fns.destroy_shader_ext {
            f(device, shader, alloc);
        }
    }
}

unsafe extern "system" fn fd_vkCreateGraphicsPipelines(
    device: vk::Device,
    cache: vk::PipelineCache,
    count: u32,
    infos: *const vk::GraphicsPipelineCreateInfo,
    alloc: *const vk::AllocationCallbacks,
    pipelines: *mut vk::Pipeline,
) -> vk::Result {
    let Some(d) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let r = (d.table.fp_v1_0().create_graphics_pipelines)(
        device, cache, count, infos, alloc, pipelines,
    );
    if r == vk::Result::SUCCESS
        && !pipelines.is_null()
        && let Some(ctx) = device_ctx(device)
    {
        let outs = std::slice::from_raw_parts(pipelines, count as usize);
        let mut map = ctx.pipelines.write().unwrap_or_else(|e| e.into_inner());
        for &p in outs {
            if p != vk::Pipeline::null() {
                map.insert(p.as_raw(), PipelineMeta { debug_name: None });
            }
        }
    }
    r
}

unsafe extern "system" fn fd_vkCreateComputePipelines(
    device: vk::Device,
    cache: vk::PipelineCache,
    count: u32,
    infos: *const vk::ComputePipelineCreateInfo,
    alloc: *const vk::AllocationCallbacks,
    pipelines: *mut vk::Pipeline,
) -> vk::Result {
    let Some(d) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let r =
        (d.table.fp_v1_0().create_compute_pipelines)(device, cache, count, infos, alloc, pipelines);
    if r == vk::Result::SUCCESS
        && !pipelines.is_null()
        && let Some(ctx) = device_ctx(device)
    {
        let outs = std::slice::from_raw_parts(pipelines, count as usize);
        let mut map = ctx.pipelines.write().unwrap_or_else(|e| e.into_inner());
        for &p in outs {
            if p != vk::Pipeline::null() {
                map.insert(p.as_raw(), PipelineMeta { debug_name: None });
            }
        }
    }
    r
}

unsafe extern "system" fn fd_vkDestroyPipeline(
    device: vk::Device,
    pipeline: vk::Pipeline,
    alloc: *const vk::AllocationCallbacks,
) {
    if let Some(ctx) = device_ctx(device) {
        ctx.pipelines
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&pipeline.as_raw());
    }
    if let Some(d) = device_dispatch(device) {
        (d.table.fp_v1_0().destroy_pipeline)(device, pipeline, alloc);
    }
}

unsafe extern "system" fn fd_vkSetDebugUtilsObjectNameEXT(
    device: vk::Device,
    name_info: *const vk::DebugUtilsObjectNameInfoEXT,
) -> vk::Result {
    if !name_info.is_null()
        && !(*name_info).p_object_name.is_null()
        && let Some(ctx) = device_ctx(device)
    {
        let name = CStr::from_ptr((*name_info).p_object_name)
            .to_string_lossy()
            .into_owned();
        let h = (*name_info).object_handle;
        match (*name_info).object_type {
            vk::ObjectType::SHADER_EXT => {
                let mut map = ctx.shaders.write().unwrap_or_else(|e| e.into_inner());
                map.entry(h)
                    .and_modify(|m| m.debug_name = Some(name.clone()))
                    .or_insert(ShaderMeta {
                        debug_name: Some(name),
                    });
            }
            vk::ObjectType::PIPELINE => {
                let mut map = ctx.pipelines.write().unwrap_or_else(|e| e.into_inner());
                map.entry(h)
                    .and_modify(|m| m.debug_name = Some(name.clone()))
                    .or_insert(PipelineMeta {
                        debug_name: Some(name),
                    });
            }
            vk::ObjectType::IMAGE => {
                if let Some(img) = ctx
                    .images
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .get_mut(&h)
                {
                    img.debug_name = Some(name);
                }
            }
            _ => {}
        }
    }
    if let Some(ctx) = device_ctx(device)
        && let Some(f) = ctx.fns.set_debug_utils_object_name_ext
    {
        return f(device, name_info);
    }
    if let Some(p) = next_device_proc(device, c"vkSetDebugUtilsObjectNameEXT") {
        let f: vk::PFN_vkSetDebugUtilsObjectNameEXT = std::mem::transmute(p);
        return f(device, name_info);
    }
    if let Some(d) = device_dispatch(device)
        && let Some(p) = next_instance_proc(d.instance.handle(), c"vkSetDebugUtilsObjectNameEXT")
    {
        let f: vk::PFN_vkSetDebugUtilsObjectNameEXT = std::mem::transmute(p);
        return f(device, name_info);
    }
    vk::Result::SUCCESS
}

// ============================================================================
// Zero-overhead hot-path command buffer hooks (bypassed with 1 atomic load when !is_armed())
// ============================================================================

unsafe fn reset_cmd_state(d: &crate::DeviceDispatch, ctx: &DeviceFrameCtx, cmd: vk::CommandBuffer) {
    let old = ctx
        .cmd_states
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&cmd.as_raw());
    if let Some(st) = old {
        for p in st.pending_passes {
            for c in p.captures {
                destroy_staging(&d.table, &c.staging);
            }
        }
    }
}

unsafe extern "system" fn fd_vkBeginCommandBuffer(
    cmd: vk::CommandBuffer,
    info: *const vk::CommandBufferBeginInfo,
) -> vk::Result {
    let Some(d) = command_dispatch(cmd) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    if is_armed()
        && let Some(ctx) = device_ctx(d.table.handle())
    {
        reset_cmd_state(&d, &ctx, cmd);
    }
    (d.table.fp_v1_0().begin_command_buffer)(cmd, info)
}

unsafe extern "system" fn fd_vkResetCommandBuffer(
    cmd: vk::CommandBuffer,
    flags: vk::CommandBufferResetFlags,
) -> vk::Result {
    let Some(d) = command_dispatch(cmd) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    if is_armed()
        && let Some(ctx) = device_ctx(d.table.handle())
    {
        reset_cmd_state(&d, &ctx, cmd);
    }
    (d.table.fp_v1_0().reset_command_buffer)(cmd, flags)
}

unsafe extern "system" fn fd_vkCmdBindShadersEXT(
    cmd: vk::CommandBuffer,
    stage_count: u32,
    stages: *const vk::ShaderStageFlags,
    shaders: *const vk::ShaderEXT,
) {
    let Some((_d, ctx)) = cmd_ctx(cmd) else {
        return;
    };
    if let Some(f) = ctx.fns.cmd_bind_shaders_ext {
        f(cmd, stage_count, stages, shaders);
    }
    if !is_armed() || stage_count == 0 || stages.is_null() {
        return;
    }
    let st_slice = std::slice::from_raw_parts(stages, stage_count as usize);
    let sh_slice = if shaders.is_null() {
        &[]
    } else {
        std::slice::from_raw_parts(shaders, stage_count as usize)
    };
    let mut map = ctx.cmd_states.lock().unwrap_or_else(|e| e.into_inner());
    let state = map.entry(cmd.as_raw()).or_default();
    for (i, &st) in st_slice.iter().enumerate() {
        let key = stage_short_name(st);
        let handle = sh_slice.get(i).map(|s| s.as_raw()).unwrap_or(0);
        if handle == 0 {
            state.bound_shaders.remove(key);
        } else {
            state.bound_shaders.insert(key, handle);
        }
    }
}

unsafe extern "system" fn fd_vkCmdBindPipeline(
    cmd: vk::CommandBuffer,
    bind_point: vk::PipelineBindPoint,
    pipeline: vk::Pipeline,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    (d.table.fp_v1_0().cmd_bind_pipeline)(cmd, bind_point, pipeline);
    if !is_armed() {
        return;
    }
    if let Some(ctx) = device_ctx(d.table.handle()) {
        let mut map = ctx.cmd_states.lock().unwrap_or_else(|e| e.into_inner());
        let state = map.entry(cmd.as_raw()).or_default();
        match bind_point {
            vk::PipelineBindPoint::GRAPHICS => state.bound_gfx_pipeline = Some(pipeline.as_raw()),
            vk::PipelineBindPoint::COMPUTE => {
                state.bound_compute_pipeline = Some(pipeline.as_raw())
            }
            _ => {}
        }
    }
}

unsafe extern "system" fn fd_vkCmdSetViewport(
    cmd: vk::CommandBuffer,
    first: u32,
    count: u32,
    viewports: *const vk::Viewport,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    (d.table.fp_v1_0().cmd_set_viewport)(cmd, first, count, viewports);
    if !is_armed() || first != 0 || count == 0 || viewports.is_null() {
        return;
    }
    if let Some(ctx) = device_ctx(d.table.handle()) {
        let vp = *viewports;
        let mut map = ctx.cmd_states.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(cmd.as_raw()).or_default().viewport = Some([vp.x, vp.y, vp.width, vp.height]);
    }
}

unsafe extern "system" fn fd_vkCmdSetViewportWithCount(
    cmd: vk::CommandBuffer,
    count: u32,
    viewports: *const vk::Viewport,
) {
    let Some((_d, ctx)) = cmd_ctx(cmd) else {
        return;
    };
    if let Some(f) = ctx.fns.cmd_set_viewport_with_count {
        f(cmd, count, viewports);
    }
    if !is_armed() || count == 0 || viewports.is_null() {
        return;
    }
    let vp = *viewports;
    let mut map = ctx.cmd_states.lock().unwrap_or_else(|e| e.into_inner());
    map.entry(cmd.as_raw()).or_default().viewport = Some([vp.x, vp.y, vp.width, vp.height]);
}

unsafe extern "system" fn fd_vkCmdSetScissor(
    cmd: vk::CommandBuffer,
    first: u32,
    count: u32,
    scissors: *const vk::Rect2D,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    (d.table.fp_v1_0().cmd_set_scissor)(cmd, first, count, scissors);
    if !is_armed() || first != 0 || count == 0 || scissors.is_null() {
        return;
    }
    if let Some(ctx) = device_ctx(d.table.handle()) {
        let sc = *scissors;
        let mut map = ctx.cmd_states.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(cmd.as_raw()).or_default().scissor = Some([
            sc.offset.x,
            sc.offset.y,
            sc.extent.width as i32,
            sc.extent.height as i32,
        ]);
    }
}

unsafe extern "system" fn fd_vkCmdSetScissorWithCount(
    cmd: vk::CommandBuffer,
    count: u32,
    scissors: *const vk::Rect2D,
) {
    let Some((_d, ctx)) = cmd_ctx(cmd) else {
        return;
    };
    if let Some(f) = ctx.fns.cmd_set_scissor_with_count {
        f(cmd, count, scissors);
    }
    if !is_armed() || count == 0 || scissors.is_null() {
        return;
    }
    let sc = *scissors;
    let mut map = ctx.cmd_states.lock().unwrap_or_else(|e| e.into_inner());
    map.entry(cmd.as_raw()).or_default().scissor = Some([
        sc.offset.x,
        sc.offset.y,
        sc.extent.width as i32,
        sc.extent.height as i32,
    ]);
}

fn resolve_view_attachment(
    ctx: &DeviceFrameCtx,
    role: String,
    view: vk::ImageView,
    layout: vk::ImageLayout,
    is_depth: bool,
) -> Option<ActiveAttachment> {
    if view == vk::ImageView::null() {
        return None;
    }
    let vm = ctx
        .image_views
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(&view.as_raw())
        .cloned()?;
    let im = ctx
        .images
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(&vm.image)
        .cloned()?;
    let fmt = if vm.view_format != vk::Format::UNDEFINED {
        vm.view_format
    } else {
        im.format
    };
    Some(ActiveAttachment {
        role,
        view_handle: view.as_raw(),
        image_handle: vm.image,
        format: fmt,
        mip_level: vm.base_mip_level,
        array_layer: vm.base_array_layer,
        layout,
        is_depth,
    })
}

unsafe extern "system" fn fd_vkCmdBeginRendering(
    cmd: vk::CommandBuffer,
    info: *const vk::RenderingInfo,
) {
    let Some((_d, ctx)) = cmd_ctx(cmd) else {
        return;
    };
    if let Some(f) = ctx.fns.cmd_begin_rendering {
        f(cmd, info);
    }
    if !is_armed() || info.is_null() {
        return;
    }
    let ri = &*info;
    let mut attachments = Vec::new();
    if ri.color_attachment_count > 0 && !ri.p_color_attachments.is_null() {
        let cols =
            std::slice::from_raw_parts(ri.p_color_attachments, ri.color_attachment_count as usize);
        for (i, att) in cols.iter().enumerate() {
            if let Some(a) = resolve_view_attachment(
                &ctx,
                format!("color{i}"),
                att.image_view,
                att.image_layout,
                false,
            ) {
                attachments.push(a);
            }
        }
    }
    if !ri.p_depth_attachment.is_null() {
        let datt = &*ri.p_depth_attachment;
        if let Some(a) = resolve_view_attachment(
            &ctx,
            "depth".to_string(),
            datt.image_view,
            datt.image_layout,
            true,
        ) {
            attachments.push(a);
        }
    }

    let mut map = ctx.cmd_states.lock().unwrap_or_else(|e| e.into_inner());
    let state = map.entry(cmd.as_raw()).or_default();
    state.active_pass = Some(ActiveRenderPass {
        kind: PassKind::DynamicRendering,
        attachments,
        draw_count: 0,
        shaders_seen: Vec::new(),
        pipeline_name: None,
        viewport: state.viewport,
        scissor: state.scissor,
    });
}

unsafe fn finish_active_render_pass(
    d: &crate::DeviceDispatch,
    ctx: &DeviceFrameCtx,
    cmd: vk::CommandBuffer,
) {
    let (pass_opt, bound_fallback, pipe_fallback) = {
        let mut map = ctx.cmd_states.lock().unwrap_or_else(|e| e.into_inner());
        let state = map.entry(cmd.as_raw()).or_default();
        let pass = state.active_pass.take();
        let sh = snapshot_shaders_for_cmd(ctx, &state.bound_shaders, false);
        let pipe = pipeline_name_for_handle(ctx, state.bound_gfx_pipeline);
        (pass, sh, pipe)
    };
    let Some(pass) = pass_opt else { return };
    if !cmd_supports_transfer(ctx, cmd) {
        return;
    }

    let mut captures = Vec::new();
    let mut added_bytes = 0u64;
    for att in &pass.attachments {
        if let Some(cap) = record_image_readback(
            d,
            ctx,
            cmd,
            att.role.clone(),
            Some(att.view_handle),
            att.format,
            Subresource {
                image: att.image_handle,
                mip_level: att.mip_level,
                array_layer: att.array_layer,
                layout: att.layout,
                is_depth: att.is_depth,
            },
        ) {
            added_bytes += cap.staging.size;
            captures.push(cap);
        }
    }
    if captures.is_empty() {
        return;
    }

    let shaders = if pass.shaders_seen.is_empty() {
        bound_fallback
    } else {
        pass.shaders_seen
    };
    let pipeline_name = pass.pipeline_name.or(pipe_fallback);
    let seq = ctx.next_pass_seq.fetch_add(1, Ordering::Relaxed);
    let mut map = ctx.cmd_states.lock().unwrap_or_else(|e| e.into_inner());
    let state = map.entry(cmd.as_raw()).or_default();
    state.pending_staging_bytes += added_bytes;
    state.pending_passes.push(PendingPass {
        seq,
        kind: pass.kind,
        submit_index: 0,
        draw_count: pass.draw_count,
        dispatch_count: 0,
        dispatch_groups: None,
        dispatch_indirect: false,
        viewport: pass.viewport,
        scissor: pass.scissor,
        shaders,
        pipeline_name,
        barrier_detail: None,
        captures,
    });
}

unsafe extern "system" fn fd_vkCmdEndRendering(cmd: vk::CommandBuffer) {
    let Some((d, ctx)) = cmd_ctx(cmd) else { return };
    if let Some(f) = ctx.fns.cmd_end_rendering {
        f(cmd);
    }
    if !is_armed() {
        return;
    }
    finish_active_render_pass(&d, &ctx, cmd);
}

unsafe fn begin_legacy_render_pass(
    ctx: &DeviceFrameCtx,
    cmd: vk::CommandBuffer,
    render_pass: vk::RenderPass,
    framebuffer: vk::Framebuffer,
) {
    let fb_atts = ctx
        .framebuffers
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(&framebuffer.as_raw())
        .map(|f| f.attachments.clone())
        .unwrap_or_default();
    let rp_meta = ctx
        .render_passes
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(&render_pass.as_raw())
        .cloned();
    let mut attachments = Vec::new();
    let mut color_idx = 0usize;
    for (i, &view_raw) in fb_atts.iter().enumerate() {
        let layout = rp_meta
            .as_ref()
            .and_then(|r| r.final_layouts.get(i).copied())
            .unwrap_or(vk::ImageLayout::COLOR_ATTACHMENT_OPTIMAL);
        let is_depth = rp_meta
            .as_ref()
            .and_then(|r| r.is_depth.get(i).copied())
            .unwrap_or(false);
        let role = if is_depth {
            "depth".to_string()
        } else {
            let r = format!("color{color_idx}");
            color_idx += 1;
            r
        };
        if let Some(a) = resolve_view_attachment(
            ctx,
            role,
            vk::ImageView::from_raw(view_raw),
            layout,
            is_depth,
        ) {
            attachments.push(a);
        }
    }
    let mut map = ctx.cmd_states.lock().unwrap_or_else(|e| e.into_inner());
    let state = map.entry(cmd.as_raw()).or_default();
    state.active_pass = Some(ActiveRenderPass {
        kind: PassKind::RenderPass,
        attachments,
        draw_count: 0,
        shaders_seen: Vec::new(),
        pipeline_name: None,
        viewport: state.viewport,
        scissor: state.scissor,
    });
}

unsafe extern "system" fn fd_vkCmdBeginRenderPass(
    cmd: vk::CommandBuffer,
    info: *const vk::RenderPassBeginInfo,
    contents: vk::SubpassContents,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    (d.table.fp_v1_0().cmd_begin_render_pass)(cmd, info, contents);
    if !is_armed() || info.is_null() {
        return;
    }
    if let Some(ctx) = device_ctx(d.table.handle()) {
        begin_legacy_render_pass(&ctx, cmd, (*info).render_pass, (*info).framebuffer);
    }
}

unsafe extern "system" fn fd_vkCmdEndRenderPass(cmd: vk::CommandBuffer) {
    let Some((d, ctx)) = cmd_ctx(cmd) else { return };
    (d.table.fp_v1_0().cmd_end_render_pass)(cmd);
    if !is_armed() {
        return;
    }
    finish_active_render_pass(&d, &ctx, cmd);
}

unsafe extern "system" fn fd_vkCmdBeginRenderPass2(
    cmd: vk::CommandBuffer,
    info: *const vk::RenderPassBeginInfo,
    subpass: *const vk::SubpassBeginInfo,
) {
    let Some((_d, ctx)) = cmd_ctx(cmd) else {
        return;
    };
    if let Some(f) = ctx.fns.cmd_begin_render_pass2 {
        f(cmd, info, subpass);
    }
    if !is_armed() || info.is_null() {
        return;
    }
    begin_legacy_render_pass(&ctx, cmd, (*info).render_pass, (*info).framebuffer);
}

unsafe extern "system" fn fd_vkCmdEndRenderPass2(
    cmd: vk::CommandBuffer,
    subpass: *const vk::SubpassEndInfo,
) {
    let Some((d, ctx)) = cmd_ctx(cmd) else { return };
    if let Some(f) = ctx.fns.cmd_end_render_pass2 {
        f(cmd, subpass);
    }
    if !is_armed() {
        return;
    }
    finish_active_render_pass(&d, &ctx, cmd);
}

fn note_draw(ctx: &DeviceFrameCtx, cmd: vk::CommandBuffer) {
    let mut map = ctx.cmd_states.lock().unwrap_or_else(|e| e.into_inner());
    let state = map.entry(cmd.as_raw()).or_default();
    let cur_shaders = snapshot_shaders_for_cmd(ctx, &state.bound_shaders, false);
    let cur_pipe = pipeline_name_for_handle(ctx, state.bound_gfx_pipeline);
    let cur_vp = state.viewport;
    let cur_sc = state.scissor;
    if let Some(ref mut pass) = state.active_pass {
        pass.draw_count += 1;
        if pass.viewport.is_none() {
            pass.viewport = cur_vp;
        }
        if pass.scissor.is_none() {
            pass.scissor = cur_sc;
        }
        if pass.pipeline_name.is_none() {
            pass.pipeline_name = cur_pipe;
        }
        for sh in cur_shaders {
            if !pass
                .shaders_seen
                .iter()
                .any(|e| e.stage == sh.stage && e.handle_hex == sh.handle_hex)
            {
                pass.shaders_seen.push(sh);
            }
        }
    }
}

unsafe extern "system" fn fd_vkCmdDraw(cmd: vk::CommandBuffer, vc: u32, ic: u32, fv: u32, fi: u32) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    (d.table.fp_v1_0().cmd_draw)(cmd, vc, ic, fv, fi);
    if !is_armed() {
        return;
    }
    if let Some(ctx) = device_ctx(d.table.handle()) {
        note_draw(&ctx, cmd);
    }
}

unsafe extern "system" fn fd_vkCmdDrawIndexed(
    cmd: vk::CommandBuffer,
    ic: u32,
    inst: u32,
    fi: u32,
    vo: i32,
    finst: u32,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    (d.table.fp_v1_0().cmd_draw_indexed)(cmd, ic, inst, fi, vo, finst);
    if !is_armed() {
        return;
    }
    if let Some(ctx) = device_ctx(d.table.handle()) {
        note_draw(&ctx, cmd);
    }
}

unsafe extern "system" fn fd_vkCmdDrawIndirect(
    cmd: vk::CommandBuffer,
    buf: vk::Buffer,
    off: vk::DeviceSize,
    dc: u32,
    stride: u32,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    (d.table.fp_v1_0().cmd_draw_indirect)(cmd, buf, off, dc, stride);
    if !is_armed() {
        return;
    }
    if let Some(ctx) = device_ctx(d.table.handle()) {
        note_draw(&ctx, cmd);
    }
}

unsafe extern "system" fn fd_vkCmdDrawIndexedIndirect(
    cmd: vk::CommandBuffer,
    buf: vk::Buffer,
    off: vk::DeviceSize,
    dc: u32,
    stride: u32,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    (d.table.fp_v1_0().cmd_draw_indexed_indirect)(cmd, buf, off, dc, stride);
    if !is_armed() {
        return;
    }
    if let Some(ctx) = device_ctx(d.table.handle()) {
        note_draw(&ctx, cmd);
    }
}

unsafe extern "system" fn fd_vkCmdDrawIndirectCount(
    cmd: vk::CommandBuffer,
    buf: vk::Buffer,
    off: vk::DeviceSize,
    cbuf: vk::Buffer,
    coff: vk::DeviceSize,
    max_dc: u32,
    stride: u32,
) {
    let Some((_d, ctx)) = cmd_ctx(cmd) else {
        return;
    };
    if let Some(f) = ctx.fns.cmd_draw_indirect_count {
        f(cmd, buf, off, cbuf, coff, max_dc, stride);
    }
    if is_armed() {
        note_draw(&ctx, cmd);
    }
}

unsafe extern "system" fn fd_vkCmdDrawIndexedIndirectCount(
    cmd: vk::CommandBuffer,
    buf: vk::Buffer,
    off: vk::DeviceSize,
    cbuf: vk::Buffer,
    coff: vk::DeviceSize,
    max_dc: u32,
    stride: u32,
) {
    let Some((_d, ctx)) = cmd_ctx(cmd) else {
        return;
    };
    if let Some(f) = ctx.fns.cmd_draw_indexed_indirect_count {
        f(cmd, buf, off, cbuf, coff, max_dc, stride);
    }
    if is_armed() {
        note_draw(&ctx, cmd);
    }
}

unsafe extern "system" fn fd_vkCmdDrawMeshTasksEXT(
    cmd: vk::CommandBuffer,
    gx: u32,
    gy: u32,
    gz: u32,
) {
    let Some((_d, ctx)) = cmd_ctx(cmd) else {
        return;
    };
    if let Some(f) = ctx.fns.cmd_draw_mesh_tasks_ext {
        f(cmd, gx, gy, gz);
    }
    if is_armed() {
        note_draw(&ctx, cmd);
    }
}

unsafe extern "system" fn fd_vkCmdDrawMeshTasksIndirectEXT(
    cmd: vk::CommandBuffer,
    buf: vk::Buffer,
    off: vk::DeviceSize,
    dc: u32,
    stride: u32,
) {
    let Some((_d, ctx)) = cmd_ctx(cmd) else {
        return;
    };
    if let Some(f) = ctx.fns.cmd_draw_mesh_tasks_indirect_ext {
        f(cmd, buf, off, dc, stride);
    }
    if is_armed() {
        note_draw(&ctx, cmd);
    }
}

unsafe extern "system" fn fd_vkCmdDrawMeshTasksIndirectCountEXT(
    cmd: vk::CommandBuffer,
    buf: vk::Buffer,
    off: vk::DeviceSize,
    cbuf: vk::Buffer,
    coff: vk::DeviceSize,
    max_dc: u32,
    stride: u32,
) {
    let Some((_d, ctx)) = cmd_ctx(cmd) else {
        return;
    };
    if let Some(f) = ctx.fns.cmd_draw_mesh_tasks_indirect_count_ext {
        f(cmd, buf, off, cbuf, coff, max_dc, stride);
    }
    if is_armed() {
        note_draw(&ctx, cmd);
    }
}

fn note_compute_dispatch(
    ctx: &DeviceFrameCtx,
    cmd: vk::CommandBuffer,
    groups: Option<[u32; 3]>,
    indirect: bool,
) {
    let mut map = ctx.cmd_states.lock().unwrap_or_else(|e| e.into_inner());
    let state = map.entry(cmd.as_raw()).or_default();
    let shader = snapshot_shaders_for_cmd(ctx, &state.bound_shaders, true)
        .into_iter()
        .next();
    let pipe = pipeline_name_for_handle(ctx, state.bound_compute_pipeline);
    state.last_compute.dispatch_count += 1;
    state.last_compute.groups = groups;
    state.last_compute.indirect = indirect;
    state.last_compute.shader = shader;
    state.last_compute.pipeline_name = pipe;
    state.snapshotted_since_dispatch.clear();
}

unsafe extern "system" fn fd_vkCmdDispatch(cmd: vk::CommandBuffer, gx: u32, gy: u32, gz: u32) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    (d.table.fp_v1_0().cmd_dispatch)(cmd, gx, gy, gz);
    if !is_armed() {
        return;
    }
    if let Some(ctx) = device_ctx(d.table.handle()) {
        note_compute_dispatch(&ctx, cmd, Some([gx, gy, gz]), false);
    }
}

unsafe extern "system" fn fd_vkCmdDispatchIndirect(
    cmd: vk::CommandBuffer,
    buffer: vk::Buffer,
    offset: vk::DeviceSize,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    (d.table.fp_v1_0().cmd_dispatch_indirect)(cmd, buffer, offset);
    if !is_armed() {
        return;
    }
    if let Some(ctx) = device_ctx(d.table.handle()) {
        note_compute_dispatch(&ctx, cmd, None, true);
    }
}

unsafe extern "system" fn fd_vkCmdDispatchBase(
    cmd: vk::CommandBuffer,
    bx: u32,
    by: u32,
    bz: u32,
    gx: u32,
    gy: u32,
    gz: u32,
) {
    let Some((_d, ctx)) = cmd_ctx(cmd) else {
        return;
    };
    if let Some(f) = ctx.fns.cmd_dispatch_base {
        f(cmd, bx, by, bz, gx, gy, gz);
    }
    if is_armed() {
        note_compute_dispatch(&ctx, cmd, Some([gx, gy, gz]), false);
    }
}

// ============================================================================
// VK_EXT_descriptor_buffer compute-write detection via vkCmdPipelineBarrier2 / Barrier
// ============================================================================

struct BarrierImageCandidate {
    image_handle: u64,
    mip_level: u32,
    array_layer: u32,
    new_layout: vk::ImageLayout,
    detail: String,
}

unsafe fn snapshot_compute_barrier_images(
    d: &crate::DeviceDispatch,
    ctx: &DeviceFrameCtx,
    cmd: vk::CommandBuffer,
    candidates: Vec<BarrierImageCandidate>,
) {
    if candidates.is_empty() || !cmd_supports_transfer(ctx, cmd) {
        return;
    }
    let (in_render_pass, last_compute, mode) = {
        let mut map = ctx.cmd_states.lock().unwrap_or_else(|e| e.into_inner());
        let state = map.entry(cmd.as_raw()).or_default();
        (
            state.active_pass.is_some(),
            state.last_compute.clone(),
            config().mode,
        )
    };
    if in_render_pass {
        return;
    }

    let mut captures = Vec::new();
    let mut added_bytes = 0u64;
    let mut detail_parts = Vec::new();
    let mut newly_snapshotted = Vec::new();

    for cand in candidates {
        if mode == FrameDumpMode::Passes {
            let already = {
                let map = ctx.cmd_states.lock().unwrap_or_else(|e| e.into_inner());
                map.get(&cmd.as_raw()).is_some_and(|st| {
                    st.snapshotted_since_dispatch.contains(&(
                        cand.image_handle,
                        cand.mip_level,
                        cand.array_layer,
                    ))
                })
            };
            if already {
                continue;
            }
        }
        let img_meta = ctx
            .images
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&cand.image_handle)
            .cloned();
        let Some(meta) = img_meta else { continue };
        let is_depth = format_info(meta.format).is_some_and(|f| f.is_depth);
        if let Some(cap) = record_image_readback(
            d,
            ctx,
            cmd,
            if meta.usage.contains(vk::ImageUsageFlags::STORAGE) {
                "storage".to_string()
            } else {
                "image".to_string()
            },
            None,
            meta.format,
            Subresource {
                image: cand.image_handle,
                mip_level: cand.mip_level,
                array_layer: cand.array_layer,
                layout: cand.new_layout,
                is_depth,
            },
        ) {
            added_bytes += cap.staging.size;
            detail_parts.push(cand.detail);
            newly_snapshotted.push((cand.image_handle, cand.mip_level, cand.array_layer));
            captures.push(cap);
        }
    }

    if captures.is_empty() {
        return;
    }

    let seq = ctx.next_pass_seq.fetch_add(1, Ordering::Relaxed);
    let mut shaders = Vec::new();
    if let Some(sh) = last_compute.shader {
        shaders.push(sh);
    }
    let mut map = ctx.cmd_states.lock().unwrap_or_else(|e| e.into_inner());
    let state = map.entry(cmd.as_raw()).or_default();
    for key in newly_snapshotted {
        state.snapshotted_since_dispatch.insert(key);
    }
    state.last_compute.dispatch_count = 0;
    state.pending_staging_bytes += added_bytes;
    state.pending_passes.push(PendingPass {
        seq,
        kind: PassKind::ComputeBarrier,
        submit_index: 0,
        draw_count: 0,
        dispatch_count: last_compute.dispatch_count.max(1),
        dispatch_groups: last_compute.groups,
        dispatch_indirect: last_compute.indirect,
        viewport: None,
        scissor: None,
        shaders,
        pipeline_name: last_compute.pipeline_name,
        barrier_detail: Some(detail_parts.join("; ")),
        captures,
    });
}

fn is_compute_or_storage_write_barrier2(
    b: &vk::ImageMemoryBarrier2,
    had_compute_dispatch: bool,
) -> bool {
    if matches!(
        b.new_layout,
        vk::ImageLayout::UNDEFINED | vk::ImageLayout::PREINITIALIZED
    ) {
        return false;
    }
    let shader_write_access = b
        .src_access_mask
        .intersects(vk::AccessFlags2::SHADER_WRITE | vk::AccessFlags2::SHADER_STORAGE_WRITE);
    if shader_write_access {
        return true;
    }
    let compute_or_all_stage = b.src_stage_mask.intersects(
        vk::PipelineStageFlags2::COMPUTE_SHADER | vk::PipelineStageFlags2::ALL_COMMANDS,
    );
    let general_transition_out = b.old_layout == vk::ImageLayout::GENERAL
        && matches!(
            b.new_layout,
            vk::ImageLayout::SHADER_READ_ONLY_OPTIMAL
                | vk::ImageLayout::COLOR_ATTACHMENT_OPTIMAL
                | vk::ImageLayout::TRANSFER_SRC_OPTIMAL
                | vk::ImageLayout::PRESENT_SRC_KHR
                | vk::ImageLayout::READ_ONLY_OPTIMAL
        );
    if compute_or_all_stage && general_transition_out {
        return true;
    }
    if had_compute_dispatch
        && b.old_layout == vk::ImageLayout::GENERAL
        && b.src_access_mask.intersects(vk::AccessFlags2::MEMORY_WRITE)
    {
        return true;
    }
    false
}

unsafe extern "system" fn fd_vkCmdPipelineBarrier2(
    cmd: vk::CommandBuffer,
    dep_info: *const vk::DependencyInfo,
) {
    let Some((d, ctx)) = cmd_ctx(cmd) else { return };
    if let Some(f) = ctx.fns.cmd_pipeline_barrier2 {
        f(cmd, dep_info);
    }
    if !is_armed() || dep_info.is_null() {
        return;
    }
    let dep = &*dep_info;
    if dep.image_memory_barrier_count == 0 || dep.p_image_memory_barriers.is_null() {
        return;
    }
    let had_compute = {
        let map = ctx.cmd_states.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&cmd.as_raw())
            .is_some_and(|st| st.last_compute.dispatch_count > 0)
    };
    let barriers = std::slice::from_raw_parts(
        dep.p_image_memory_barriers,
        dep.image_memory_barrier_count as usize,
    );
    let mut cands = Vec::new();
    for b in barriers {
        if is_compute_or_storage_write_barrier2(b, had_compute) {
            cands.push(BarrierImageCandidate {
                image_handle: b.image.as_raw(),
                mip_level: b.subresource_range.base_mip_level,
                array_layer: b.subresource_range.base_array_layer,
                new_layout: b.new_layout,
                detail: format!(
                    "{}->{} srcAccess=0x{:x}",
                    layout_short_name(b.old_layout),
                    layout_short_name(b.new_layout),
                    b.src_access_mask.as_raw()
                ),
            });
        }
    }
    snapshot_compute_barrier_images(&d, &ctx, cmd, cands);
}

unsafe extern "system" fn fd_vkCmdPipelineBarrier(
    cmd: vk::CommandBuffer,
    src_stage: vk::PipelineStageFlags,
    dst_stage: vk::PipelineStageFlags,
    dep_flags: vk::DependencyFlags,
    mem_count: u32,
    mem_barriers: *const vk::MemoryBarrier,
    buf_count: u32,
    buf_barriers: *const vk::BufferMemoryBarrier,
    img_count: u32,
    img_barriers: *const vk::ImageMemoryBarrier,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    (d.table.fp_v1_0().cmd_pipeline_barrier)(
        cmd,
        src_stage,
        dst_stage,
        dep_flags,
        mem_count,
        mem_barriers,
        buf_count,
        buf_barriers,
        img_count,
        img_barriers,
    );
    if !is_armed() || img_count == 0 || img_barriers.is_null() {
        return;
    }
    let Some(ctx) = device_ctx(d.table.handle()) else {
        return;
    };
    let had_compute = {
        let map = ctx.cmd_states.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&cmd.as_raw())
            .is_some_and(|st| st.last_compute.dispatch_count > 0)
    };
    let barriers = std::slice::from_raw_parts(img_barriers, img_count as usize);
    let mut cands = Vec::new();
    for b in barriers {
        if matches!(
            b.new_layout,
            vk::ImageLayout::UNDEFINED | vk::ImageLayout::PREINITIALIZED
        ) {
            continue;
        }
        let is_write = b.src_access_mask.contains(vk::AccessFlags::SHADER_WRITE)
            || (src_stage.intersects(
                vk::PipelineStageFlags::COMPUTE_SHADER | vk::PipelineStageFlags::ALL_COMMANDS,
            ) && b.old_layout == vk::ImageLayout::GENERAL
                && (had_compute || b.new_layout != vk::ImageLayout::GENERAL));
        if is_write {
            cands.push(BarrierImageCandidate {
                image_handle: b.image.as_raw(),
                mip_level: b.subresource_range.base_mip_level,
                array_layer: b.subresource_range.base_array_layer,
                new_layout: b.new_layout,
                detail: format!(
                    "{}->{} srcAccess=0x{:x}",
                    layout_short_name(b.old_layout),
                    layout_short_name(b.new_layout),
                    b.src_access_mask.as_raw()
                ),
            });
        }
    }
    snapshot_compute_barrier_images(&d, &ctx, cmd, cands);
}

// ============================================================================
// Clear / Copy / Blit / Resolve hooks
// ============================================================================

unsafe fn snapshot_transfer_op(
    d: &crate::DeviceDispatch,
    ctx: &DeviceFrameCtx,
    cmd: vk::CommandBuffer,
    kind: PassKind,
    sub: Subresource,
) {
    if !cmd_supports_transfer(ctx, cmd) {
        return;
    }
    let in_rp = {
        let map = ctx.cmd_states.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&cmd.as_raw())
            .is_some_and(|st| st.active_pass.is_some())
    };
    if in_rp {
        return;
    }
    let fmt = match ctx
        .images
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(&sub.image)
    {
        Some(m) => m.format,
        None => return,
    };
    let Some(cap) = record_image_readback(d, ctx, cmd, "dst".to_string(), None, fmt, sub) else {
        return;
    };
    let bytes = cap.staging.size;
    let seq = ctx.next_pass_seq.fetch_add(1, Ordering::Relaxed);
    let mut map = ctx.cmd_states.lock().unwrap_or_else(|e| e.into_inner());
    let state = map.entry(cmd.as_raw()).or_default();
    state.pending_staging_bytes += bytes;
    state.pending_passes.push(PendingPass {
        seq,
        kind,
        submit_index: 0,
        draw_count: 0,
        dispatch_count: 0,
        dispatch_groups: None,
        dispatch_indirect: false,
        viewport: None,
        scissor: None,
        shaders: Vec::new(),
        pipeline_name: None,
        barrier_detail: None,
        captures: vec![cap],
    });
}

unsafe extern "system" fn fd_vkCmdClearColorImage(
    cmd: vk::CommandBuffer,
    image: vk::Image,
    layout: vk::ImageLayout,
    color: *const vk::ClearColorValue,
    range_count: u32,
    ranges: *const vk::ImageSubresourceRange,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    (d.table.fp_v1_0().cmd_clear_color_image)(cmd, image, layout, color, range_count, ranges);
    if !is_armed() {
        return;
    }
    if let Some(ctx) = device_ctx(d.table.handle()) {
        let (mip, layer) = if range_count > 0 && !ranges.is_null() {
            ((*ranges).base_mip_level, (*ranges).base_array_layer)
        } else {
            (0, 0)
        };
        snapshot_transfer_op(
            &d,
            &ctx,
            cmd,
            PassKind::ClearColor,
            Subresource {
                image: image.as_raw(),
                mip_level: mip,
                array_layer: layer,
                layout,
                is_depth: false,
            },
        );
    }
}

unsafe extern "system" fn fd_vkCmdClearDepthStencilImage(
    cmd: vk::CommandBuffer,
    image: vk::Image,
    layout: vk::ImageLayout,
    ds: *const vk::ClearDepthStencilValue,
    range_count: u32,
    ranges: *const vk::ImageSubresourceRange,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    (d.table.fp_v1_0().cmd_clear_depth_stencil_image)(cmd, image, layout, ds, range_count, ranges);
    if !is_armed() {
        return;
    }
    if let Some(ctx) = device_ctx(d.table.handle()) {
        let (mip, layer) = if range_count > 0 && !ranges.is_null() {
            ((*ranges).base_mip_level, (*ranges).base_array_layer)
        } else {
            (0, 0)
        };
        snapshot_transfer_op(
            &d,
            &ctx,
            cmd,
            PassKind::ClearDepth,
            Subresource {
                image: image.as_raw(),
                mip_level: mip,
                array_layer: layer,
                layout,
                is_depth: true,
            },
        );
    }
}

unsafe extern "system" fn fd_vkCmdCopyImage(
    cmd: vk::CommandBuffer,
    src: vk::Image,
    src_layout: vk::ImageLayout,
    dst: vk::Image,
    dst_layout: vk::ImageLayout,
    region_count: u32,
    regions: *const vk::ImageCopy,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    (d.table.fp_v1_0().cmd_copy_image)(
        cmd,
        src,
        src_layout,
        dst,
        dst_layout,
        region_count,
        regions,
    );
    if !is_armed() {
        return;
    }
    if let Some(ctx) = device_ctx(d.table.handle()) {
        let (mip, layer, is_depth) = if region_count > 0 && !regions.is_null() {
            let sub = (*regions).dst_subresource;
            (
                sub.mip_level,
                sub.base_array_layer,
                sub.aspect_mask.contains(vk::ImageAspectFlags::DEPTH),
            )
        } else {
            (0, 0, false)
        };
        snapshot_transfer_op(
            &d,
            &ctx,
            cmd,
            PassKind::CopyImage,
            Subresource {
                image: dst.as_raw(),
                mip_level: mip,
                array_layer: layer,
                layout: dst_layout,
                is_depth,
            },
        );
    }
}

unsafe extern "system" fn fd_vkCmdCopyImage2(
    cmd: vk::CommandBuffer,
    info: *const vk::CopyImageInfo2,
) {
    let Some((d, ctx)) = cmd_ctx(cmd) else { return };
    if let Some(f) = ctx.fns.cmd_copy_image2 {
        f(cmd, info);
    }
    if !is_armed() || info.is_null() {
        return;
    }
    let ci = &*info;
    let (mip, layer, is_depth) = if ci.region_count > 0 && !ci.p_regions.is_null() {
        let sub = (*ci.p_regions).dst_subresource;
        (
            sub.mip_level,
            sub.base_array_layer,
            sub.aspect_mask.contains(vk::ImageAspectFlags::DEPTH),
        )
    } else {
        (0, 0, false)
    };
    snapshot_transfer_op(
        &d,
        &ctx,
        cmd,
        PassKind::CopyImage,
        Subresource {
            image: ci.dst_image.as_raw(),
            mip_level: mip,
            array_layer: layer,
            layout: ci.dst_image_layout,
            is_depth,
        },
    );
}

unsafe extern "system" fn fd_vkCmdBlitImage(
    cmd: vk::CommandBuffer,
    src: vk::Image,
    src_layout: vk::ImageLayout,
    dst: vk::Image,
    dst_layout: vk::ImageLayout,
    region_count: u32,
    regions: *const vk::ImageBlit,
    filter: vk::Filter,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    (d.table.fp_v1_0().cmd_blit_image)(
        cmd,
        src,
        src_layout,
        dst,
        dst_layout,
        region_count,
        regions,
        filter,
    );
    if !is_armed() {
        return;
    }
    if let Some(ctx) = device_ctx(d.table.handle()) {
        let (mip, layer) = if region_count > 0 && !regions.is_null() {
            let sub = (*regions).dst_subresource;
            (sub.mip_level, sub.base_array_layer)
        } else {
            (0, 0)
        };
        snapshot_transfer_op(
            &d,
            &ctx,
            cmd,
            PassKind::BlitImage,
            Subresource {
                image: dst.as_raw(),
                mip_level: mip,
                array_layer: layer,
                layout: dst_layout,
                is_depth: false,
            },
        );
    }
}

unsafe extern "system" fn fd_vkCmdBlitImage2(
    cmd: vk::CommandBuffer,
    info: *const vk::BlitImageInfo2,
) {
    let Some((d, ctx)) = cmd_ctx(cmd) else { return };
    if let Some(f) = ctx.fns.cmd_blit_image2 {
        f(cmd, info);
    }
    if !is_armed() || info.is_null() {
        return;
    }
    let bi = &*info;
    let (mip, layer) = if bi.region_count > 0 && !bi.p_regions.is_null() {
        let sub = (*bi.p_regions).dst_subresource;
        (sub.mip_level, sub.base_array_layer)
    } else {
        (0, 0)
    };
    snapshot_transfer_op(
        &d,
        &ctx,
        cmd,
        PassKind::BlitImage,
        Subresource {
            image: bi.dst_image.as_raw(),
            mip_level: mip,
            array_layer: layer,
            layout: bi.dst_image_layout,
            is_depth: false,
        },
    );
}

unsafe extern "system" fn fd_vkCmdResolveImage(
    cmd: vk::CommandBuffer,
    src: vk::Image,
    src_layout: vk::ImageLayout,
    dst: vk::Image,
    dst_layout: vk::ImageLayout,
    region_count: u32,
    regions: *const vk::ImageResolve,
) {
    let Some(d) = command_dispatch(cmd) else {
        return;
    };
    (d.table.fp_v1_0().cmd_resolve_image)(
        cmd,
        src,
        src_layout,
        dst,
        dst_layout,
        region_count,
        regions,
    );
    if !is_armed() {
        return;
    }
    if let Some(ctx) = device_ctx(d.table.handle()) {
        let (mip, layer) = if region_count > 0 && !regions.is_null() {
            let sub = (*regions).dst_subresource;
            (sub.mip_level, sub.base_array_layer)
        } else {
            (0, 0)
        };
        snapshot_transfer_op(
            &d,
            &ctx,
            cmd,
            PassKind::ResolveImage,
            Subresource {
                image: dst.as_raw(),
                mip_level: mip,
                array_layer: layer,
                layout: dst_layout,
                is_depth: false,
            },
        );
    }
}

unsafe extern "system" fn fd_vkCmdResolveImage2(
    cmd: vk::CommandBuffer,
    info: *const vk::ResolveImageInfo2,
) {
    let Some((d, ctx)) = cmd_ctx(cmd) else { return };
    if let Some(f) = ctx.fns.cmd_resolve_image2 {
        f(cmd, info);
    }
    if !is_armed() || info.is_null() {
        return;
    }
    let ri = &*info;
    let (mip, layer) = if ri.region_count > 0 && !ri.p_regions.is_null() {
        let sub = (*ri.p_regions).dst_subresource;
        (sub.mip_level, sub.base_array_layer)
    } else {
        (0, 0)
    };
    snapshot_transfer_op(
        &d,
        &ctx,
        cmd,
        PassKind::ResolveImage,
        Subresource {
            image: ri.dst_image.as_raw(),
            mip_level: mip,
            array_layer: layer,
            layout: ri.dst_image_layout,
            is_depth: false,
        },
    );
}

// ============================================================================
// Queue Submit & Present hooks
// ============================================================================

unsafe fn collect_submitted_cmds(
    d: &crate::DeviceDispatch,
    ctx: &DeviceFrameCtx,
    queue: vk::Queue,
    cmds: &[vk::CommandBuffer],
) {
    let sub_idx = ctx.submit_counter.fetch_add(1, Ordering::Relaxed) + 1;
    let mut drained = Vec::new();
    let mut added_bytes = 0u64;
    {
        let mut map = ctx.cmd_states.lock().unwrap_or_else(|e| e.into_inner());
        for &c in cmds {
            if let Some(st) = map.get_mut(&c.as_raw()) {
                for mut p in st.pending_passes.drain(..) {
                    p.submit_index = sub_idx;
                    drained.push(p);
                }
                added_bytes += std::mem::take(&mut st.pending_staging_bytes);
            }
        }
    }
    if drained.is_empty() {
        return;
    }
    {
        let mut sub = ctx
            .submitted_pending
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        sub.extend(drained);
    }
    let total_bytes = ctx
        .submitted_staging_bytes
        .fetch_add(added_bytes, Ordering::Relaxed)
        + added_bytes;
    let flush_threshold = config().flush_staging_mib.saturating_mul(1024 * 1024);
    if flush_threshold > 0 && total_bytes >= flush_threshold {
        // Bound staging RAM mid-frame by waiting for this queue and processing completed readbacks.
        let _ = (d.table.fp_v1_0().queue_wait_idle)(queue);
        let to_flush = std::mem::take(
            &mut *ctx
                .submitted_pending
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        );
        ctx.submitted_staging_bytes.store(0, Ordering::Relaxed);
        let sw_ext = *ctx
            .last_swapchain_extent
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let done = finalize_pending_passes(d, ctx, to_flush, current_frame_1based(), sw_ext);
        ctx.flushed_passes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend(done);
    }
}

unsafe extern "system" fn fd_vkQueueSubmit(
    queue: vk::Queue,
    submit_count: u32,
    submits: *const vk::SubmitInfo,
    fence: vk::Fence,
) -> vk::Result {
    let Some(d) = queue_dispatch(queue) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let r = (d.table.fp_v1_0().queue_submit)(queue, submit_count, submits, fence);
    if r == vk::Result::SUCCESS
        && is_armed()
        && submit_count > 0
        && !submits.is_null()
        && let Some(ctx) = device_ctx(d.table.handle())
    {
        let mut cmds = Vec::new();
        let slice = std::slice::from_raw_parts(submits, submit_count as usize);
        for s in slice {
            if s.command_buffer_count > 0 && !s.p_command_buffers.is_null() {
                cmds.extend_from_slice(std::slice::from_raw_parts(
                    s.p_command_buffers,
                    s.command_buffer_count as usize,
                ));
            }
        }
        collect_submitted_cmds(&d, &ctx, queue, &cmds);
    }
    r
}

unsafe extern "system" fn fd_vkQueueSubmit2(
    queue: vk::Queue,
    submit_count: u32,
    submits: *const vk::SubmitInfo2,
    fence: vk::Fence,
) -> vk::Result {
    let Some((d, ctx)) = queue_ctx(queue) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(f) = ctx.fns.queue_submit2 else {
        return vk::Result::ERROR_EXTENSION_NOT_PRESENT;
    };
    let r = f(queue, submit_count, submits, fence);
    if r == vk::Result::SUCCESS && is_armed() && submit_count > 0 && !submits.is_null() {
        let mut cmds = Vec::new();
        let slice = std::slice::from_raw_parts(submits, submit_count as usize);
        for s in slice {
            if s.command_buffer_info_count > 0 && !s.p_command_buffer_infos.is_null() {
                let infos = std::slice::from_raw_parts(
                    s.p_command_buffer_infos,
                    s.command_buffer_info_count as usize,
                );
                for ci in infos {
                    cmds.push(ci.command_buffer);
                }
            }
        }
        collect_submitted_cmds(&d, &ctx, queue, &cmds);
    }
    r
}

unsafe extern "system" fn fd_vkQueuePresentKHR(
    queue: vk::Queue,
    present_info: *const vk::PresentInfoKHR,
) -> vk::Result {
    let Some((d, ctx)) = queue_ctx(queue) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(f) = ctx.fns.queue_present_khr else {
        return vk::Result::ERROR_EXTENSION_NOT_PRESENT;
    };

    let frame_idx = current_frame_1based();
    let cfg = config();
    let should_dump = cfg.is_target_frame(frame_idx);

    if should_dump {
        // Wait for all frame N GPU work (and all readback staging copies) to complete.
        let _ = (d.table.fp_v1_0().device_wait_idle)(ctx.device);

        // Identify presented swapchain image & extent, and snapshot it before handing to WSI.
        let mut swapchain_extent = *ctx
            .last_swapchain_extent
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut present_pass = None;
        if !present_info.is_null() {
            let pi = &*present_info;
            if pi.swapchain_count > 0 && !pi.p_swapchains.is_null() && !pi.p_image_indices.is_null()
            {
                let sc_handle = (*pi.p_swapchains).as_raw();
                let img_idx = *pi.p_image_indices as usize;
                let sc_info = ctx
                    .swapchains
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&sc_handle)
                    .cloned();
                if let Some(sc) = sc_info {
                    swapchain_extent = Some([sc.extent.width, sc.extent.height]);
                    *ctx.last_swapchain_extent
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) = swapchain_extent;
                    if let Some(&img_handle) = sc.images.get(img_idx) {
                        present_pass = capture_presented_swapchain_image(
                            &d, &ctx, queue, img_handle, sc.format,
                        );
                    }
                }
            }
        }

        let mut pending = std::mem::take(
            &mut *ctx
                .submitted_pending
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        );
        ctx.submitted_staging_bytes.store(0, Ordering::Relaxed);
        if let Some(pp) = present_pass {
            pending.push(pp);
        }

        let mut passes =
            std::mem::take(&mut *ctx.flushed_passes.lock().unwrap_or_else(|e| e.into_inner()));
        passes.extend(finalize_pending_passes(
            &d,
            &ctx,
            pending,
            frame_idx,
            swapchain_extent,
        ));
        passes.sort_by_key(|p| p.seq);

        let total_captures: u32 = passes.iter().map(|p| p.captures.len() as u32).sum();
        let skipped = ctx.skipped_captures_this_frame.swap(0, Ordering::Relaxed);
        ctx.captures_this_frame.store(0, Ordering::Relaxed);
        ctx.next_pass_seq.store(1, Ordering::Relaxed);
        ctx.submit_counter.store(0, Ordering::Relaxed);

        let report = FrameDumpReport {
            schema_version: 1,
            frame_index: frame_idx,
            device_name: ctx.device_name.clone(),
            swapchain_extent,
            mode: cfg.mode,
            min_extent: cfg.min_extent,
            requested_pixels: cfg.pixels.iter().map(|p| [p.x, p.y]).collect(),
            total_passes_recorded: passes.len() as u32,
            total_captures,
            skipped_captures_limit: skipped,
            passes,
        };

        let multi_frame = cfg.target_frames.len() > 1;
        match write_frame_dump_outputs(&cfg.out_dir, &report, multi_frame) {
            Ok((json_path, txt_path)) => {
                eprintln!(
                    "occam-vk-frame-dump: frame {} dumped ({} passes, {} captures) -> {} | {}",
                    frame_idx,
                    report.total_passes_recorded,
                    report.total_captures,
                    json_path.display(),
                    txt_path.display()
                );
            }
            Err(err) => {
                eprintln!(
                    "occam-vk-frame-dump: failed to write frame {} outputs: {err:#}",
                    frame_idx
                );
            }
        }
    }

    let r = f(queue, present_info);

    let completed = PRESENT_COUNT.fetch_add(1, Ordering::AcqRel) + 1;
    update_armed_for_present_count(completed);

    if cfg.auto_exit && completed >= cfg.max_target_frame() {
        eprintln!(
            "occam-vk-frame-dump: completed last target frame {}; exiting cleanly (--auto-exit)",
            cfg.max_target_frame()
        );
        std::process::exit(0);
    }

    r
}

macro_rules! erased {
    ($f:ident, $ty:ty) => {
        Some(std::mem::transmute::<$ty, unsafe extern "system" fn()>($f))
    };
}

/// # Safety
/// The returned pointer is a Vulkan entry point; call it only through its own PFN type.
pub unsafe fn resolve(name: &CStr) -> vk::PFN_vkVoidFunction {
    match name.to_bytes() {
        // Always-on lightweight metadata tracking
        b"vkCreateCommandPool" => erased!(fd_vkCreateCommandPool, vk::PFN_vkCreateCommandPool),
        b"vkCreateImage" => erased!(fd_vkCreateImage, vk::PFN_vkCreateImage),
        b"vkDestroyImage" => erased!(fd_vkDestroyImage, vk::PFN_vkDestroyImage),
        b"vkCreateImageView" => erased!(fd_vkCreateImageView, vk::PFN_vkCreateImageView),
        b"vkDestroyImageView" => erased!(fd_vkDestroyImageView, vk::PFN_vkDestroyImageView),
        b"vkCreateFramebuffer" => erased!(fd_vkCreateFramebuffer, vk::PFN_vkCreateFramebuffer),
        b"vkDestroyFramebuffer" => erased!(fd_vkDestroyFramebuffer, vk::PFN_vkDestroyFramebuffer),
        b"vkCreateRenderPass" => erased!(fd_vkCreateRenderPass, vk::PFN_vkCreateRenderPass),
        b"vkCreateRenderPass2" | b"vkCreateRenderPass2KHR" => {
            erased!(fd_vkCreateRenderPass2, vk::PFN_vkCreateRenderPass2)
        }
        b"vkDestroyRenderPass" => erased!(fd_vkDestroyRenderPass, vk::PFN_vkDestroyRenderPass),
        b"vkCreateSwapchainKHR" => erased!(fd_vkCreateSwapchainKHR, vk::PFN_vkCreateSwapchainKHR),
        b"vkGetSwapchainImagesKHR" => {
            erased!(fd_vkGetSwapchainImagesKHR, vk::PFN_vkGetSwapchainImagesKHR)
        }
        b"vkDestroySwapchainKHR" => {
            erased!(fd_vkDestroySwapchainKHR, vk::PFN_vkDestroySwapchainKHR)
        }
        b"vkCreateShadersEXT" => erased!(fd_vkCreateShadersEXT, vk::PFN_vkCreateShadersEXT),
        b"vkDestroyShaderEXT" => erased!(fd_vkDestroyShaderEXT, vk::PFN_vkDestroyShaderEXT),
        b"vkCreateGraphicsPipelines" => {
            erased!(
                fd_vkCreateGraphicsPipelines,
                vk::PFN_vkCreateGraphicsPipelines
            )
        }
        b"vkCreateComputePipelines" => {
            erased!(
                fd_vkCreateComputePipelines,
                vk::PFN_vkCreateComputePipelines
            )
        }
        b"vkDestroyPipeline" => erased!(fd_vkDestroyPipeline, vk::PFN_vkDestroyPipeline),
        b"vkSetDebugUtilsObjectNameEXT" => erased!(
            fd_vkSetDebugUtilsObjectNameEXT,
            vk::PFN_vkSetDebugUtilsObjectNameEXT
        ),

        // Command-buffer recording hooks (1 atomic check when unarmed)
        b"vkBeginCommandBuffer" => erased!(fd_vkBeginCommandBuffer, vk::PFN_vkBeginCommandBuffer),
        b"vkResetCommandBuffer" => erased!(fd_vkResetCommandBuffer, vk::PFN_vkResetCommandBuffer),
        b"vkCmdBindShadersEXT" => erased!(fd_vkCmdBindShadersEXT, vk::PFN_vkCmdBindShadersEXT),
        b"vkCmdBindPipeline" => erased!(fd_vkCmdBindPipeline, vk::PFN_vkCmdBindPipeline),
        b"vkCmdSetViewport" => erased!(fd_vkCmdSetViewport, vk::PFN_vkCmdSetViewport),
        b"vkCmdSetViewportWithCount" | b"vkCmdSetViewportWithCountEXT" => {
            erased!(
                fd_vkCmdSetViewportWithCount,
                vk::PFN_vkCmdSetViewportWithCount
            )
        }
        b"vkCmdSetScissor" => erased!(fd_vkCmdSetScissor, vk::PFN_vkCmdSetScissor),
        b"vkCmdSetScissorWithCount" | b"vkCmdSetScissorWithCountEXT" => {
            erased!(
                fd_vkCmdSetScissorWithCount,
                vk::PFN_vkCmdSetScissorWithCount
            )
        }
        b"vkCmdBeginRendering" | b"vkCmdBeginRenderingKHR" => {
            erased!(fd_vkCmdBeginRendering, vk::PFN_vkCmdBeginRendering)
        }
        b"vkCmdEndRendering" | b"vkCmdEndRenderingKHR" => {
            erased!(fd_vkCmdEndRendering, vk::PFN_vkCmdEndRendering)
        }
        b"vkCmdBeginRenderPass" => erased!(fd_vkCmdBeginRenderPass, vk::PFN_vkCmdBeginRenderPass),
        b"vkCmdEndRenderPass" => erased!(fd_vkCmdEndRenderPass, vk::PFN_vkCmdEndRenderPass),
        b"vkCmdBeginRenderPass2" | b"vkCmdBeginRenderPass2KHR" => {
            erased!(fd_vkCmdBeginRenderPass2, vk::PFN_vkCmdBeginRenderPass2)
        }
        b"vkCmdEndRenderPass2" | b"vkCmdEndRenderPass2KHR" => {
            erased!(fd_vkCmdEndRenderPass2, vk::PFN_vkCmdEndRenderPass2)
        }
        b"vkCmdDraw" => erased!(fd_vkCmdDraw, vk::PFN_vkCmdDraw),
        b"vkCmdDrawIndexed" => erased!(fd_vkCmdDrawIndexed, vk::PFN_vkCmdDrawIndexed),
        b"vkCmdDrawIndirect" => erased!(fd_vkCmdDrawIndirect, vk::PFN_vkCmdDrawIndirect),
        b"vkCmdDrawIndexedIndirect" => {
            erased!(
                fd_vkCmdDrawIndexedIndirect,
                vk::PFN_vkCmdDrawIndexedIndirect
            )
        }
        b"vkCmdDrawIndirectCount" | b"vkCmdDrawIndirectCountKHR" => {
            erased!(fd_vkCmdDrawIndirectCount, vk::PFN_vkCmdDrawIndirectCount)
        }
        b"vkCmdDrawIndexedIndirectCount" | b"vkCmdDrawIndexedIndirectCountKHR" => erased!(
            fd_vkCmdDrawIndexedIndirectCount,
            vk::PFN_vkCmdDrawIndexedIndirectCount
        ),
        b"vkCmdDrawMeshTasksEXT" => {
            erased!(fd_vkCmdDrawMeshTasksEXT, vk::PFN_vkCmdDrawMeshTasksEXT)
        }
        b"vkCmdDrawMeshTasksIndirectEXT" => erased!(
            fd_vkCmdDrawMeshTasksIndirectEXT,
            vk::PFN_vkCmdDrawMeshTasksIndirectEXT
        ),
        b"vkCmdDrawMeshTasksIndirectCountEXT" => erased!(
            fd_vkCmdDrawMeshTasksIndirectCountEXT,
            vk::PFN_vkCmdDrawMeshTasksIndirectCountEXT
        ),
        b"vkCmdDispatch" => erased!(fd_vkCmdDispatch, vk::PFN_vkCmdDispatch),
        b"vkCmdDispatchIndirect" => {
            erased!(fd_vkCmdDispatchIndirect, vk::PFN_vkCmdDispatchIndirect)
        }
        b"vkCmdDispatchBase" | b"vkCmdDispatchBaseKHR" => {
            erased!(fd_vkCmdDispatchBase, vk::PFN_vkCmdDispatchBase)
        }
        b"vkCmdPipelineBarrier2" | b"vkCmdPipelineBarrier2KHR" => {
            erased!(fd_vkCmdPipelineBarrier2, vk::PFN_vkCmdPipelineBarrier2)
        }
        b"vkCmdPipelineBarrier" => {
            erased!(fd_vkCmdPipelineBarrier, vk::PFN_vkCmdPipelineBarrier)
        }
        b"vkCmdClearColorImage" => erased!(fd_vkCmdClearColorImage, vk::PFN_vkCmdClearColorImage),
        b"vkCmdClearDepthStencilImage" => erased!(
            fd_vkCmdClearDepthStencilImage,
            vk::PFN_vkCmdClearDepthStencilImage
        ),
        b"vkCmdCopyImage" => erased!(fd_vkCmdCopyImage, vk::PFN_vkCmdCopyImage),
        b"vkCmdCopyImage2" | b"vkCmdCopyImage2KHR" => {
            erased!(fd_vkCmdCopyImage2, vk::PFN_vkCmdCopyImage2)
        }
        b"vkCmdBlitImage" => erased!(fd_vkCmdBlitImage, vk::PFN_vkCmdBlitImage),
        b"vkCmdBlitImage2" | b"vkCmdBlitImage2KHR" => {
            erased!(fd_vkCmdBlitImage2, vk::PFN_vkCmdBlitImage2)
        }
        b"vkCmdResolveImage" => erased!(fd_vkCmdResolveImage, vk::PFN_vkCmdResolveImage),
        b"vkCmdResolveImage2" | b"vkCmdResolveImage2KHR" => {
            erased!(fd_vkCmdResolveImage2, vk::PFN_vkCmdResolveImage2)
        }

        // Queue submission & present
        b"vkQueueSubmit" => erased!(fd_vkQueueSubmit, vk::PFN_vkQueueSubmit),
        b"vkQueueSubmit2" | b"vkQueueSubmit2KHR" => {
            erased!(fd_vkQueueSubmit2, vk::PFN_vkQueueSubmit2)
        }
        b"vkQueuePresentKHR" => erased!(fd_vkQueuePresentKHR, vk::PFN_vkQueuePresentKHR),
        _ => None,
    }
}
