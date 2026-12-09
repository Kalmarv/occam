//! Real present-image capture: finite successful-acquire interval, GPU-only snapshots.
#![allow(non_snake_case)]
use super::{blob, emit, gap, sequence, slice};
use crate::{
    command_dispatch, device_dispatch, next_device_proc, next_instance_proc, queue_dispatch,
};
use ash::vk::{self, Handle};
use serde_json::{json, Value};
use occam_vk_graphics::readback::{ImageSlice, Readback};
use std::{
    collections::{HashMap, HashSet},
    ffi::CStr,
    sync::{Arc, Mutex, OnceLock},
};
#[derive(Clone, Copy)]
struct Target {
    format: vk::Format,
    extent: vk::Extent3D,
    usage: vk::ImageUsageFlags,
    swapchain: u64,
    replayable: bool,
}
struct Pending {
    device: u64,
    command: u64,
    target: u64,
    source: Arc<Readback>,
    output: Option<Arc<Readback>>,
    data: Value,
}
#[derive(Default)]
struct State {
    swapchains: HashMap<u64, Target>,
    images: HashMap<u64, Target>,
    acquired: HashMap<u64, (u64, bool)>,
    ordinal: u64,
    pending: Vec<Pending>,
    completed: HashMap<(u64, u64), Value>,
    presented: HashMap<(u64, u64), Value>,
    scheduled: HashSet<(u64, u64)>,
    last_present: u64,
}
fn state() -> std::sync::MutexGuard<'static, State> {
    static S: OnceLock<Mutex<State>> = OnceLock::new();
    S.get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}
fn interval() -> Option<(u64, u64)> {
    static I: OnceLock<Option<(u64, u64)>> = OnceLock::new();
    *I.get_or_init(|| {
        let start = std::env::var("SIGNUM_PRESENT_START")
            .ok()?
            .parse::<u64>()
            .ok()?;
        let count = std::env::var("SIGNUM_PRESENT_COUNT")
            .ok()?
            .parse::<u64>()
            .ok()?;
        if start == 0 || count == 0 {
            return None;
        }
        Some((start, start.checked_add(count)?))
    })
}
fn ext(e: vk::Extent3D) -> Value {
    json!([e.width, e.height, e.depth])
}
fn layers(s: vk::ImageSubresourceLayers) -> Value {
    json!([
        s.aspect_mask.as_raw(),
        s.mip_level,
        s.base_array_layer,
        s.layer_count
    ])
}
fn offsets(o: [vk::Offset3D; 2]) -> Value {
    json!(o.map(|p| [p.x, p.y, p.z]))
}
unsafe fn next<T: Copy>(device: vk::Device, name: &CStr) -> Option<T> {
    let p = next_device_proc(device, name)?;
    Some(std::mem::transmute_copy(&p))
}
// Internal queries must use downstream GDPA. Constructing an ash extension
// loader from the instance can re-enter this layer through the loader trampoline.
unsafe fn query_images(
    device: vk::Device,
    sc: vk::SwapchainKHR,
) -> Result<Vec<vk::Image>, vk::Result> {
    let f = next::<vk::PFN_vkGetSwapchainImagesKHR>(device, c"vkGetSwapchainImagesKHR")
        .ok_or(vk::Result::ERROR_EXTENSION_NOT_PRESENT)?;
    loop {
        let mut count = 0;
        let r = f(device, sc, &mut count, std::ptr::null_mut());
        if r != vk::Result::SUCCESS {
            return Err(r);
        }
        let mut images = vec![vk::Image::null(); count as usize];
        let r = f(device, sc, &mut count, images.as_mut_ptr());
        if r == vk::Result::INCOMPLETE {
            continue;
        }
        if r != vk::Result::SUCCESS {
            return Err(r);
        }
        images.truncate(count as usize);
        return Ok(images);
    }
}
unsafe extern "system" fn vkCreateSwapchainKHR(
    device: vk::Device,
    ci: *const vk::SwapchainCreateInfoKHR,
    alloc: *const vk::AllocationCallbacks,
    out: *mut vk::SwapchainKHR,
) -> vk::Result {
    let Some(d) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(f) = next::<vk::PFN_vkCreateSwapchainKHR>(device, c"vkCreateSwapchainKHR") else {
        return vk::Result::ERROR_EXTENSION_NOT_PRESENT;
    };
    let mut actual = *ci;
    // Query surface capabilities through the downstream instance dispatch.
    if let Some(fp) = next_instance_proc(
        d.instance.handle(),
        c"vkGetPhysicalDeviceSurfaceCapabilitiesKHR",
    ) {
        let caps_fn: vk::PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR = std::mem::transmute(fp);
        let mut caps = vk::SurfaceCapabilitiesKHR::default();
        if caps_fn(d.physical_device, actual.surface, &mut caps) == vk::Result::SUCCESS
            && caps
                .supported_usage_flags
                .contains(vk::ImageUsageFlags::TRANSFER_SRC)
        {
            actual.image_usage |= vk::ImageUsageFlags::TRANSFER_SRC;
        }
    }
    let result = f(device, &actual, alloc, out);
    emit(
        "vkCreateSwapchainKHR",
        device.as_raw(),
        json!({"result":result.as_raw(),"swapchain":if result==vk::Result::SUCCESS{(*out).as_raw()}else{0},"format":actual.image_format.as_raw(),"extent":[actual.image_extent.width,actual.image_extent.height],"usage":actual.image_usage.as_raw(),"original_usage":(*ci).image_usage.as_raw(),"old_swapchain":actual.old_swapchain.as_raw(),"pnext":!actual.p_next.is_null()}),
    );
    if result == vk::Result::SUCCESS {
        state().swapchains.insert(
            (*out).as_raw(),
            Target {
                format: actual.image_format,
                extent: vk::Extent3D {
                    width: actual.image_extent.width,
                    height: actual.image_extent.height,
                    depth: 1,
                },
                usage: actual.image_usage,
                swapchain: (*out).as_raw(),
                replayable: actual.p_next.is_null()
                    && actual.image_array_layers == 1
                    && actual.flags.is_empty()
                    && actual.image_sharing_mode == vk::SharingMode::EXCLUSIVE,
            },
        );
    }
    result
}
unsafe extern "system" fn vkGetSwapchainImagesKHR(
    device: vk::Device,
    sc: vk::SwapchainKHR,
    count: *mut u32,
    images: *mut vk::Image,
) -> vk::Result {
    let Some(f) = next::<vk::PFN_vkGetSwapchainImagesKHR>(device, c"vkGetSwapchainImagesKHR")
    else {
        return vk::Result::ERROR_EXTENSION_NOT_PRESENT;
    };
    let result = f(device, sc, count, images);
    if (result == vk::Result::SUCCESS || result == vk::Result::INCOMPLETE) && !images.is_null() {
        let imgs = slice(images, *count);
        emit(
            "vkGetSwapchainImagesKHR",
            sc.as_raw(),
            json!({"result":result.as_raw(),"images":imgs.iter().map(|i|i.as_raw()).collect::<Vec<_>>()}),
        );
        let mut s = state();
        if let Some(t) = s.swapchains.get(&sc.as_raw()).copied() {
            for i in imgs {
                s.images.insert(i.as_raw(), t);
            }
        }
    }
    result
}
unsafe extern "system" fn vkDestroySwapchainKHR(
    device: vk::Device,
    sc: vk::SwapchainKHR,
    alloc: *const vk::AllocationCallbacks,
) {
    if let Some(f) = next::<vk::PFN_vkDestroySwapchainKHR>(device, c"vkDestroySwapchainKHR") {
        f(device, sc, alloc);
    }
    emit("vkDestroySwapchainKHR", sc.as_raw(), json!({}));
    let mut s = state();
    s.swapchains.remove(&sc.as_raw());
    s.images.retain(|_, t| t.swapchain != sc.as_raw());
}
unsafe fn acquired(
    device: vk::Device,
    sc: vk::SwapchainKHR,
    semaphore: vk::Semaphore,
    fence: vk::Fence,
    index: *mut u32,
    result: vk::Result,
    kind: &str,
) {
    let success = result == vk::Result::SUCCESS || result == vk::Result::SUBOPTIMAL_KHR;
    emit(
        kind,
        sc.as_raw(),
        json!({"device":device.as_raw(),"result":result.as_raw(),"index":if success{Some(*index)}else{None},"semaphore":semaphore.as_raw(),"fence":fence.as_raw()}),
    );
    if success {
        let Some(d) = device_dispatch(device) else {
            return;
        };
        if let Ok(images) = query_images(d.table.handle(), sc) {
            if let Some(image) = images.get(*index as usize) {
                let mut s = state();
                s.ordinal += 1;
                let ordinal = s.ordinal;
                let enabled = interval().is_some_and(|(a, b)| ordinal >= a && ordinal < b);
                s.acquired.insert(image.as_raw(), (ordinal, enabled));
                if enabled {
                    emit(
                        "present.selected",
                        image.as_raw(),
                        json!({"frame":ordinal,"swapchain":sc.as_raw(),"index":*index}),
                    );
                } else {
                    emit(
                        "present.skipped",
                        image.as_raw(),
                        json!({"frame":ordinal,"reason":"outside selected finite capture interval"}),
                    );
                }
            }
        }
    }
}
unsafe extern "system" fn vkAcquireNextImageKHR(
    device: vk::Device,
    sc: vk::SwapchainKHR,
    timeout: u64,
    semaphore: vk::Semaphore,
    fence: vk::Fence,
    index: *mut u32,
) -> vk::Result {
    let Some(f) = next::<vk::PFN_vkAcquireNextImageKHR>(device, c"vkAcquireNextImageKHR") else {
        return vk::Result::ERROR_EXTENSION_NOT_PRESENT;
    };
    let r = f(device, sc, timeout, semaphore, fence, index);
    acquired(
        device,
        sc,
        semaphore,
        fence,
        index,
        r,
        "vkAcquireNextImageKHR",
    );
    r
}
unsafe extern "system" fn vkAcquireNextImage2KHR(
    device: vk::Device,
    info: *const vk::AcquireNextImageInfoKHR,
    index: *mut u32,
) -> vk::Result {
    let Some(f) = next::<vk::PFN_vkAcquireNextImage2KHR>(device, c"vkAcquireNextImage2KHR") else {
        return vk::Result::ERROR_EXTENSION_NOT_PRESENT;
    };
    let r = f(device, info, index);
    acquired(
        device,
        (*info).swapchain,
        (*info).semaphore,
        (*info).fence,
        index,
        r,
        "vkAcquireNextImage2KHR",
    );
    r
}
unsafe fn capture_blit(
    command: vk::CommandBuffer,
    src: vk::Image,
    sl: vk::ImageLayout,
    dst: vk::Image,
    dl: vk::ImageLayout,
    regions: &[vk::ImageBlit],
    filter: vk::Filter,
) {
    let Some(d) = command_dispatch(command) else {
        return;
    };
    let (target, frame, start) = {
        let s = state();
        let Some(t) = s.images.get(&dst.as_raw()).copied() else {
            return;
        };
        let Some(&(frame, true)) = s.acquired.get(&dst.as_raw()) else {
            return;
        };
        (t, frame, s.last_present)
    };
    let Some(info) = super::graphics::image_info(src.as_raw()) else {
        gap(
            command.as_raw(),
            "present source image metadata unavailable",
        );
        return;
    };
    let full = regions.len() == 1
        && layers(regions[0].src_subresource) == json!([1, 0, 0, 1])
        && layers(regions[0].dst_subresource) == layers(regions[0].src_subresource)
        && regions[0].src_offsets
            == [
                vk::Offset3D::default(),
                vk::Offset3D {
                    x: info.extent.width as i32,
                    y: info.extent.height as i32,
                    z: 1,
                },
            ]
        && regions[0].dst_offsets
            == [
                vk::Offset3D::default(),
                vk::Offset3D {
                    x: target.extent.width as i32,
                    y: target.extent.height as i32,
                    z: 1,
                },
            ];
    if !full
        || !target.replayable
        || info.samples != vk::SampleCountFlags::TYPE_1
        || !info.usage.contains(vk::ImageUsageFlags::TRANSFER_SRC)
        || !target.usage.contains(vk::ImageUsageFlags::TRANSFER_SRC)
    {
        gap(command.as_raw(),"present snapshot unsupported: partial/layered/multisample blit or missing TRANSFER_SRC usage");
        return;
    }
    let image = ImageSlice {
        image: src,
        format: info.format,
        extent: info.extent,
        aspect: vk::ImageAspectFlags::COLOR,
        mip: 0,
        layer: 0,
        layout: sl,
    };
    let result = (|| -> anyhow::Result<Readback> {
        let props = d
            .instance
            .get_physical_device_memory_properties(d.physical_device);
        let r = Readback::new(&d.table, &props, image)?;
        r.record(command, image)?;
        Ok(r)
    })();
    match result {
        Ok(source) => {
            let data = json!({"frame":frame,"frame_start":start,"command":command.as_raw(),"src":src.as_raw(),"dst":dst.as_raw(),"src_format":info.format.as_raw(),"dst_format":target.format.as_raw(),"src_extent":ext(info.extent),"dst_extent":ext(target.extent),"filter":filter.as_raw(),"src_layout":sl.as_raw(),"dst_layout":dl.as_raw(),"regions":regions.iter().map(|r|json!({"src_subresource":layers(r.src_subresource),"dst_subresource":layers(r.dst_subresource),"src_offsets":offsets(r.src_offsets),"dst_offsets":offsets(r.dst_offsets)})).collect::<Vec<_>>(),"full_extent":full,"gaps":[],"swapchain":target.swapchain});
            state().pending.push(Pending {
                device: d.table.handle().as_raw(),
                command: command.as_raw(),
                target: dst.as_raw(),
                source: Arc::new(source),
                output: None,
                data,
            });
        }
        Err(e) => gap(
            command.as_raw(),
            &format!("present first-use transfer failed: {e:#}"),
        ),
    }
}
unsafe extern "system" fn vkCmdBlitImage(
    command: vk::CommandBuffer,
    src: vk::Image,
    sl: vk::ImageLayout,
    dst: vk::Image,
    dl: vk::ImageLayout,
    count: u32,
    regions: *const vk::ImageBlit,
    filter: vk::Filter,
) {
    let Some(d) = command_dispatch(command) else {
        return;
    };
    let rs = slice(regions, count);
    capture_blit(command, src, sl, dst, dl, rs, filter);
    emit(
        "vkCmdBlitImage",
        command.as_raw(),
        json!({"src":src.as_raw(),"dst":dst.as_raw(),"src_layout":sl.as_raw(),"dst_layout":dl.as_raw(),"filter":filter.as_raw(),"regions":rs.iter().map(|r|json!({"src_subresource":layers(r.src_subresource),"dst_subresource":layers(r.dst_subresource),"src_offsets":offsets(r.src_offsets),"dst_offsets":offsets(r.dst_offsets)})).collect::<Vec<_>>()}),
    );
    d.table
        .cmd_blit_image(command, src, sl, dst, dl, rs, filter);
}
/// Called by journal immediately before an application's PRESENT transition.
pub(super) unsafe fn before_present_transition(
    command: vk::CommandBuffer,
    image: vk::Image,
    old: vk::ImageLayout,
) {
    let Some(d) = command_dispatch(command) else {
        return;
    };
    let mut s = state();
    let Some(target) = s.images.get(&image.as_raw()).copied() else {
        return;
    };
    for p in s
        .pending
        .iter_mut()
        .filter(|p| p.command == command.as_raw() && p.target == image.as_raw())
    {
        let image = ImageSlice {
            image,
            format: target.format,
            extent: target.extent,
            aspect: vk::ImageAspectFlags::COLOR,
            mip: 0,
            layer: 0,
            layout: old,
        };
        let r = (|| -> anyhow::Result<Readback> {
            let props = d
                .instance
                .get_physical_device_memory_properties(d.physical_device);
            let r = Readback::new(&d.table, &props, image)?;
            r.record(command, image)?;
            Ok(r)
        })();
        match r {
            Ok(r) => p.output = Some(Arc::new(r)),
            Err(e) => p.data["gaps"]
                .as_array_mut()
                .unwrap()
                .push(json!(format!("output transfer failed: {e:#}"))),
        }
    }
}
/// Whether these submitted command buffers reference present staging resources.
pub(super) fn has_pending(commands: &[vk::CommandBuffer]) -> bool {
    state()
        .pending
        .iter()
        .any(|p| commands.iter().any(|c| c.as_raw() == p.command))
}
fn publish_ready(s: &mut State, key: (u64, u64)) {
    if s.completed.contains_key(&key) && s.presented.contains_key(&key) {
        let mut data = s.completed.remove(&key).unwrap();
        let header = s.presented.remove(&key).unwrap();
        let extra = header["gaps"].as_array().cloned().unwrap_or_default();
        data["gaps"].as_array_mut().unwrap().extend(extra);
        for (k, v) in header.as_object().unwrap() {
            if k != "gaps" {
                data[k] = v.clone();
            }
        }
        s.scheduled.remove(&key);
        emit("present.capture", key.0, data);
    }
}
/// Register immutable staging ownership after a successful original submission.
/// The scheduler supplies completion; never read GPU bytes on the submitting thread.
pub(super) unsafe fn submitted(queue: vk::Queue, commands: &[vk::CommandBuffer]) {
    let snapshots = {
        let s = state();
        s.pending
            .iter()
            .filter(|p| commands.iter().any(|c| c.as_raw() == p.command))
            .map(|p| {
                (
                    p.target,
                    p.command,
                    p.data.clone(),
                    p.source.clone(),
                    p.output.clone(),
                )
            })
            .collect::<Vec<_>>()
    };
    for (target, command, mut data, source, output) in snapshots {
        state()
            .scheduled
            .insert((target, data["frame"].as_u64().unwrap()));
        crate::completion::defer(
            queue,
            &[vk::CommandBuffer::from_raw(command)],
            move |status| {
                let result = (|| -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
                    status.map_err(|e| anyhow::anyhow!(e))?;
                    let output = output
                        .as_ref()
                        .ok_or_else(|| anyhow::anyhow!("no target PRESENT transition"))?;
                    unsafe {
                        Ok((
                            source.bytes_after_completion()?,
                            output.bytes_after_completion()?,
                        ))
                    }
                })();
                match result {
                    Ok((before, after)) => {
                        data["before"] = json!(blob(&before));
                        data["after"] = json!(blob(&after));
                        data["queue"] = json!(queue.as_raw());
                    }
                    Err(e) => {
                        data["gaps"]
                            .as_array_mut()
                            .unwrap()
                            .push(json!(format!("checkpoint unavailable: {e:#}")));
                        gap(command, &format!("present checkpoint unavailable: {e:#}"));
                    }
                }
                let key = (target, data["frame"].as_u64().unwrap());
                let mut s = state();
                s.completed.insert(key, data);
                publish_ready(&mut s, key);
            },
        );
    }
}
/// Reset releases the recording's references. Deferred closures retain staging
/// until the scheduler establishes fence completion, including failed captures.
pub(super) fn reset(command: vk::CommandBuffer) {
    state().pending.retain(|p| p.command != command.as_raw());
}
pub(super) fn device_destroyed(device: vk::Device) {
    state().pending.retain(|p| p.device != device.as_raw());
}
pub(super) unsafe fn presented(queue: vk::Queue, info: &vk::PresentInfoKHR, result: vk::Result) {
    let end = sequence();
    let Some(d) = queue_dispatch(queue) else {
        return;
    };
    let mut s = state();
    for (&sc, &index) in slice(info.p_swapchains, info.swapchain_count)
        .iter()
        .zip(slice(info.p_image_indices, info.swapchain_count))
    {
        if let Ok(images) = query_images(d.table.handle(), sc) {
            if let Some(image) = images.get(index as usize) {
                if let Some((frame, true)) = s.acquired.get(&image.as_raw()).copied() {
                    let key = (image.as_raw(), frame);
                    let known = s.pending.iter().any(|p| {
                        p.target == image.as_raw() && p.data["frame"].as_u64() == Some(frame)
                    }) || s.completed.contains_key(&key)
                        || s.scheduled.contains(&key);
                    if known {
                        let mut header = json!({"frame_start":s.last_present,"frame_end":end,"present_result":result.as_raw(),"index":index,"gaps":[]});
                        if !info.p_next.is_null() || info.swapchain_count != 1 {
                            header["gaps"].as_array_mut().unwrap().push(json!(
                                "extended/multiple-swapchain presentation unsupported"
                            ));
                        }
                        if !info.p_results.is_null()
                            && (*info.p_results != vk::Result::SUCCESS
                                && *info.p_results != vk::Result::SUBOPTIMAL_KHR)
                        {
                            header["gaps"]
                                .as_array_mut()
                                .unwrap()
                                .push(json!("per-swapchain present failed"));
                        }
                        if result != vk::Result::SUCCESS && result != vk::Result::SUBOPTIMAL_KHR {
                            header["gaps"]
                                .as_array_mut()
                                .unwrap()
                                .push(json!("present failed"));
                        }
                        s.presented.insert(key, header);
                        publish_ready(&mut s, key);
                    } else {
                        emit(
                            "present.gap",
                            image.as_raw(),
                            json!({"frame":frame,"reason":"selected present has no supported blit capture"}),
                        );
                        gap(
                            image.as_raw(),
                            "selected present has no supported blit capture",
                        );
                    }
                }
                s.acquired.remove(&image.as_raw());
            }
        }
    }
    s.last_present = end;
}
// Other image-writing operations remain explicit submitted events, never silently covered.
unsafe extern "system" fn vkCmdCopyBufferToImage(
    c: vk::CommandBuffer,
    b: vk::Buffer,
    i: vk::Image,
    l: vk::ImageLayout,
    n: u32,
    r: *const vk::BufferImageCopy,
) {
    if let Some(d) = command_dispatch(c) {
        emit(
            "vkCmdCopyBufferToImage",
            c.as_raw(),
            json!({"buffer":b.as_raw(),"image":i.as_raw(),"layout":l.as_raw(),"count":n,"unsupported":"buffer image upload/overlay"}),
        );
        d.table.cmd_copy_buffer_to_image(c, b, i, l, slice(r, n));
    }
}
unsafe extern "system" fn vkCmdCopyImageToBuffer(
    c: vk::CommandBuffer,
    i: vk::Image,
    l: vk::ImageLayout,
    b: vk::Buffer,
    n: u32,
    r: *const vk::BufferImageCopy,
) {
    if let Some(d) = command_dispatch(c) {
        emit(
            "vkCmdCopyImageToBuffer",
            c.as_raw(),
            json!({"buffer":b.as_raw(),"image":i.as_raw(),"layout":l.as_raw(),"count":n,"unsupported":"image to buffer copy"}),
        );
        d.table.cmd_copy_image_to_buffer(c, i, l, b, slice(r, n));
    }
}
unsafe extern "system" fn vkCmdCopyImage(
    c: vk::CommandBuffer,
    a: vk::Image,
    al: vk::ImageLayout,
    b: vk::Image,
    bl: vk::ImageLayout,
    n: u32,
    r: *const vk::ImageCopy,
) {
    if let Some(d) = command_dispatch(c) {
        emit(
            "vkCmdCopyImage",
            c.as_raw(),
            json!({"src":a.as_raw(),"dst":b.as_raw(),"count":n,"unsupported":"image copy"}),
        );
        d.table.cmd_copy_image(c, a, al, b, bl, slice(r, n));
    }
}
unsafe extern "system" fn vkCmdBlitImage2(c: vk::CommandBuffer, i: *const vk::BlitImageInfo2) {
    if let Some(d) = command_dispatch(c) {
        emit(
            "vkCmdBlitImage2",
            c.as_raw(),
            json!({"unsupported":"blit2 requires serialized pNext"}),
        );
        (d.table.fp_v1_3().cmd_blit_image2)(c, i);
    }
}
unsafe extern "system" fn vkCmdCopyBufferToImage2(
    c: vk::CommandBuffer,
    i: *const vk::CopyBufferToImageInfo2,
) {
    if let Some(d) = command_dispatch(c) {
        emit(
            "vkCmdCopyBufferToImage2",
            c.as_raw(),
            json!({"unsupported":"copy2"}),
        );
        (d.table.fp_v1_3().cmd_copy_buffer_to_image2)(c, i);
    }
}
unsafe extern "system" fn vkCmdCopyImageToBuffer2(
    c: vk::CommandBuffer,
    i: *const vk::CopyImageToBufferInfo2,
) {
    if let Some(d) = command_dispatch(c) {
        emit(
            "vkCmdCopyImageToBuffer2",
            c.as_raw(),
            json!({"unsupported":"copy2"}),
        );
        (d.table.fp_v1_3().cmd_copy_image_to_buffer2)(c, i);
    }
}
unsafe extern "system" fn vkCmdCopyImage2(c: vk::CommandBuffer, i: *const vk::CopyImageInfo2) {
    if let Some(d) = command_dispatch(c) {
        emit(
            "vkCmdCopyImage2",
            c.as_raw(),
            json!({"unsupported":"copy2"}),
        );
        (d.table.fp_v1_3().cmd_copy_image2)(c, i);
    }
}
pub fn resolve(name: &CStr) -> vk::PFN_vkVoidFunction {
    macro_rules! hooks{($($f:ident),*)=>{$(if name.to_bytes()==stringify!($f).as_bytes(){return Some(unsafe{std::mem::transmute($f as *const ())});})*}}
    hooks!(
        vkCreateSwapchainKHR,
        vkDestroySwapchainKHR,
        vkGetSwapchainImagesKHR,
        vkAcquireNextImageKHR,
        vkAcquireNextImage2KHR,
        vkCmdBlitImage,
        vkCmdBlitImage2,
        vkCmdCopyBufferToImage,
        vkCmdCopyImageToBuffer,
        vkCmdCopyImage,
        vkCmdCopyBufferToImage2,
        vkCmdCopyImageToBuffer2,
        vkCmdCopyImage2
    );
    None
}
