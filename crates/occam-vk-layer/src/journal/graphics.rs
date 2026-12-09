//! Pointer-free graphics journal. Unknown extension chains emit explicit gaps.
#![allow(non_snake_case)]
use super::{blob, emit, pnext_gap, slice};
use crate::{command_dispatch, device_dispatch};
use ash::vk::{self, Handle};
use serde_json::{json, Value};
use occam_vk_graphics::readback::{ImageSlice, Readback};
use std::{
    collections::HashMap,
    ffi::CStr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
};

#[derive(Clone, Copy)]
pub(super) struct ImageInfo {
    pub format: vk::Format,
    pub extent: vk::Extent3D,
    pub usage: vk::ImageUsageFlags,
    pub samples: vk::SampleCountFlags,
    pub mip_levels: u32,
    pub array_layers: u32,
}
fn images() -> &'static Mutex<HashMap<u64, ImageInfo>> {
    static IMAGES: OnceLock<Mutex<HashMap<u64, ImageInfo>>> = OnceLock::new();
    IMAGES.get_or_init(Default::default)
}
#[derive(Clone, Copy)]
struct ViewInfo {
    image: u64,
    range: vk::ImageSubresourceRange,
}
fn views() -> &'static Mutex<HashMap<u64, ViewInfo>> {
    static V: OnceLock<Mutex<HashMap<u64, ViewInfo>>> = OnceLock::new();
    V.get_or_init(Default::default)
}
struct Scope {
    serial: u64,
    slices: Vec<ImageSlice>,
}
fn scopes() -> &'static Mutex<HashMap<u64, Scope>> {
    static V: OnceLock<Mutex<HashMap<u64, Scope>>> = OnceLock::new();
    V.get_or_init(Default::default)
}
#[derive(Clone)]
struct Pending {
    serial: u64,
    image: ImageSlice,
    readback: Arc<Readback>,
    kind: &'static str,
}
fn pending() -> &'static Mutex<HashMap<u64, Vec<Pending>>> {
    static V: OnceLock<Mutex<HashMap<u64, Vec<Pending>>>> = OnceLock::new();
    V.get_or_init(Default::default)
}
pub(super) fn reset(command: vk::CommandBuffer) {
    scopes()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&command.as_raw());
    pending()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&command.as_raw());
}
pub(super) unsafe fn submitted(queue: vk::Queue, cmds: &[vk::CommandBuffer]) {
    let submit = super::submission_sequence(queue);
    let items: Vec<_> = cmds
        .iter()
        .filter_map(|cmd| {
            pending()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&cmd.as_raw())
                .cloned()
                .map(|p| (cmd.as_raw(), p))
        })
        .collect();
    if items.is_empty() {
        return;
    }
    crate::completion::defer(queue, cmds, move |result| {
        if let Err(reason) = result {
            emit(
                "gap",
                queue.as_raw(),
                json!({"reason":reason,"operation":"graphics readback"}),
            );
            return;
        }
        if !super::capture_healthy() {
            emit(
                "gap",
                queue.as_raw(),
                json!({"reason":"graphics capture journal degraded"}),
            );
            return;
        }
        for (command, items) in items {
            for item in items {
                match item.readback.bytes_after_completion() {
                    Ok(bytes) => emit(
                        item.kind,
                        command,
                        json!({"submit":submit,"scope":item.serial,"image":item.image.image.as_raw(),"format":item.image.format.as_raw(),"aspect":item.image.aspect.as_raw(),"extent":[item.image.extent.width,item.image.extent.height,item.image.extent.depth],"mip":item.image.mip,"layer":item.image.layer,"bytes":blob(&bytes)}),
                    ),
                    Err(e) => emit(
                        "gap",
                        command,
                        json!({"reason":"graphics checkpoint read failed","error":e.to_string()}),
                    ),
                }
            }
        }
    });
}
pub(super) fn image_info(image: u64) -> Option<ImageInfo> {
    images()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&image)
        .copied()
}
fn rect(r: vk::Rect2D) -> Value {
    json!([r.offset.x, r.offset.y, r.extent.width, r.extent.height])
}
fn viewport(v: vk::Viewport) -> Value {
    json!([v.x, v.y, v.width, v.height, v.min_depth, v.max_depth])
}
fn range(r: vk::ImageSubresourceRange) -> Value {
    json!({"aspect":r.aspect_mask.as_raw(),"base_mip":r.base_mip_level,"levels":r.level_count,"base_layer":r.base_array_layer,"layers":r.layer_count})
}
unsafe fn attachment(a: &vk::RenderingAttachmentInfo) -> Value {
    json!({"view":a.image_view.as_raw(),"layout":a.image_layout.as_raw(),
        "resolve_mode":a.resolve_mode.as_raw(),"resolve_view":a.resolve_image_view.as_raw(),
        "resolve_layout":a.resolve_image_layout.as_raw(),"load_op":a.load_op.as_raw(),"store_op":a.store_op.as_raw(),
        "clear_bits":a.clear_value.color.uint32,"pnext":!a.p_next.is_null()})
}

macro_rules! cmd {
    ($name:ident, $table:ident, $fp:ident, ($($arg:ident : $ty:ty),*), $payload:expr) => {
        unsafe extern "system" fn $name(command: vk::CommandBuffer, $($arg:$ty),*) {
            let Some(d) = command_dispatch(command) else { return; };
            emit(stringify!($name), command.as_raw(), $payload);
            (d.table.$table().$fp)(command, $($arg),*);
        }
    }
}
cmd!(vkCmdDraw, fp_v1_0, cmd_draw, (vertices:u32, instances:u32, first_vertex:u32, first_instance:u32),
    json!({"vertices":vertices,"instances":instances,"first_vertex":first_vertex,"first_instance":first_instance}));
cmd!(vkCmdDrawIndexed, fp_v1_0, cmd_draw_indexed, (indices:u32, instances:u32, first_index:u32, vertex_offset:i32, first_instance:u32),
    json!({"indices":indices,"instances":instances,"first_index":first_index,"vertex_offset":vertex_offset,"first_instance":first_instance}));
cmd!(vkCmdDrawIndirect, fp_v1_0, cmd_draw_indirect, (buffer:vk::Buffer, offset:u64, count:u32, stride:u32),
    json!({"buffer":buffer.as_raw(),"offset":offset,"count":count,"stride":stride}));
cmd!(vkCmdDrawIndexedIndirect, fp_v1_0, cmd_draw_indexed_indirect, (buffer:vk::Buffer, offset:u64, count:u32, stride:u32),
    json!({"buffer":buffer.as_raw(),"offset":offset,"count":count,"stride":stride}));

unsafe extern "system" fn vkCmdDrawMeshTasksIndirectEXT(
    command: vk::CommandBuffer,
    buffer: vk::Buffer,
    offset: vk::DeviceSize,
    draw_count: u32,
    stride: u32,
) {
    let Some(device) = command_dispatch(command) else {
        return;
    };
    let name = c"vkCmdDrawMeshTasksIndirectEXT";
    let Some(proc) = crate::next_device_proc(device.table.handle(), name) else {
        super::gap(
            command.as_raw(),
            "missing downstream vkCmdDrawMeshTasksIndirectEXT",
        );
        return;
    };
    // Keep the coverage gap: the argument bytes and mesh shader effects are unobserved.
    emit(
        "vkCmdUnsupported",
        command.as_raw(),
        json!({
            "api": "vkCmdDrawMeshTasksIndirectEXT", "buffer": buffer.as_raw(),
            "offset": offset, "count": draw_count, "stride": stride,
            "gap": "indirect mesh arguments require GPU snapshot; mesh draw replay unsupported"
        }),
    );
    let draw: vk::PFN_vkCmdDrawMeshTasksIndirectEXT = std::mem::transmute(proc);
    draw(command, buffer, offset, draw_count, stride);
}
cmd!(vkCmdDrawIndirectCount, fp_v1_2, cmd_draw_indirect_count,
    (buffer:vk::Buffer, offset:u64, count_buffer:vk::Buffer, count_offset:u64, max_count:u32, stride:u32),
    json!({"buffer":buffer.as_raw(),"offset":offset,"count_buffer":count_buffer.as_raw(),"count_offset":count_offset,"max_count":max_count,"stride":stride}));
cmd!(vkCmdDrawIndexedIndirectCount, fp_v1_2, cmd_draw_indexed_indirect_count,
    (buffer:vk::Buffer, offset:u64, count_buffer:vk::Buffer, count_offset:u64, max_count:u32, stride:u32),
    json!({"buffer":buffer.as_raw(),"offset":offset,"count_buffer":count_buffer.as_raw(),"count_offset":count_offset,"max_count":max_count,"stride":stride}));
cmd!(vkCmdBindVertexBuffers, fp_v1_0, cmd_bind_vertex_buffers,
    (first:u32,count:u32,buffers:*const vk::Buffer,offsets:*const u64),
    json!({"first":first,"buffers":slice(buffers,count).iter().map(|b|b.as_raw()).collect::<Vec<_>>(),"offsets":slice(offsets,count)}));
cmd!(vkCmdBindIndexBuffer, fp_v1_0, cmd_bind_index_buffer,
    (buffer:vk::Buffer,offset:u64,index_type:vk::IndexType),json!({"buffer":buffer.as_raw(),"offset":offset,"index_type":index_type.as_raw()}));
cmd!(vkCmdSetViewport, fp_v1_0, cmd_set_viewport, (first:u32,count:u32,values:*const vk::Viewport),
    json!({"first":first,"values":slice(values,count).iter().map(|v|viewport(*v)).collect::<Vec<_>>()}));
cmd!(vkCmdSetScissor, fp_v1_0, cmd_set_scissor, (first:u32,count:u32,values:*const vk::Rect2D),
    json!({"first":first,"values":slice(values,count).iter().map(|r|rect(*r)).collect::<Vec<_>>()}));
cmd!(vkCmdSetCullMode, fp_v1_3, cmd_set_cull_mode, (value:vk::CullModeFlags),json!({"value":value.as_raw()}));
cmd!(vkCmdSetFrontFace, fp_v1_3, cmd_set_front_face, (value:vk::FrontFace),json!({"value":value.as_raw()}));
cmd!(vkCmdSetPrimitiveTopology, fp_v1_3, cmd_set_primitive_topology, (value:vk::PrimitiveTopology),json!({"value":value.as_raw()}));
cmd!(vkCmdSetDepthTestEnable, fp_v1_3, cmd_set_depth_test_enable, (value:vk::Bool32),json!({"value":value}));
cmd!(vkCmdSetDepthWriteEnable, fp_v1_3, cmd_set_depth_write_enable, (value:vk::Bool32),json!({"value":value}));
cmd!(vkCmdSetDepthCompareOp, fp_v1_3, cmd_set_depth_compare_op, (value:vk::CompareOp),json!({"value":value.as_raw()}));
cmd!(vkCmdSetDepthBiasEnable, fp_v1_3, cmd_set_depth_bias_enable, (value:vk::Bool32),json!({"value":value}));
cmd!(vkCmdSetDepthBias, fp_v1_0, cmd_set_depth_bias, (constant:f32,clamp:f32,slope:f32),json!({"constant":constant,"clamp":clamp,"slope":slope}));
cmd!(vkCmdSetLineWidth, fp_v1_0, cmd_set_line_width, (value:f32),json!({"value":value}));
cmd!(vkCmdSetBlendConstants, fp_v1_0, cmd_set_blend_constants, (values:*const [f32;4]),json!({"values":*values}));
cmd!(vkCmdSetStencilReference, fp_v1_0, cmd_set_stencil_reference, (faces:vk::StencilFaceFlags,reference:u32),json!({"faces":faces.as_raw(),"reference":reference}));
cmd!(vkCmdSetViewportWithCount, fp_v1_3, cmd_set_viewport_with_count, (count:u32,values:*const vk::Viewport),json!({"values":slice(values,count).iter().map(|v|viewport(*v)).collect::<Vec<_>>()}));
cmd!(vkCmdSetScissorWithCount, fp_v1_3, cmd_set_scissor_with_count, (count:u32,values:*const vk::Rect2D),json!({"values":slice(values,count).iter().map(|v|rect(*v)).collect::<Vec<_>>()}));
cmd!(vkCmdSetRasterizerDiscardEnable, fp_v1_3, cmd_set_rasterizer_discard_enable, (value:vk::Bool32),json!({"value":value}));
cmd!(vkCmdSetStencilTestEnable, fp_v1_3, cmd_set_stencil_test_enable, (value:vk::Bool32),json!({"value":value}));
cmd!(vkCmdSetPrimitiveRestartEnable, fp_v1_3, cmd_set_primitive_restart_enable, (value:vk::Bool32),json!({"value":value}));
macro_rules! ext_cmd {
    ($name:ident,$pfn:ident,($($arg:ident:$ty:ty),*),$payload:expr)=>{
        unsafe extern "system" fn $name(command:vk::CommandBuffer,$($arg:$ty),*) {
            let Some(d)=command_dispatch(command) else {return;};
            let name=CStr::from_bytes_with_nul_unchecked(concat!(stringify!($name),"\0").as_bytes());
            let Some(proc)=crate::next_device_proc(d.table.handle(),name) else {return;};
            let f:vk::$pfn=std::mem::transmute(proc);
            emit(stringify!($name),command.as_raw(),$payload);
            f(command,$($arg),*);
        }
    }
}
ext_cmd!(vkCmdBindShadersEXT,PFN_vkCmdBindShadersEXT,(count:u32,stages:*const vk::ShaderStageFlags,shaders:*const vk::ShaderEXT),json!({"stages":slice(stages,count).iter().map(|s|s.as_raw()).collect::<Vec<_>>(),"shaders":slice(shaders,count).iter().map(|s|s.as_raw()).collect::<Vec<_>>()}));
ext_cmd!(vkCmdSetPolygonModeEXT,PFN_vkCmdSetPolygonModeEXT,(value:vk::PolygonMode),json!({"value":value.as_raw()}));
ext_cmd!(vkCmdSetRasterizationSamplesEXT,PFN_vkCmdSetRasterizationSamplesEXT,(value:vk::SampleCountFlags),json!({"value":value.as_raw()}));
ext_cmd!(vkCmdSetSampleMaskEXT,PFN_vkCmdSetSampleMaskEXT,(samples:vk::SampleCountFlags,mask:*const u32),json!({"samples":samples.as_raw(),"mask":slice(mask,samples.as_raw().div_ceil(32))}));
ext_cmd!(vkCmdSetAlphaToCoverageEnableEXT,PFN_vkCmdSetAlphaToCoverageEnableEXT,(value:vk::Bool32),json!({"value":value}));
ext_cmd!(vkCmdSetDepthClampEnableEXT,PFN_vkCmdSetDepthClampEnableEXT,(value:vk::Bool32),json!({"value":value}));
ext_cmd!(vkCmdSetColorBlendEnableEXT,PFN_vkCmdSetColorBlendEnableEXT,(first:u32,count:u32,values:*const vk::Bool32),json!({"first":first,"values":slice(values,count)}));
ext_cmd!(vkCmdSetColorWriteMaskEXT,PFN_vkCmdSetColorWriteMaskEXT,(first:u32,count:u32,values:*const vk::ColorComponentFlags),json!({"first":first,"values":slice(values,count).iter().map(|v|v.as_raw()).collect::<Vec<_>>()}));
ext_cmd!(vkCmdSetColorBlendEquationEXT,PFN_vkCmdSetColorBlendEquationEXT,(first:u32,count:u32,values:*const vk::ColorBlendEquationEXT),json!({"first":first,"values":slice(values,count).iter().map(|v|json!([v.src_color_blend_factor.as_raw(),v.dst_color_blend_factor.as_raw(),v.color_blend_op.as_raw(),v.src_alpha_blend_factor.as_raw(),v.dst_alpha_blend_factor.as_raw(),v.alpha_blend_op.as_raw()])).collect::<Vec<_>>()}));
ext_cmd!(vkCmdSetVertexInputEXT,PFN_vkCmdSetVertexInputEXT,(binding_count:u32,bindings:*const vk::VertexInputBindingDescription2EXT,attribute_count:u32,attributes:*const vk::VertexInputAttributeDescription2EXT),json!({
    "bindings":slice(bindings,binding_count).iter().map(|v|json!([v.binding,v.stride,v.input_rate.as_raw(),v.divisor])).collect::<Vec<_>>(),
    "attributes":slice(attributes,attribute_count).iter().map(|v|json!([v.location,v.binding,v.format.as_raw(),v.offset])).collect::<Vec<_>>()}));

unsafe extern "system" fn vkCreateShadersEXT(
    device: vk::Device,
    count: u32,
    infos: *const vk::ShaderCreateInfoEXT,
    allocator: *const vk::AllocationCallbacks,
    output: *mut vk::ShaderEXT,
) -> vk::Result {
    let Some(proc) = crate::next_device_proc(device, c"vkCreateShadersEXT") else {
        return vk::Result::ERROR_EXTENSION_NOT_PRESENT;
    };
    let f: vk::PFN_vkCreateShadersEXT = std::mem::transmute(proc);
    let result = f(device, count, infos, allocator, output);
    for (i, shader) in slice(infos, count).iter().zip(slice(output, count)) {
        if *shader == vk::ShaderEXT::null() {
            continue;
        }
        pnext_gap(shader.as_raw(), i.p_next);
        if !i.p_specialization_info.is_null() {
            emit(
                "gap",
                shader.as_raw(),
                json!({"reason":"shader object specialization not serialized"}),
            );
        }
        emit(
            "vkCreateShadersEXT",
            shader.as_raw(),
            json!({"device":device.as_raw(),"flags":i.flags.as_raw(),"stage":i.stage.as_raw(),"next_stage":i.next_stage.as_raw(),
            "code_type":i.code_type.as_raw(),"code":blob(super::bytes(i.p_code,i.code_size)),"entry":super::text(i.p_name),
            "set_layouts":slice(i.p_set_layouts,i.set_layout_count).iter().map(|l|l.as_raw()).collect::<Vec<_>>(),
            "push_ranges":slice(i.p_push_constant_ranges,i.push_constant_range_count).iter().map(|r|json!({"stages":r.stage_flags.as_raw(),"offset":r.offset,"size":r.size})).collect::<Vec<_>>()}),
        );
    }
    result
}
unsafe extern "system" fn vkDestroyShaderEXT(
    device: vk::Device,
    shader: vk::ShaderEXT,
    allocator: *const vk::AllocationCallbacks,
) {
    let Some(proc) = crate::next_device_proc(device, c"vkDestroyShaderEXT") else {
        return;
    };
    let f: vk::PFN_vkDestroyShaderEXT = std::mem::transmute(proc);
    emit(
        "vkDestroyShaderEXT",
        shader.as_raw(),
        json!({"device":device.as_raw()}),
    );
    f(device, shader, allocator);
}
unsafe extern "system" fn vkCmdEndRendering(command: vk::CommandBuffer) {
    let Some(d) = command_dispatch(command) else {
        return;
    };
    (d.table.fp_v1_3().cmd_end_rendering)(command);
    let scope = scopes()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&command.as_raw());
    emit(
        "vkCmdEndRendering",
        command.as_raw(),
        json!({"scope":scope.as_ref().map(|s|s.serial)}),
    );
    if let Some(scope) = scope {
        let props = d
            .instance
            .get_physical_device_memory_properties(d.physical_device);
        for image in scope.slices {
            let result = Readback::new(&d.table, &props, image).and_then(|rb| {
                rb.record(command, image)?;
                Ok(rb)
            });
            match result {
                Ok(readback) => pending()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .entry(command.as_raw())
                    .or_default()
                    .push(Pending {
                        serial: scope.serial,
                        image,
                        readback: Arc::new(readback),
                        kind: "graphicsCheckpoint",
                    }),
                Err(e) => emit(
                    "gap",
                    command.as_raw(),
                    json!({"reason":"graphics checkpoint unavailable","error":e.to_string()}),
                ),
            }
        }
    }
}

unsafe extern "system" fn vkCmdBeginRendering(
    command: vk::CommandBuffer,
    info: *const vk::RenderingInfo,
) {
    let Some(d) = command_dispatch(command) else {
        return;
    };
    let i = &*info;
    static SERIAL: AtomicU64 = AtomicU64::new(1);
    let serial = SERIAL.fetch_add(1, Ordering::Relaxed);
    if std::env::var_os("SIGNUM_GRAPHICS").is_some_and(|v| v == "1") {
        let mut slices = Vec::new();
        for (a, aspect) in slice(i.p_color_attachments, i.color_attachment_count)
            .iter()
            .map(|a| (a, vk::ImageAspectFlags::COLOR))
            .chain(
                i.p_depth_attachment
                    .as_ref()
                    .map(|a| (a, vk::ImageAspectFlags::DEPTH)),
            )
        {
            if a.image_view == vk::ImageView::null() {
                continue;
            }
            let view = views()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&a.image_view.as_raw())
                .copied();
            if let Some((v, m)) = view.and_then(|v| image_info(v.image).map(|m| (v, m))) {
                if m.samples != vk::SampleCountFlags::TYPE_1
                    || !m.usage.contains(vk::ImageUsageFlags::TRANSFER_SRC)
                    || v.range.level_count != 1
                    || v.range.layer_count != 1
                    || i.layer_count != 1
                    || i.view_mask != 0
                    || !i.flags.is_empty()
                {
                    emit(
                        "gap",
                        command.as_raw(),
                        json!({"reason":"graphics checkpoint needs single-sample transferable one-mip one-layer non-multiview image and unsuspended rendering"}),
                    );
                    continue;
                }
                let image = ImageSlice {
                    image: vk::Image::from_raw(v.image),
                    format: m.format,
                    aspect,
                    extent: vk::Extent3D {
                        width: (m.extent.width >> v.range.base_mip_level).max(1),
                        height: (m.extent.height >> v.range.base_mip_level).max(1),
                        depth: 1,
                    },
                    mip: v.range.base_mip_level,
                    layer: v.range.base_array_layer,
                    layout: a.image_layout,
                };
                if a.load_op == vk::AttachmentLoadOp::LOAD {
                    let props = d
                        .instance
                        .get_physical_device_memory_properties(d.physical_device);
                    let result = Readback::new(&d.table, &props, image).and_then(|rb| {
                        rb.record(command, image)?;
                        Ok(rb)
                    });
                    match result {
                        Ok(readback) => pending()
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .entry(command.as_raw())
                            .or_default()
                            .push(Pending {
                                serial,
                                image,
                                readback: Arc::new(readback),
                                kind: "graphicsInput",
                            }),
                        Err(e) => emit(
                            "gap",
                            command.as_raw(),
                            json!({"reason":"graphics first-use image unavailable","error":e.to_string()}),
                        ),
                    }
                }
                slices.push(image);
            } else {
                emit(
                    "gap",
                    command.as_raw(),
                    json!({"reason":"graphics checkpoint image/view metadata missing"}),
                );
            }
        }
        scopes()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(command.as_raw(), Scope { serial, slices });
    }
    pnext_gap(command.as_raw(), i.p_next);
    for a in slice(i.p_color_attachments, i.color_attachment_count)
        .iter()
        .chain(i.p_depth_attachment.as_ref())
        .chain(i.p_stencil_attachment.as_ref())
    {
        pnext_gap(command.as_raw(), a.p_next);
    }
    emit(
        "vkCmdBeginRendering",
        command.as_raw(),
        json!({"scope":serial,"pnext":!i.p_next.is_null(),"flags":i.flags.as_raw(),"area":rect(i.render_area),
        "layers":i.layer_count,"view_mask":i.view_mask,
        "colors":slice(i.p_color_attachments,i.color_attachment_count).iter().map(|a|attachment(a)).collect::<Vec<_>>(),
        "depth":i.p_depth_attachment.as_ref().map(|a|attachment(a)),"stencil":i.p_stencil_attachment.as_ref().map(|a|attachment(a))}),
    );
    (d.table.fp_v1_3().cmd_begin_rendering)(command, info);
}

unsafe extern "system" fn vkCreateImage(
    device: vk::Device,
    info: *const vk::ImageCreateInfo,
    allocator: *const vk::AllocationCallbacks,
    output: *mut vk::Image,
) -> vk::Result {
    let Some(d) = device_dispatch(device) else {
        return vk::Result::ERROR_DEVICE_LOST;
    };
    let mut effective = *info;
    if std::env::var_os("SIGNUM_DESCRIPTOR_MANIFEST").is_some() {
        let usage = effective.usage | vk::ImageUsageFlags::TRANSFER_SRC;
        if d.instance
            .get_physical_device_image_format_properties(
                d.physical_device,
                effective.format,
                effective.image_type,
                effective.tiling,
                usage,
                effective.flags,
            )
            .is_ok()
        {
            effective.usage = usage;
        }
    }
    let result = (d.table.fp_v1_0().create_image)(device, &effective, allocator, output);
    if result == vk::Result::SUCCESS {
        let i = &*info;
        let image = (*output).as_raw();
        images().lock().unwrap_or_else(|e| e.into_inner()).insert(
            image,
            ImageInfo {
                format: i.format,
                extent: i.extent,
                usage: effective.usage,
                samples: i.samples,
                mip_levels: i.mip_levels,
                array_layers: i.array_layers,
            },
        );
        pnext_gap(image, i.p_next);
        emit(
            "vkCreateImage",
            image,
            json!({"device":device.as_raw(),"flags":i.flags.as_raw(),"image_type":i.image_type.as_raw(),"format":i.format.as_raw(),
            "extent":[i.extent.width,i.extent.height,i.extent.depth],"mip_levels":i.mip_levels,"array_layers":i.array_layers,"samples":i.samples.as_raw(),
            "tiling":i.tiling.as_raw(),"usage":i.usage.as_raw(),"effective_usage":effective.usage.as_raw(),"sharing_mode":i.sharing_mode.as_raw(),"queue_families":slice(i.p_queue_family_indices,i.queue_family_index_count),"initial_layout":i.initial_layout.as_raw()}),
        );
    }
    result
}
unsafe extern "system" fn vkDestroyImage(
    device: vk::Device,
    image: vk::Image,
    allocator: *const vk::AllocationCallbacks,
) {
    let Some(d) = device_dispatch(device) else {
        return;
    };
    emit(
        "vkDestroyImage",
        image.as_raw(),
        json!({"device":device.as_raw()}),
    );
    images()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&image.as_raw());
    (d.table.fp_v1_0().destroy_image)(device, image, allocator);
}
unsafe extern "system" fn vkCreateImageView(
    device: vk::Device,
    info: *const vk::ImageViewCreateInfo,
    allocator: *const vk::AllocationCallbacks,
    output: *mut vk::ImageView,
) -> vk::Result {
    let Some(d) = device_dispatch(device) else {
        return vk::Result::ERROR_DEVICE_LOST;
    };
    let result = (d.table.fp_v1_0().create_image_view)(device, info, allocator, output);
    if result == vk::Result::SUCCESS {
        let i = &*info;
        let view = (*output).as_raw();
        pnext_gap(view, i.p_next);
        views().lock().unwrap_or_else(|e| e.into_inner()).insert(
            view,
            ViewInfo {
                image: i.image.as_raw(),
                range: i.subresource_range,
            },
        );
        emit(
            "vkCreateImageView",
            view,
            json!({"device":device.as_raw(),"flags":i.flags.as_raw(),"image":i.image.as_raw(),"view_type":i.view_type.as_raw(),"format":i.format.as_raw(),
            "components":[i.components.r.as_raw(),i.components.g.as_raw(),i.components.b.as_raw(),i.components.a.as_raw()],"range":range(i.subresource_range)}),
        );
    }
    result
}
unsafe extern "system" fn vkDestroyImageView(
    device: vk::Device,
    view: vk::ImageView,
    allocator: *const vk::AllocationCallbacks,
) {
    let Some(d) = device_dispatch(device) else {
        return;
    };
    emit(
        "vkDestroyImageView",
        view.as_raw(),
        json!({"device":device.as_raw()}),
    );
    views()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&view.as_raw());
    (d.table.fp_v1_0().destroy_image_view)(device, view, allocator);
}
unsafe extern "system" fn vkBindImageMemory(
    device: vk::Device,
    image: vk::Image,
    memory: vk::DeviceMemory,
    offset: u64,
) -> vk::Result {
    let Some(d) = device_dispatch(device) else {
        return vk::Result::ERROR_DEVICE_LOST;
    };
    let result = (d.table.fp_v1_0().bind_image_memory)(device, image, memory, offset);
    emit(
        "vkBindImageMemory",
        image.as_raw(),
        json!({"memory":memory.as_raw(),"offset":offset,"result":result.as_raw()}),
    );
    result
}

fn stencil(s: vk::StencilOpState) -> Value {
    json!({"fail":s.fail_op.as_raw(),"pass":s.pass_op.as_raw(),"depth_fail":s.depth_fail_op.as_raw(),"compare":s.compare_op.as_raw(),"compare_mask":s.compare_mask,"write_mask":s.write_mask,"reference":s.reference})
}
unsafe fn pipeline(object: u64, i: &vk::GraphicsPipelineCreateInfo) -> Value {
    let mut rendering = Value::Null;
    let mut p = i.p_next.cast::<vk::BaseInStructure>();
    while let Some(base) = p.as_ref() {
        if base.s_type == vk::StructureType::PIPELINE_RENDERING_CREATE_INFO {
            let r = &*p.cast::<vk::PipelineRenderingCreateInfo>();
            rendering = json!({"view_mask":r.view_mask,"colors":slice(r.p_color_attachment_formats,r.color_attachment_count).iter().map(|f|f.as_raw()).collect::<Vec<_>>(),"depth":r.depth_attachment_format.as_raw(),"stencil":r.stencil_attachment_format.as_raw()});
        } else {
            emit(
                "gap",
                object,
                json!({"reason":"unsupported graphics pipeline pNext","s_type":base.s_type.as_raw()}),
            );
        }
        p = base.p_next;
    }
    let stages=slice(i.p_stages,i.stage_count).iter().map(|s| {
        pnext_gap(object,s.p_next);
        let specialization=s.p_specialization_info.as_ref().map(|v|json!({
            "entries":slice(v.p_map_entries,v.map_entry_count).iter().map(|e|json!({"id":e.constant_id,"offset":e.offset,"size":e.size})).collect::<Vec<_>>(),
            "data":blob(super::bytes(v.p_data,v.data_size))}));
        json!({"flags":s.flags.as_raw(),"stage":s.stage.as_raw(),"module":s.module.as_raw(),"entry":super::text(s.p_name),"specialization":specialization})
    }).collect::<Vec<_>>();
    let vertex=i.p_vertex_input_state.as_ref().map(|v| {pnext_gap(object,v.p_next);json!({"flags":v.flags.as_raw(),
        "bindings":slice(v.p_vertex_binding_descriptions,v.vertex_binding_description_count).iter().map(|b|json!([b.binding,b.stride,b.input_rate.as_raw()])).collect::<Vec<_>>(),
        "attributes":slice(v.p_vertex_attribute_descriptions,v.vertex_attribute_description_count).iter().map(|a|json!([a.location,a.binding,a.format.as_raw(),a.offset])).collect::<Vec<_>>()})});
    let assembly=i.p_input_assembly_state.as_ref().map(|v|{pnext_gap(object,v.p_next);json!({"flags":v.flags.as_raw(),"topology":v.topology.as_raw(),"restart":v.primitive_restart_enable})});
    let tessellation = i.p_tessellation_state.as_ref().map(|v| {
        pnext_gap(object, v.p_next);
        json!({"flags":v.flags.as_raw(),"patch_points":v.patch_control_points})
    });
    let viewports=i.p_viewport_state.as_ref().map(|v|{pnext_gap(object,v.p_next);json!({"flags":v.flags.as_raw(),"viewport_count":v.viewport_count,"scissor_count":v.scissor_count,
        "viewports":slice(v.p_viewports,v.viewport_count).iter().map(|v|viewport(*v)).collect::<Vec<_>>(),"scissors":slice(v.p_scissors,v.scissor_count).iter().map(|v|rect(*v)).collect::<Vec<_>>()})});
    let raster=i.p_rasterization_state.as_ref().map(|v|{pnext_gap(object,v.p_next);json!({"flags":v.flags.as_raw(),"depth_clamp":v.depth_clamp_enable,"discard":v.rasterizer_discard_enable,"polygon_mode":v.polygon_mode.as_raw(),
        "cull":v.cull_mode.as_raw(),"front":v.front_face.as_raw(),"depth_bias":v.depth_bias_enable,"depth_bias_constant":v.depth_bias_constant_factor,"depth_bias_clamp":v.depth_bias_clamp,"depth_bias_slope":v.depth_bias_slope_factor,"line_width":v.line_width})});
    let multisample=i.p_multisample_state.as_ref().map(|v|{pnext_gap(object,v.p_next);json!({"flags":v.flags.as_raw(),"samples":v.rasterization_samples.as_raw(),"sample_shading":v.sample_shading_enable,
        "min_sample_shading":v.min_sample_shading,"sample_mask":slice(v.p_sample_mask,v.rasterization_samples.as_raw().div_ceil(32)),"alpha_to_coverage":v.alpha_to_coverage_enable,"alpha_to_one":v.alpha_to_one_enable})});
    let depth=i.p_depth_stencil_state.as_ref().map(|v|{pnext_gap(object,v.p_next);json!({"flags":v.flags.as_raw(),"test":v.depth_test_enable,"write":v.depth_write_enable,"compare":v.depth_compare_op.as_raw(),"bounds_test":v.depth_bounds_test_enable,
        "stencil_test":v.stencil_test_enable,"front":stencil(v.front),"back":stencil(v.back),"min_bounds":v.min_depth_bounds,"max_bounds":v.max_depth_bounds})});
    let blend=i.p_color_blend_state.as_ref().map(|v|{pnext_gap(object,v.p_next);json!({"flags":v.flags.as_raw(),"logic_enable":v.logic_op_enable,"logic_op":v.logic_op.as_raw(),"constants":v.blend_constants,
        "attachments":slice(v.p_attachments,v.attachment_count).iter().map(|a|json!({"enable":a.blend_enable,"src_color":a.src_color_blend_factor.as_raw(),"dst_color":a.dst_color_blend_factor.as_raw(),"color_op":a.color_blend_op.as_raw(),"src_alpha":a.src_alpha_blend_factor.as_raw(),"dst_alpha":a.dst_alpha_blend_factor.as_raw(),"alpha_op":a.alpha_blend_op.as_raw(),"mask":a.color_write_mask.as_raw()})).collect::<Vec<_>>()})});
    let dynamic = i.p_dynamic_state.as_ref().map(|v| {
        pnext_gap(object, v.p_next);
        json!(slice(v.p_dynamic_states, v.dynamic_state_count)
            .iter()
            .map(|s| s.as_raw())
            .collect::<Vec<_>>())
    });
    json!({"flags":i.flags.as_raw(),"stages":stages,"vertex":vertex,"assembly":assembly,"tessellation":tessellation,"viewports":viewports,"raster":raster,"multisample":multisample,"depth":depth,"blend":blend,"dynamic":dynamic,
        "layout":i.layout.as_raw(),"render_pass":i.render_pass.as_raw(),"subpass":i.subpass,"base_pipeline":i.base_pipeline_handle.as_raw(),"base_index":i.base_pipeline_index,"rendering":rendering})
}
unsafe extern "system" fn vkCreateGraphicsPipelines(
    device: vk::Device,
    cache: vk::PipelineCache,
    count: u32,
    infos: *const vk::GraphicsPipelineCreateInfo,
    allocator: *const vk::AllocationCallbacks,
    output: *mut vk::Pipeline,
) -> vk::Result {
    let Some(d) = device_dispatch(device) else {
        return vk::Result::ERROR_DEVICE_LOST;
    };
    let result = (d.table.fp_v1_0().create_graphics_pipelines)(
        device, cache, count, infos, allocator, output,
    );
    // Partial success is valid: every non-null result is still a created pipeline.
    for (info, handle) in slice(infos, count).iter().zip(slice(output, count)) {
        if *handle != vk::Pipeline::null() {
            let mut payload = pipeline(handle.as_raw(), info);
            payload["device"] = json!(device.as_raw());
            payload["result"] = json!(result.as_raw());
            emit("vkCreateGraphicsPipelines", handle.as_raw(), payload);
        }
    }
    result
}

pub(super) fn resolve(name: &CStr) -> vk::PFN_vkVoidFunction {
    macro_rules! routes {($($name:ident),* $(,)?) => {match name.to_bytes() {
        $(s if s==stringify!($name).as_bytes()=>Some(unsafe {std::mem::transmute::<*const (),unsafe extern "system" fn()>($name as *const ())}),)*
        _=>None,
    }}}
    routes!(
        vkCreateImage,
        vkDestroyImage,
        vkCreateImageView,
        vkDestroyImageView,
        vkBindImageMemory,
        vkCreateGraphicsPipelines,
        vkCmdBeginRendering,
        vkCmdEndRendering,
        vkCmdDraw,
        vkCmdDrawIndexed,
        vkCmdDrawIndirect,
        vkCmdDrawIndexedIndirect,
        vkCmdDrawMeshTasksIndirectEXT,
        vkCmdDrawIndirectCount,
        vkCmdDrawIndexedIndirectCount,
        vkCmdBindVertexBuffers,
        vkCmdBindIndexBuffer,
        vkCmdSetViewport,
        vkCmdSetScissor,
        vkCmdSetCullMode,
        vkCmdSetFrontFace,
        vkCmdSetPrimitiveTopology,
        vkCmdSetDepthTestEnable,
        vkCmdSetDepthWriteEnable,
        vkCmdSetDepthCompareOp,
        vkCmdSetDepthBiasEnable,
        vkCmdSetDepthBias,
        vkCmdSetLineWidth,
        vkCmdSetBlendConstants,
        vkCmdSetStencilReference,
        vkCreateShadersEXT,
        vkDestroyShaderEXT,
        vkCmdBindShadersEXT,
        vkCmdSetViewportWithCount,
        vkCmdSetScissorWithCount,
        vkCmdSetRasterizerDiscardEnable,
        vkCmdSetStencilTestEnable,
        vkCmdSetPrimitiveRestartEnable,
        vkCmdSetPolygonModeEXT,
        vkCmdSetRasterizationSamplesEXT,
        vkCmdSetSampleMaskEXT,
        vkCmdSetAlphaToCoverageEnableEXT,
        vkCmdSetDepthClampEnableEXT,
        vkCmdSetColorBlendEnableEXT,
        vkCmdSetColorWriteMaskEXT,
        vkCmdSetColorBlendEquationEXT,
        vkCmdSetVertexInputEXT
    )
}
