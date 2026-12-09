use crate::plan::{number as u, Event, Plan};
use anyhow::{ensure, Context, Result};
use ash::vk;
use serde_json::{json, Value};
use occam_vk_graphics::{
    readback::{ImageSlice, Readback},
    replay::{replay_command, Gpu},
};
use occam_vk_store::Store;
use std::collections::HashMap;
fn n(v: &Value, k: &str) -> Result<u32> {
    Ok(u(v, k)?.try_into()?)
}
fn i(v: &Value, k: &str) -> Result<i32> {
    Ok(v[k]
        .as_i64()
        .with_context(|| format!("missing {k}"))?
        .try_into()?)
}
fn arr<'a>(v: &'a Value, k: &str) -> Result<&'a Vec<Value>> {
    v[k].as_array().with_context(|| format!("missing {k}"))
}
fn extent(v: &Value) -> Result<vk::Extent3D> {
    let x = v.as_array().context("extent")?;
    ensure!(x.len() == 3, "extent arity");
    Ok(vk::Extent3D {
        width: x[0].as_u64().context("width")?.try_into()?,
        height: x[1].as_u64().context("height")?.try_into()?,
        depth: x[2].as_u64().context("depth")?.try_into()?,
    })
}
#[derive(Clone, Copy)]
struct Image {
    slice: ImageSlice,
    view: vk::ImageView,
    defined: bool,
    created: u64,
}
struct Execution<'a> {
    gpu: Gpu,
    plan: &'a Plan,
    db: &'a Store,
    images: HashMap<u64, Image>,
    uploads: Vec<Readback>,
    proofs: Vec<(Readback, Option<String>)>,
}
impl Drop for Execution<'_> {
    fn drop(&mut self) {
        unsafe {
            let _ = self.gpu.device.device_wait_idle();
            self.uploads.clear();
            self.proofs.clear();
        }
    }
}
impl Execution<'_> {
    fn event(&self, kind: &str, object: u64, before: u64) -> Result<&Event> {
        let e = self
            .plan
            .events
            .values()
            .rev()
            .find(|e| e.sequence < before && e.kind == kind && e.object == object)
            .with_context(|| format!("missing {kind} for {object}"))?;
        ensure!(
            !self
                .plan
                .events
                .range(e.sequence..before)
                .any(|(_, x)| x.object == object
                    && (x.kind == "gap" || x.kind.starts_with("vkDestroy"))),
            "resource destroyed or capture gap"
        );
        Ok(e)
    }
    unsafe fn image(
        &mut self,
        id: u64,
        before: u64,
        aspect: vk::ImageAspectFlags,
    ) -> Result<Image> {
        if let Some(im) = self.images.get(&id) {
            ensure!(
                im.slice.aspect == aspect,
                "image used with unsupported different aspect"
            );
            if id != u(&self.plan.capture, "dst")? {
                ensure!(
                    self.event("vkCreateImage", id, before)?.sequence == im.created,
                    "image handle reuse unsupported in one frame"
                );
            }
            return Ok(*im);
        }
        let created = if id == u(&self.plan.capture, "dst")? {
            0
        } else {
            self.event("vkCreateImage", id, before)?.sequence
        };
        let (format, size) = if id == u(&self.plan.capture, "dst")? {
            (
                vk::Format::from_raw(i(&self.plan.capture, "dst_format")?),
                extent(&self.plan.capture["dst_extent"])?,
            )
        } else {
            let binding = &self.event("vkBindImageMemory", id, before)?.data;
            ensure!(
                binding["result"].as_i64() == Some(0),
                "image binding unsuccessful"
            );
            let memory = u(binding, "memory")?;
            for &other in self
                .images
                .keys()
                .filter(|other| **other != u(&self.plan.capture, "dst").unwrap_or(0))
            {
                ensure!(
                    u(
                        &self.event("vkBindImageMemory", other, before)?.data,
                        "memory"
                    )? != memory,
                    "shared image allocation/alias closure unsupported"
                );
            }
            let v = &self.event("vkCreateImage", id, before)?.data;
            ensure!(
                n(v, "image_type")? == vk::ImageType::TYPE_2D.as_raw() as u32
                    && n(v, "tiling")? == vk::ImageTiling::OPTIMAL.as_raw() as u32
                    && n(v, "sharing_mode")? == vk::SharingMode::EXCLUSIVE.as_raw() as u32,
                "unsupported image type/tiling/sharing"
            );
            ensure!(
                n(v, "samples")? == 1
                    && n(v, "mip_levels")? == 1
                    && n(v, "array_layers")? == 1
                    && n(v, "flags")? & !vk::ImageCreateFlags::MUTABLE_FORMAT.as_raw() == 0,
                "unsupported image sample/mip/layer/flags"
            );
            (vk::Format::from_raw(i(v, "format")?), extent(&v["extent"])?)
        };
        let (image, view) = self.gpu.image(format, size, aspect)?;
        let im = Image {
            slice: ImageSlice {
                image,
                format,
                extent: size,
                aspect,
                mip: 0,
                layer: 0,
                layout: vk::ImageLayout::UNDEFINED,
            },
            view,
            defined: false,
            created,
        };
        im.slice.byte_len()?;
        self.images.insert(id, im);
        Ok(im)
    }
    unsafe fn transition(
        &mut self,
        cmd: vk::CommandBuffer,
        id: u64,
        layout: vk::ImageLayout,
    ) -> Result<()> {
        let im = self
            .images
            .get_mut(&id)
            .context("unknown transition image")?;
        // Offscreen images have no presentation engine; GENERAL substitutes PRESENT.
        let layout = if layout == vk::ImageLayout::PRESENT_SRC_KHR {
            vk::ImageLayout::GENERAL
        } else {
            layout
        };
        ensure!(
            layout != vk::ImageLayout::UNDEFINED && layout != vk::ImageLayout::PREINITIALIZED,
            "invalid target layout"
        );
        let b = vk::ImageMemoryBarrier::default()
            .image(im.slice.image)
            .old_layout(im.slice.layout)
            .new_layout(layout)
            .src_access_mask(if im.slice.layout == vk::ImageLayout::UNDEFINED {
                vk::AccessFlags::empty()
            } else {
                vk::AccessFlags::MEMORY_READ | vk::AccessFlags::MEMORY_WRITE
            })
            .dst_access_mask(vk::AccessFlags::MEMORY_READ | vk::AccessFlags::MEMORY_WRITE)
            .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
            .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
            .subresource_range(
                vk::ImageSubresourceRange::default()
                    .aspect_mask(im.slice.aspect)
                    .level_count(1)
                    .layer_count(1),
            );
        self.gpu.device.cmd_pipeline_barrier(
            cmd,
            vk::PipelineStageFlags::ALL_COMMANDS,
            vk::PipelineStageFlags::ALL_COMMANDS,
            vk::DependencyFlags::empty(),
            &[],
            &[],
            &[b],
        );
        im.slice.layout = layout;
        Ok(())
    }
    unsafe fn upload(&mut self, cmd: vk::CommandBuffer, id: u64, bytes: &[u8]) -> Result<()> {
        let im = self.images.get_mut(&id).context("upload target missing")?;
        let old_layout = im.slice.layout;
        let staging = Readback::new(&self.gpu.device, &self.gpu.props, im.slice)?;
        im.slice.layout = vk::ImageLayout::GENERAL;
        staging.record_upload(cmd, im.slice, old_layout, bytes)?;
        im.defined = true;
        self.uploads.push(staging);
        Ok(())
    }
    unsafe fn begin(&mut self, cmd: vk::CommandBuffer, e: &Event, submit: u64) -> Result<Vec<u64>> {
        let v = &e.data;
        ensure!(
            v["pnext"] == false
                && n(v, "flags")? == 0
                && n(v, "layers")? == 1
                && n(v, "view_mask")? == 0
                && v["stencil"].is_null(),
            "unsupported rendering flags/layers/stencil"
        );
        let area = arr(v, "area")?;
        ensure!(
            area.len() == 4 && area[0] == 0 && area[1] == 0,
            "partial render area unsupported"
        );
        let mut colors = Vec::new();
        let mut depth = None;
        let mut ids = Vec::new();
        for (a, aspect) in arr(v, "colors")?
            .iter()
            .map(|a| (a, vk::ImageAspectFlags::COLOR))
            .chain((!v["depth"].is_null()).then_some((&v["depth"], vk::ImageAspectFlags::DEPTH)))
        {
            ensure!(
                n(a, "resolve_mode")? == 0 && u(a, "resolve_view")? == 0 && a["pnext"] == false,
                "unsupported rendering attachment"
            );
            ensure!(
                n(a, "store_op")? == vk::AttachmentStoreOp::STORE.as_raw() as u32,
                "non-STORE contents unsupported"
            );
            let view = self
                .event("vkCreateImageView", u(a, "view")?, e.sequence)?
                .data
                .clone();
            let id = u(&view, "image")?;
            ensure!(
                n(&view, "view_type")? == vk::ImageViewType::TYPE_2D.as_raw() as u32
                    && n(&view, "flags")? == 0
                    && view["components"] == json!([0, 0, 0, 0])
                    && n(&view["range"], "aspect")? == aspect.as_raw(),
                "unsupported image view type/flags/components/aspect"
            );
            ensure!(
                n(&view["range"], "base_mip")? == 0
                    && n(&view["range"], "base_layer")? == 0
                    && n(&view["range"], "levels")? == 1
                    && n(&view["range"], "layers")? == 1,
                "unsupported view subresource"
            );
            let im = self.image(id, e.sequence, aspect)?;
            ensure!(
                i(&view, "format")? == im.slice.format.as_raw(),
                "view reinterpretation unsupported"
            );
            ensure!(
                area[2].as_u64() == Some(im.slice.extent.width as u64)
                    && area[3].as_u64() == Some(im.slice.extent.height as u64),
                "partial render extent"
            );
            let load = vk::AttachmentLoadOp::from_raw(i(a, "load_op")?);
            if load == vk::AttachmentLoadOp::LOAD && !im.defined {
                let inputs: Vec<_> = self
                    .plan
                    .events
                    .values()
                    .filter(|x| {
                        x.kind == "graphicsInput"
                            && x.data["submit"].as_u64() == Some(submit)
                            && x.object == e.object
                            && x.data["scope"] == v["scope"]
                            && x.data["image"].as_u64() == Some(id)
                    })
                    .collect();
                ensure!(
                    inputs.len() == 1,
                    "missing or ambiguous original LOAD first-use snapshot"
                );
                let input = &inputs[0].data;
                ensure!(
                    input["format"].as_i64() == Some(im.slice.format.as_raw() as i64)
                        && input["aspect"].as_u64() == Some(aspect.as_raw() as u64)
                        && extent(&input["extent"])? == im.slice.extent
                        && u(input, "mip")? == 0
                        && u(input, "layer")? == 0,
                    "input format mismatch"
                );
                let bytes = self.db.get_blob(
                    input["bytes"]
                        .as_str()
                        .context("missing original input blob")?,
                )?;
                self.upload(cmd, id, &bytes)?;
            } else {
                ensure!(
                    load == vk::AttachmentLoadOp::CLEAR || load == vk::AttachmentLoadOp::LOAD,
                    "DONT_CARE requires defined-region analysis"
                );
            }
            let layout = vk::ImageLayout::from_raw(i(a, "layout")?);
            self.transition(cmd, id, layout)?;
            let bits = arr(a, "clear_bits")?
                .iter()
                .map(|b| Ok(b.as_u64().context("clear bits")?.try_into()?))
                .collect::<Result<Vec<u32>>>()?;
            let bits: [u32; 4] = bits
                .try_into()
                .map_err(|_| anyhow::anyhow!("clear bits length"))?;
            let attachment = vk::RenderingAttachmentInfo::default()
                .image_view(im.view)
                .image_layout(layout)
                .load_op(load)
                .store_op(vk::AttachmentStoreOp::STORE)
                .clear_value(vk::ClearValue {
                    color: vk::ClearColorValue { uint32: bits },
                });
            if aspect == vk::ImageAspectFlags::COLOR {
                colors.push(attachment)
            } else {
                depth = Some(attachment)
            }
            ids.push(id);
        }
        let mut info = vk::RenderingInfo::default()
            .render_area(vk::Rect2D {
                offset: vk::Offset2D::default(),
                extent: vk::Extent2D {
                    width: area[2].as_u64().context("width")?.try_into()?,
                    height: area[3].as_u64().context("height")?.try_into()?,
                },
            })
            .layer_count(1)
            .color_attachments(&colors);
        if let Some(ref a) = depth {
            info = info.depth_attachment(a)
        }
        self.gpu.device.cmd_begin_rendering(cmd, &info);
        Ok(ids)
    }
}

pub unsafe fn run(db: &Store, plan: &Plan, compare_checkpoints: bool) -> Result<Vec<u8>> {
    let mut x = Execution {
        gpu: Gpu::new()?,
        db,
        plan,
        images: HashMap::new(),
        uploads: Vec::new(),
        proofs: Vec::new(),
    };
    for execution in &plan.commands {
        let submit = &plan.events[&execution.submit];
        let device = u(&submit.data, "device")?;
        let original = x.event("vkCreateDevice", device, execution.submit)?;
        x.gpu.validate_capture_device(&original.data)?;
    }
    let mut native = Vec::new();
    let mut draw_count = 0;
    let mut blit_count = 0;
    for execution in &plan.commands {
        let commands = &execution.events;
        let cmd = x.gpu.device.allocate_command_buffers(
            &vk::CommandBufferAllocateInfo::default()
                .command_pool(x.gpu.pool)
                .level(vk::CommandBufferLevel::PRIMARY)
                .command_buffer_count(1),
        )?[0];
        native.push(cmd);
        x.gpu
            .device
            .begin_command_buffer(cmd, &vk::CommandBufferBeginInfo::default())?;
        let mut rendering = None;
        for e in commands {
            let v = &e.data;
            match e.kind.as_str() {
                "vkCmdBeginRendering" => {
                    ensure!(rendering.is_none(), "nested rendering");
                    rendering = Some((x.begin(cmd, e, execution.submit)?, e.clone()));
                }
                "vkCmdEndRendering" => {
                    let (ids, begin) = rendering.take().context("end outside rendering")?;
                    x.gpu.device.cmd_end_rendering(cmd);
                    for id in ids {
                        let image = x.images.get_mut(&id).unwrap();
                        image.defined = true;
                        if !compare_checkpoints {
                            continue;
                        }
                        let proofs: Vec<_> = plan
                            .events
                            .values()
                            .filter(|proof| {
                                proof.kind == "graphicsCheckpoint"
                                    && proof.data["submit"].as_u64() == Some(execution.submit)
                                    && proof.object == begin.object
                                    && proof.data["scope"] == begin.data["scope"]
                                    && proof.data["image"].as_u64() == Some(id)
                            })
                            .collect();
                        ensure!(
                            proofs.len() == 1,
                            "missing or ambiguous rendering output checkpoint for image {id}"
                        );
                        let proof = &proofs[0].data;
                        ensure!(
                            proof["format"].as_i64() == Some(image.slice.format.as_raw() as i64)
                                && proof["aspect"].as_u64()
                                    == Some(image.slice.aspect.as_raw() as u64)
                                && extent(&proof["extent"])? == image.slice.extent
                                && u(proof, "mip")? == 0
                                && u(proof, "layer")? == 0,
                            "checkpoint image metadata mismatch"
                        );
                        let rb = Readback::new(&x.gpu.device, &x.gpu.props, image.slice)?;
                        rb.record(cmd, image.slice)?;
                        x.proofs.push((
                            rb,
                            Some(
                                proof["bytes"]
                                    .as_str()
                                    .context("missing checkpoint blob")?
                                    .to_owned(),
                            ),
                        ));
                    }
                }
                "vkCmdPipelineBarrier" | "vkCmdPipelineBarrier2" => {
                    ensure!(rendering.is_none(), "in-rendering barrier unsupported");
                    ensure!(
                        arr(v, "buffers")?.is_empty(),
                        "buffer barriers require resource reconstruction"
                    );
                    let memory = vk::MemoryBarrier::default()
                        .src_access_mask(
                            vk::AccessFlags::MEMORY_READ | vk::AccessFlags::MEMORY_WRITE,
                        )
                        .dst_access_mask(
                            vk::AccessFlags::MEMORY_READ | vk::AccessFlags::MEMORY_WRITE,
                        );
                    x.gpu.device.cmd_pipeline_barrier(
                        cmd,
                        vk::PipelineStageFlags::ALL_COMMANDS,
                        vk::PipelineStageFlags::ALL_COMMANDS,
                        vk::DependencyFlags::empty(),
                        &[memory],
                        &[],
                        &[],
                    );
                    for b in arr(v, "images")? {
                        ensure!(
                            u(b, "src_queue")? == vk::QUEUE_FAMILY_IGNORED as u64
                                && u(b, "dst_queue")? == vk::QUEUE_FAMILY_IGNORED as u64,
                            "queue ownership transfer unsupported"
                        );
                        let r = &b["range"];
                        ensure!(
                            n(r, "base_mip")? == 0
                                && n(r, "base_layer")? == 0
                                && matches!(n(r, "mip_count")?, 1 | u32::MAX)
                                && matches!(n(r, "layer_count")?, 1 | u32::MAX),
                            "barrier subresource unsupported"
                        );
                        let id = u(b, "image")?;
                        x.image(
                            id,
                            e.sequence,
                            vk::ImageAspectFlags::from_raw(n(r, "aspect")?),
                        )?;
                        if i(b, "old_layout")? == 0 {
                            x.images.get_mut(&id).unwrap().defined = false;
                        }
                        x.transition(cmd, id, vk::ImageLayout::from_raw(i(b, "new_layout")?))?;
                    }
                }
                "vkCmdBlitImage" => {
                    ensure!(rendering.is_none(), "blit inside rendering");
                    let src = u(v, "src")?;
                    let dst = u(v, "dst")?;
                    let source = x.image(src, e.sequence, vk::ImageAspectFlags::COLOR)?;
                    let target = x.image(dst, e.sequence, vk::ImageAspectFlags::COLOR)?;
                    ensure!(
                        source.defined,
                        "blit source has no original first-use bytes or replay writer"
                    );
                    x.transition(cmd, src, vk::ImageLayout::TRANSFER_SRC_OPTIMAL)?;
                    x.transition(cmd, dst, vk::ImageLayout::TRANSFER_DST_OPTIMAL)?;
                    let mut capture = v.clone();
                    capture["src_extent"] =
                        json!([source.slice.extent.width, source.slice.extent.height, 1]);
                    capture["dst_extent"] =
                        json!([target.slice.extent.width, target.slice.extent.height, 1]);
                    occam_vk_present::record_blit(
                        &x.gpu.device,
                        cmd,
                        source.slice.image,
                        target.slice.image,
                        &capture,
                    )?;
                    x.images.get_mut(&dst).unwrap().defined = true;
                    blit_count += 1;
                }
                _ => {
                    if e.kind.starts_with("vkCmdDraw") {
                        ensure!(rendering.is_some(), "draw outside rendering");
                        draw_count += 1;
                    }
                    replay_command(&mut x.gpu, db, cmd, e.id, &e.kind, v)
                        .with_context(|| format!("frame event {} {}", e.sequence, e.kind))?;
                }
            }
        }
        ensure!(rendering.is_none(), "unterminated rendering");
        x.gpu.device.end_command_buffer(cmd)?;
    }
    ensure!(
        draw_count > 0 && blit_count > 0,
        "mixed frame requires actual draws and blits"
    );
    let target = *x
        .images
        .get(&u(&plan.capture, "dst")?)
        .context("present target never reconstructed")?;
    ensure!(target.defined, "undefined present target");
    let cmd = x.gpu.device.allocate_command_buffers(
        &vk::CommandBufferAllocateInfo::default()
            .command_pool(x.gpu.pool)
            .level(vk::CommandBufferLevel::PRIMARY)
            .command_buffer_count(1),
    )?[0];
    x.gpu
        .device
        .begin_command_buffer(cmd, &vk::CommandBufferBeginInfo::default())?;
    let rb = Readback::new(&x.gpu.device, &x.gpu.props, target.slice)?;
    rb.record(cmd, target.slice)?;
    x.gpu.device.end_command_buffer(cmd)?;
    x.proofs.push((rb, None));
    native.push(cmd);
    x.gpu.device.queue_submit(
        x.gpu.queue,
        &[vk::SubmitInfo::default().command_buffers(&native)],
        vk::Fence::null(),
    )?;
    x.gpu.device.queue_wait_idle(x.gpu.queue)?;
    x.gpu.check_validation()?;
    for (proof, key) in &x.proofs {
        let Some(key) = key else { continue };
        let actual = proof.bytes_after_completion()?;
        let expected = db.get_blob(key)?;
        ensure!(
            actual == expected,
            "persistent frame rendering checkpoint mismatch ({key})"
        );
    }
    x.proofs
        .last()
        .context("final readback missing")?
        .0
        .bytes_after_completion()
}
