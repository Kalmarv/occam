#![allow(unsafe_op_in_unsafe_fn)]
//! Native offscreen replay of captured presentation blits. No window or live handles are reused.
use anyhow::{bail, ensure, Context, Result};
use ash::vk;
use serde_json::Value;
use occam_vk_graphics::readback::{ImageSlice, Readback};
use occam_vk_store::Store;
use std::path::Path;

fn number(v: &Value, k: &str) -> Result<u64> {
    v[k].as_u64().with_context(|| format!("missing {k}"))
}
fn extent(v: &Value) -> Result<vk::Extent3D> {
    let a = v.as_array().context("extent")?;
    ensure!(a.len() == 3, "extent arity");
    Ok(vk::Extent3D {
        width: u32::try_from(a[0].as_u64().context("width")?)?,
        height: u32::try_from(a[1].as_u64().context("height")?)?,
        depth: u32::try_from(a[2].as_u64().context("depth")?)?,
    })
}
fn record(db: &Store, id: i64) -> Result<Value> {
    let (kind, p): (String, String) =
        db.db
            .query_row("SELECT kind,payload FROM events WHERE id=?", [id], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
    ensure!(kind == "present.capture", "not a present capture");
    Ok(serde_json::from_str(&p)?)
}

/// Verify a full blit-only frame. Every original successful submission between
/// presentation boundaries must belong to the captured command generation.
/// Draw/dispatch/secondary execution, overlay, gaps and unknown operations fail closed.
pub fn verify(path: &Path, id: i64) -> Result<()> {
    let db = Store::read(path)?;
    let p = record(&db, id)?;
    let start = number(&p, "frame_start")?;
    let end = number(&p, "frame_end")?;
    ensure!(
        start > 0 && end > start,
        "no preceding present boundary (first frame unsupported)"
    );
    db.require_observed_calls(end)?;
    let command = number(&p, "command")?;
    let mut stmt = db
        .db
        .prepare("SELECT kind,object,payload FROM events ORDER BY id")?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, String>(2)?,
        ))
    })?;
    let mut events = std::collections::HashMap::new();
    let mut submits = Vec::new();
    for row in rows {
        let (kind, object, text) = row?;
        let v: Value = serde_json::from_str(&text)?;
        if let Some(seq) = v["sequence"].as_u64() {
            ensure!(
                events
                    .insert(seq, (kind.clone(), object as u64, v.clone()))
                    .is_none(),
                "duplicate journal sequence (mixed capture sessions)"
            );
            if seq > start && seq <= end {
                ensure!(kind != "gap", "frame contains explicit journal gap: {v}");
                if kind == "vkQueueSubmit" || kind == "vkQueueSubmit2" {
                    submits.push(v);
                }
                ensure!(
                    kind != "vkQueueBindSparse" && kind != "unsupported_queue",
                    "sparse/external submission unsupported"
                );
            }
        }
    }
    let contiguous = |first: u64, last: u64| -> Result<()> {
        let expected = last
            .checked_sub(first)
            .and_then(|n| n.checked_add(1))
            .context("invalid journal interval")?;
        ensure!(
            events.keys().filter(|&&n| n >= first && n <= last).count() as u64 == expected,
            "journal sequence hole: event loss prevents complete coverage"
        );
        Ok(())
    };
    contiguous(start, end)?;
    ensure!(
        submits.len() == 1,
        "expected exactly one covered blit submission, found {}",
        submits.len()
    );
    let submit = &submits[0];
    ensure!(
        submit["result"].as_i64() == Some(0),
        "submission not successful"
    );
    let (_, present_queue, present) = events.get(&end).context("missing ending present event")?;
    ensure!(
        *present_queue == number(&p, "queue")?,
        "present queue mismatch"
    );
    ensure!(
        present["result"].as_i64() == Some(0)
            || present["result"].as_i64() == Some(vk::Result::SUBOPTIMAL_KHR.as_raw() as i64),
        "unsuccessful present"
    );
    ensure!(
        present["swapchains"] == serde_json::json!([number(&p, "swapchain")?])
            && present["image_indices"] == serde_json::json!([number(&p, "index")?]),
        "acquired presentation target differs"
    );
    let acquisitions: Vec<_> = events
        .iter()
        .filter(|(seq, (kind, _, v))| {
            **seq > start
                && **seq < end
                && (kind == "vkAcquireNextImageKHR" || kind == "vkAcquireNextImage2KHR")
                && (v["result"].as_i64() == Some(0)
                    || v["result"].as_i64() == Some(vk::Result::SUBOPTIMAL_KHR.as_raw() as i64))
        })
        .collect();
    ensure!(
        acquisitions.len() == 1,
        "frame must contain one successful acquisition"
    );
    let (acquire_seq, (_, acquire_sc, acquire)) = acquisitions[0];
    ensure!(
        *acquire_sc == number(&p, "swapchain")? && acquire["index"] == p["index"],
        "acquisition does not identify captured target"
    );
    ensure!(
        *acquire_seq < number(submit, "sequence")? && number(submit, "sequence")? < end,
        "acquire/submit/present order differs"
    );
    let batches = submit["batches"].as_array().context("submission batches")?;
    ensure!(
        batches.len() == 1,
        "additional submission batch not covered"
    );
    let batch = &batches[0];
    ensure!(
        batch.get("flags").is_none_or(|v| v.as_u64() == Some(0)),
        "protected/extended submission unsupported"
    );
    let wait = batch["wait"].as_array().context("submit wait")?;
    ensure!(
        wait.len() == 1
            && wait[0]["semaphore"] == acquire["semaphore"]
            && wait[0]["value"].as_u64() == Some(0),
        "submit must wait only on acquired binary semaphore"
    );
    ensure!(
        wait[0]
            .get("device_index")
            .is_none_or(|v| v.as_u64() == Some(0)),
        "external device wait unsupported"
    );
    let present_wait = present["wait_semaphores"]
        .as_array()
        .context("present wait")?;
    ensure!(
        present_wait.len() == 1,
        "external present waits unsupported"
    );
    let signal = batch["signal"].as_array().context("submit signals")?;
    ensure!(
        signal.len() == 2
            && signal
                .iter()
                .filter(|s| s["semaphore"] == present_wait[0] && s["value"].as_u64() == Some(0))
                .count()
                == 1
            && signal
                .iter()
                .filter(|s| s["value"].as_u64().is_some_and(|v| v > 0))
                .count()
                == 1,
        "expected present binary and completion timeline signals"
    );
    ensure!(
        signal
            .iter()
            .all(|s| s.get("device_index").is_none_or(|v| v.as_u64() == Some(0))),
        "external device signal unsupported"
    );
    // Resolve actual generation event references, never a caller-supplied completeness flag.
    let mut refs = Vec::new();
    fn collect(v: &Value, out: &mut Vec<Value>) {
        match v {
            Value::Object(m) => {
                if m.contains_key("command_buffer") && m.contains_key("events") {
                    out.push(v.clone());
                } else {
                    for x in m.values() {
                        collect(x, out);
                    }
                }
            }
            Value::Array(a) => {
                for x in a {
                    collect(x, out)
                }
            }
            _ => {}
        }
    }
    collect(submit, &mut refs);
    ensure!(refs.len() == 1, "uncovered submission command buffers");
    ensure!(
        number(&refs[0], "command_buffer")? == command,
        "different submitted command"
    );
    ensure!(
        events
            .get(&start)
            .is_some_and(|(k, _, _)| k == "vkQueuePresentKHR"),
        "invalid initial present boundary"
    );
    ensure!(
        events
            .get(&end)
            .is_some_and(|(k, _, _)| k == "vkQueuePresentKHR"),
        "invalid final present boundary"
    );
    ensure!(
        events
            .iter()
            .filter(|(seq, (k, _, _))| **seq > start && **seq <= end && k == "vkQueuePresentKHR")
            .count()
            == 1,
        "intervening presentation boundary"
    );
    let mut blits = 0;
    let generation = number(&refs[0], "generation")?;
    let mut prior = 0;
    for seq in refs[0]["events"]
        .as_array()
        .context("missing submitted event list")?
    {
        let (kind, object, v) = events
            .get(&seq.as_u64().context("event sequence")?)
            .context("missing submitted event")?;
        ensure!(*object == command, "command identity mismatch");
        ensure!(
            number(v, "generation")? == generation,
            "submitted command generation mismatch"
        );
        let seq = seq.as_u64().context("event sequence")?;
        ensure!(
            seq > prior && seq < number(submit, "sequence")?,
            "submitted command ordering invalid"
        );
        prior = seq;
        match kind.as_str() {
            "vkCmdBlitImage" => {
                blits += 1;
                ensure!(
                    v["src"].as_u64() == p["src"].as_u64()
                        && v["dst"].as_u64() == p["dst"].as_u64()
                        && v["filter"] == p["filter"]
                        && v["regions"] == p["regions"]
                        && v["src_layout"] == p["src_layout"]
                        && v["dst_layout"] == p["dst_layout"],
                    "different blit"
                );
            }
            "vkCmdPipelineBarrier" | "vkCmdPipelineBarrier2" => {
                ensure!(
                    v["buffers"].as_array().is_some_and(|a| a.is_empty()),
                    "uncovered buffer synchronization"
                );
                for image in v["images"].as_array().context("missing barrier images")? {
                    ensure!(
                        image["image"] == p["src"] || image["image"] == p["dst"],
                        "barrier references unrelated image"
                    );
                    ensure!(
                        number(image, "src_queue")? == vk::QUEUE_FAMILY_IGNORED as u64
                            && number(image, "dst_queue")? == vk::QUEUE_FAMILY_IGNORED as u64,
                        "external/ownership image transition unsupported"
                    );
                    ensure!(
                        image["range"]
                            == serde_json::json!({"aspect":1,"base_mip":0,"mip_count":1,"base_layer":0,"layer_count":1}),
                        "barrier range outside captured image slice"
                    );
                }
            }
            _ => bail!("uncovered submitted operation {kind}"),
        }
    }
    let submit_seq = number(submit, "sequence")?;
    let begin_seq = events
        .iter()
        .filter(|(seq, (kind, object, v))| {
            **seq < submit_seq
                && kind == "vkBeginCommandBuffer"
                && *object == command
                && v["generation"].as_u64() == Some(generation)
                && v["result"].as_i64() == Some(0)
        })
        .map(|(&seq, _)| seq)
        .max()
        .context("missing successful begin for submitted generation")?;
    contiguous(begin_seq, submit_seq)?;
    ensure!(
        events.iter().any(|(&seq, (kind, object, v))| seq > prior
            && seq < submit_seq
            && kind == "vkEndCommandBuffer"
            && *object == command
            && v["result"].as_i64() == Some(0)),
        "missing successful command end before submit"
    );
    ensure!(
        !events
            .iter()
            .any(|(&seq, (kind, object, _))| seq >= begin_seq
                && seq <= submit_seq
                && kind == "gap"
                && *object == command),
        "submitted generation contains an explicit recording gap"
    );
    ensure!(blits == 1, "expected one covered blit");
    replay(&db, &p)
}
/// Verify only the recorded blit against its real target checkpoint. This is not
/// a full-frame verdict; callers must label it as an operation-level check.
pub fn verify_blit(path: &Path, id: i64) -> Result<()> {
    let db = Store::read(path)?;
    replay(&db, &record(&db, id)?)
}

struct Gpu {
    _entry: ash::Entry,
    instance: ash::Instance,
    device: ash::Device,
    pool: vk::CommandPool,
    memory: vk::PhysicalDeviceMemoryProperties,
    physical: vk::PhysicalDevice,
    queue: vk::Queue,
    images: Vec<(vk::Image, vk::DeviceMemory)>,
    buffers: Vec<(vk::Buffer, vk::DeviceMemory)>,
}
impl Drop for Gpu {
    fn drop(&mut self) {
        unsafe {
            let _ = self.device.device_wait_idle();
            for (i, m) in self.images.drain(..) {
                self.device.destroy_image(i, None);
                self.device.free_memory(m, None);
            }
            for (b, m) in self.buffers.drain(..) {
                self.device.destroy_buffer(b, None);
                self.device.free_memory(m, None);
            }
            self.device.destroy_command_pool(self.pool, None);
            self.device.destroy_device(None);
            self.instance.destroy_instance(None);
        }
    }
}
impl Gpu {
    unsafe fn new() -> Result<Self> {
        let entry = ash::Entry::load()?;
        let instance = entry.create_instance(
            &vk::InstanceCreateInfo::default()
                .application_info(&vk::ApplicationInfo::default().api_version(vk::API_VERSION_1_1)),
            None,
        )?;
        let selected = instance
            .enumerate_physical_devices()?
            .into_iter()
            .find_map(|p| {
                instance
                    .get_physical_device_queue_family_properties(p)
                    .iter()
                    .position(|q| q.queue_flags.contains(vk::QueueFlags::GRAPHICS))
                    .map(|q| (p, q as u32))
            });
        let Some((physical, family)) = selected else {
            instance.destroy_instance(None);
            bail!("no Vulkan graphics queue")
        };
        let priorities = [1.];
        let queues = [vk::DeviceQueueCreateInfo::default()
            .queue_family_index(family)
            .queue_priorities(&priorities)];
        let device = match instance.create_device(
            physical,
            &vk::DeviceCreateInfo::default().queue_create_infos(&queues),
            None,
        ) {
            Ok(d) => d,
            Err(e) => {
                instance.destroy_instance(None);
                return Err(e.into());
            }
        };
        let pool = match device.create_command_pool(
            &vk::CommandPoolCreateInfo::default().queue_family_index(family),
            None,
        ) {
            Ok(p) => p,
            Err(e) => {
                device.destroy_device(None);
                instance.destroy_instance(None);
                return Err(e.into());
            }
        };
        let properties = instance.get_physical_device_properties(physical);
        occam_vk_store::report_replay_device(
            properties.device_name_as_c_str()?,
            properties.vendor_id,
            properties.device_id,
            properties.driver_version,
            properties.api_version,
        );
        let memory = instance.get_physical_device_memory_properties(physical);
        let queue = device.get_device_queue(family, 0);
        Ok(Self {
            _entry: entry,
            instance,
            device,
            pool,
            memory,
            physical,
            queue,
            images: vec![],
            buffers: vec![],
        })
    }
    fn memory_type(&self, bits: u32, flags: vk::MemoryPropertyFlags) -> Result<u32> {
        (0..self.memory.memory_type_count)
            .find(|&i| {
                bits & (1 << i) != 0
                    && self.memory.memory_types[i as usize]
                        .property_flags
                        .contains(flags)
            })
            .context("no suitable memory type")
    }
    unsafe fn image(&mut self, format: vk::Format, extent: vk::Extent3D) -> Result<vk::Image> {
        let i = self.device.create_image(
            &vk::ImageCreateInfo::default()
                .image_type(vk::ImageType::TYPE_2D)
                .format(format)
                .extent(extent)
                .mip_levels(1)
                .array_layers(1)
                .samples(vk::SampleCountFlags::TYPE_1)
                .tiling(vk::ImageTiling::OPTIMAL)
                .usage(vk::ImageUsageFlags::TRANSFER_SRC | vk::ImageUsageFlags::TRANSFER_DST),
            None,
        )?;
        let req = self.device.get_image_memory_requirements(i);
        self.images.push((i, vk::DeviceMemory::null()));
        let m = self.device.allocate_memory(
            &vk::MemoryAllocateInfo::default()
                .allocation_size(req.size)
                .memory_type_index(
                    self.memory_type(req.memory_type_bits, vk::MemoryPropertyFlags::empty())?,
                ),
            None,
        )?;
        self.images.last_mut().unwrap().1 = m;
        self.device.bind_image_memory(i, m, 0)?;
        Ok(i)
    }
    unsafe fn upload(&mut self, bytes: &[u8]) -> Result<vk::Buffer> {
        let b = self.device.create_buffer(
            &vk::BufferCreateInfo::default()
                .size(bytes.len() as u64)
                .usage(vk::BufferUsageFlags::TRANSFER_SRC),
            None,
        )?;
        self.buffers.push((b, vk::DeviceMemory::null()));
        let req = self.device.get_buffer_memory_requirements(b);
        let m = self.device.allocate_memory(
            &vk::MemoryAllocateInfo::default()
                .allocation_size(req.size)
                .memory_type_index(self.memory_type(
                    req.memory_type_bits,
                    vk::MemoryPropertyFlags::HOST_VISIBLE | vk::MemoryPropertyFlags::HOST_COHERENT,
                )?),
            None,
        )?;
        self.buffers.last_mut().unwrap().1 = m;
        self.device.bind_buffer_memory(b, m, 0)?;
        let ptr = self
            .device
            .map_memory(m, 0, bytes.len() as u64, vk::MemoryMapFlags::empty())?;
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr.cast(), bytes.len());
        self.device.unmap_memory(m);
        Ok(b)
    }
}
unsafe fn barrier(
    d: &ash::Device,
    c: vk::CommandBuffer,
    i: vk::Image,
    old: vk::ImageLayout,
    new: vk::ImageLayout,
) {
    let b = vk::ImageMemoryBarrier::default()
        .image(i)
        .old_layout(old)
        .new_layout(new)
        .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
        .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
        .src_access_mask(if old == vk::ImageLayout::UNDEFINED {
            vk::AccessFlags::empty()
        } else {
            vk::AccessFlags::MEMORY_WRITE
        })
        .dst_access_mask(vk::AccessFlags::TRANSFER_READ | vk::AccessFlags::TRANSFER_WRITE)
        .subresource_range(
            vk::ImageSubresourceRange::default()
                .aspect_mask(vk::ImageAspectFlags::COLOR)
                .level_count(1)
                .layer_count(1),
        );
    d.cmd_pipeline_barrier(
        c,
        vk::PipelineStageFlags::ALL_COMMANDS,
        vk::PipelineStageFlags::TRANSFER,
        vk::DependencyFlags::empty(),
        &[],
        &[],
        &[b],
    );
}
fn replay(db: &Store, p: &Value) -> Result<()> {
    ensure!(
        p["gaps"].as_array().context("missing gaps")?.is_empty(),
        "capture has gaps: {}",
        p["gaps"]
    );
    let sf = vk::Format::from_raw(i32::try_from(
        p["src_format"].as_i64().context("source format")?,
    )?);
    let df = vk::Format::from_raw(i32::try_from(
        p["dst_format"].as_i64().context("target format")?,
    )?);
    let se = extent(&p["src_extent"])?;
    let de = extent(&p["dst_extent"])?;
    let filter = vk::Filter::from_raw(i32::try_from(p["filter"].as_i64().context("filter")?)?);
    ensure!(
        filter == vk::Filter::LINEAR || filter == vk::Filter::NEAREST,
        "unsupported filter"
    );
    let source = db.get_blob(p["before"].as_str().context("missing first-use bytes")?)?;
    let expected = db.get_blob(p["after"].as_str().context("missing target checkpoint")?)?;
    let slice = |image, format, extent, layout| ImageSlice {
        image,
        format,
        extent,
        layout,
        aspect: vk::ImageAspectFlags::COLOR,
        mip: 0,
        layer: 0,
    };
    ensure!(
        source.len() == slice(vk::Image::null(), sf, se, vk::ImageLayout::GENERAL).byte_len()?
            && expected.len()
                == slice(vk::Image::null(), df, de, vk::ImageLayout::GENERAL).byte_len()?,
        "snapshot length mismatch"
    );
    ensure!(
        p["full_extent"].as_bool() == Some(true),
        "partial/multi-region blit needs destination initial snapshot"
    );
    let expected_region = serde_json::json!({"src_subresource":[1,0,0,1],"dst_subresource":[1,0,0,1],"src_offsets":[[0,0,0],[se.width,se.height,1]],"dst_offsets":[[0,0,0],[de.width,de.height,1]]});
    ensure!(
        p["regions"] == serde_json::json!([expected_region]),
        "recorded blit region differs from supported whole-image operation"
    );
    ensure!(
        se.width <= i32::MAX as u32
            && se.height <= i32::MAX as u32
            && de.width <= i32::MAX as u32
            && de.height <= i32::MAX as u32,
        "blit extent exceeds signed coordinate range"
    );
    unsafe {
        let mut gpu = Gpu::new()?;
        let sp = gpu
            .instance
            .get_physical_device_format_properties(gpu.physical, sf)
            .optimal_tiling_features;
        let dp = gpu
            .instance
            .get_physical_device_format_properties(gpu.physical, df)
            .optimal_tiling_features;
        ensure!(
            sp.contains(vk::FormatFeatureFlags::BLIT_SRC)
                && dp.contains(vk::FormatFeatureFlags::BLIT_DST),
            "device cannot blit recorded formats"
        );
        ensure!(
            filter != vk::Filter::LINEAR
                || sp.contains(vk::FormatFeatureFlags::SAMPLED_IMAGE_FILTER_LINEAR),
            "linear filtering unsupported"
        );
        let src = gpu.image(sf, se)?;
        let dst = gpu.image(df, de)?;
        let upload = gpu.upload(&source)?;
        let d = &gpu.device;
        let cmd = d.allocate_command_buffers(
            &vk::CommandBufferAllocateInfo::default()
                .command_pool(gpu.pool)
                .level(vk::CommandBufferLevel::PRIMARY)
                .command_buffer_count(1),
        )?[0];
        let target = slice(dst, df, de, vk::ImageLayout::TRANSFER_DST_OPTIMAL);
        let readback = Readback::new(d, &gpu.memory, target)?;
        d.begin_command_buffer(
            cmd,
            &vk::CommandBufferBeginInfo::default()
                .flags(vk::CommandBufferUsageFlags::ONE_TIME_SUBMIT),
        )?;
        barrier(
            d,
            cmd,
            src,
            vk::ImageLayout::UNDEFINED,
            vk::ImageLayout::TRANSFER_DST_OPTIMAL,
        );
        barrier(
            d,
            cmd,
            dst,
            vk::ImageLayout::UNDEFINED,
            vk::ImageLayout::TRANSFER_DST_OPTIMAL,
        );
        let layers = vk::ImageSubresourceLayers::default()
            .aspect_mask(vk::ImageAspectFlags::COLOR)
            .layer_count(1);
        d.cmd_copy_buffer_to_image(
            cmd,
            upload,
            src,
            vk::ImageLayout::TRANSFER_DST_OPTIMAL,
            &[vk::BufferImageCopy::default()
                .image_subresource(layers)
                .image_extent(se)],
        );
        barrier(
            d,
            cmd,
            src,
            vk::ImageLayout::TRANSFER_DST_OPTIMAL,
            vk::ImageLayout::TRANSFER_SRC_OPTIMAL,
        );
        record_blit(d, cmd, src, dst, p)?;
        readback.record(cmd, target)?;
        d.end_command_buffer(cmd)?;
        d.queue_submit(
            gpu.queue,
            &[vk::SubmitInfo::default().command_buffers(&[cmd])],
            vk::Fence::null(),
        )?;
        d.queue_wait_idle(gpu.queue)?;
        let got = readback.bytes_after_completion()?;
        ensure!(
            got == expected,
            "native present replay mismatch: {} differing bytes",
            got.iter().zip(&expected).filter(|(a, b)| a != b).count()
        );
    }
    Ok(())
}

/// Lower a captured whole-image blit into an existing native replay command buffer.
/// Does not upload snapshots, allocate resources, submit, or compare checkpoints.
/// # Safety
/// `source` and `target` are live single-sampled replay images matching the recorded
/// formats/extents, owned by this queue and in TRANSFER_SRC/DST_OPTIMAL respectively.
/// The caller maintains their lifetime through GPU completion and handles barriers.
pub unsafe fn record_blit(
    device: &ash::Device,
    command: vk::CommandBuffer,
    source: vk::Image,
    target: vk::Image,
    capture: &Value,
) -> Result<()> {
    let se = extent(&capture["src_extent"])?;
    let de = extent(&capture["dst_extent"])?;
    ensure!(
        se.depth == 1
            && de.depth == 1
            && se.width > 0
            && se.height > 0
            && de.width > 0
            && de.height > 0,
        "unsupported blit extent"
    );
    ensure!(
        [se.width, se.height, de.width, de.height]
            .iter()
            .all(|&n| n <= i32::MAX as u32),
        "blit coordinate overflow"
    );
    let expected = serde_json::json!([{ "src_subresource":[1,0,0,1], "dst_subresource":[1,0,0,1], "src_offsets":[[0,0,0],[se.width,se.height,1]], "dst_offsets":[[0,0,0],[de.width,de.height,1]] }]);
    ensure!(
        capture["regions"] == expected,
        "unsupported partial/layered blit region"
    );
    let filter = vk::Filter::from_raw(i32::try_from(
        capture["filter"].as_i64().context("filter")?,
    )?);
    ensure!(
        filter == vk::Filter::NEAREST || filter == vk::Filter::LINEAR,
        "unsupported blit filter"
    );
    let layers = vk::ImageSubresourceLayers::default()
        .aspect_mask(vk::ImageAspectFlags::COLOR)
        .layer_count(1);
    let offsets = |e: vk::Extent3D| {
        [
            vk::Offset3D::default(),
            vk::Offset3D {
                x: e.width as i32,
                y: e.height as i32,
                z: 1,
            },
        ]
    };
    device.cmd_blit_image(
        command,
        source,
        vk::ImageLayout::TRANSFER_SRC_OPTIMAL,
        target,
        vk::ImageLayout::TRANSFER_DST_OPTIMAL,
        &[vk::ImageBlit::default()
            .src_subresource(layers)
            .src_offsets(offsets(se))
            .dst_subresource(layers)
            .dst_offsets(offsets(de))],
        filter,
    );
    Ok(())
}
