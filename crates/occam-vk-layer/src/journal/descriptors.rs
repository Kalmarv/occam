//! Hash-bound descriptor capture for the ordinary Vulkan loader entrypoint.
//! No workload handles, addresses, descriptor tokens, or expected output are built in.
use super::compute::Staging;
use super::*;
use anyhow::{Context, Result, ensure};
use occam_vk_descriptors::{self as sg, manifest::LayerManifest};
use std::sync::Arc;

#[derive(Clone)]
struct Config {
    manifest: LayerManifest,
    hash: String,
    identity: String,
}
fn config() -> Option<&'static Config> {
    static CONFIG: OnceLock<Option<Config>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let path = std::env::var_os("OCCAM_DESCRIPTOR_MANIFEST")?;
            let result = (|| -> Result<Config> {
                let bytes = std::fs::read(path)?;
                let manifest: LayerManifest = serde_json::from_slice(&bytes)?;
                ensure!(
                    manifest.version == 1,
                    "unsupported descriptor manifest version"
                );
                ensure!(
                    !manifest.slots.is_empty() && manifest.slots.len() <= 32,
                    "invalid slot count"
                );
                ensure!(
                    manifest.writer.input_size > 0 && manifest.writer.input_size <= 1024 * 1024,
                    "invalid writer input size"
                );
                let identity = std::env::var("OCCAM_CAPTURE_ID")
                    .context("descriptor capture requires OCCAM_CAPTURE_ID")?;
                ensure!(!identity.is_empty(), "empty capture identity");
                Ok(Config {
                    manifest,
                    hash: blob(&bytes),
                    identity,
                })
            })();
            match result {
                Ok(c) => Some(c),
                Err(e) => {
                    eprintln!("Occam descriptor manifest: {e:#}");
                    None
                }
            }
        })
        .as_ref()
}
#[derive(Clone)]
struct Pipeline {
    shader: String,
    entry: String,
    layout: u64,
}
#[derive(Clone)]
struct Oracle {
    device: u64,
    ty: i32,
    hash: String,
    raw: Vec<u8>,
    source: Value,
}
#[derive(Clone)]
struct BufferMeta {
    object: u64,
    device: u64,
    size: u64,
    address: u64,
    allocation: u64,
    offset: u64,
    usage: u64,
}
#[derive(Clone)]
struct WriterState {
    shader: String,
    entry: String,
    push: Vec<u8>,
    groups: [u32; 3],
    input: Arc<Staging>,
    output_address: u64,
}
#[derive(Default)]
struct Command {
    pipeline: Option<Pipeline>,
    push: Vec<u8>,
    descriptor_buffers: Vec<u64>,
    sets: HashMap<u32, (u32, u64)>,
    writer: Option<WriterState>,
    pending: Vec<Arc<Pending>>,
    active: Option<Arc<Pending>>,
    retained: Vec<Arc<Staging>>,
}
#[derive(Default)]
struct State {
    objects: HashMap<(String, u64), Value>,
    buffers: HashMap<u64, BufferMeta>,
    pipelines: HashMap<u64, Pipeline>,
    oracles: Vec<Oracle>,
    commands: HashMap<u64, Command>,
    submissions: HashMap<u64, u64>,
}
fn state() -> std::sync::MutexGuard<'static, State> {
    static S: OnceLock<Mutex<State>> = OnceLock::new();
    S.get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}
fn num(v: &Value, k: &str) -> Result<u64> {
    v[k].as_u64()
        .with_context(|| format!("missing integer {k}"))
}
fn string(v: &Value, k: &str) -> Result<String> {
    v[k].as_str()
        .map(str::to_owned)
        .with_context(|| format!("missing string {k}"))
}
fn stored(hash: &str) -> Result<Vec<u8>> {
    super::store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .context("no Occam store")?
        .get_blob(hash)
}
fn object(s: &State, kind: &str, id: u64) -> Result<Value> {
    s.objects
        .get(&(kind.into(), id))
        .cloned()
        .with_context(|| format!("missing {kind} {id}"))
}
fn address(s: &State, device: u64, address: u64, size: u64) -> Result<(BufferMeta, u64)> {
    let found: Vec<_> = s
        .buffers
        .values()
        .filter(|b| {
            b.device == device
                && b.address != 0
                && address >= b.address
                && address
                    .checked_sub(b.address)
                    .and_then(|o| o.checked_add(size))
                    .is_some_and(|n| n <= b.size)
        })
        .collect();
    ensure!(
        found.len() == 1,
        "BDA range has missing or ambiguous buffer provenance"
    );
    let b = found[0];
    ensure!(b.allocation != 0, "unbound/sparse buffer unsupported");
    ensure!(
        b.usage & vk::BufferUsageFlags::TRANSFER_SRC.as_raw() as u64 != 0,
        "buffer lacks transfer-source usage"
    );
    Ok((b.clone(), address - b.address))
}
pub(super) fn observe(kind: &str, id: u64, p: &Value) {
    if config().is_none() {
        return;
    }
    if let Err(e) = observe_inner(kind, id, p) {
        gap(id, &format!("descriptor tracking: {e:#}"));
    }
}
fn observe_inner(kind: &str, id: u64, p: &Value) -> Result<()> {
    let mut s = state();
    match kind {
        "vkQueueSubmit" | "vkQueueSubmit2" => {
            if p["result"] == 0 {
                s.submissions.insert(id, num(p, "sequence")?);
            }
        }
        "vkCreateBuffer" => {
            s.buffers.insert(
                id,
                BufferMeta {
                    object: id,
                    device: num(p, "device")?,
                    size: num(p, "size")?,
                    address: 0,
                    allocation: 0,
                    offset: 0,
                    usage: p["effective_usage"].as_u64().unwrap_or(num(p, "usage")?),
                },
            );
        }
        "vkBindBufferMemory" if p["result"] == 0 => {
            let b = s.buffers.get_mut(&id).context("unknown bound buffer")?;
            b.allocation = num(p, "memory")?;
            b.offset = num(p, "offset")?;
        }
        "vkGetBufferDeviceAddress" => {
            if let Some(b) = s.buffers.get_mut(&num(p, "buffer")?) {
                b.address = num(p, "address")?;
            }
        }
        "vkCreateComputePipelines" => {
            ensure!(
                p["specialization"].is_null(),
                "specialized descriptor shader unsupported"
            );
            let shader = object(&s, "vkCreateShaderModule", num(p, "shader")?)?;
            s.pipelines.insert(
                id,
                Pipeline {
                    shader: string(&shader, "spirv")?,
                    entry: string(p, "entry")?,
                    layout: num(p, "layout")?,
                },
            );
        }
        "vkGetDescriptorEXT" => {
            let hash = string(p, "bytes")?;
            let raw = stored(&hash)?;
            let oracle = Oracle {
                device: id,
                ty: num(p, "type")? as i32,
                hash,
                raw,
                source: p["source"].clone(),
            };
            ensure!(
                oracle.source.get("gap").is_none(),
                "unsupported descriptor source"
            );
            if !s.oracles.iter().any(|o| {
                o.device == id
                    && o.ty == oracle.ty
                    && o.hash == oracle.hash
                    && o.source == oracle.source
            }) {
                s.oracles.push(oracle);
            }
        }
        "vkCmdBindPipeline" if p["bind_point"] == 1 => {
            let pipeline = s.pipelines.get(&num(p, "pipeline")?).cloned();
            s.commands.entry(id).or_default().pipeline = pipeline;
        }
        "vkCmdPushConstants"
            if num(p, "stages")? & vk::ShaderStageFlags::COMPUTE.as_raw() as u64 != 0 =>
        {
            let bytes = stored(&string(p, "bytes")?)?;
            let off = num(p, "offset")? as usize;
            ensure!(
                off + bytes.len() <= 256,
                "push constants exceed supported range"
            );
            let c = s.commands.entry(id).or_default();
            c.push.resize(c.push.len().max(off + bytes.len()), 0);
            c.push[off..off + bytes.len()].copy_from_slice(&bytes);
        }
        "vkCmdBindDescriptorBuffersEXT" => {
            let buffers = p["buffers"]
                .as_array()
                .context("missing descriptor buffer array")?
                .iter()
                .map(|b| num(b, "address"))
                .collect::<Result<Vec<_>>>()?;
            s.commands.entry(id).or_default().descriptor_buffers = buffers;
        }
        "vkCmdSetDescriptorBufferOffsetsEXT" if p["bind_point"] == 1 => {
            let first = num(p, "first_set")? as u32;
            let indices = p["buffer_indices"].as_array().context("missing indices")?;
            let offsets = p["offsets"].as_array().context("missing offsets")?;
            ensure!(indices.len() == offsets.len(), "offset count mismatch");
            let c = s.commands.entry(id).or_default();
            for (index, (buffer, offset)) in indices.iter().zip(offsets).enumerate() {
                c.sets.insert(
                    first + index as u32,
                    (
                        buffer.as_u64().context("invalid index")? as u32,
                        offset.as_u64().context("invalid offset")?,
                    ),
                );
            }
        }
        "vkDestroyBuffer" => {
            s.buffers.remove(&id);
        }
        "vkDestroyPipeline" => {
            s.pipelines.remove(&id);
        }
        "vkDestroyImageView" => {
            s.oracles.retain(|o| o.source["view"].as_u64() != Some(id));
        }
        "vkDestroySampler" => {
            s.oracles
                .retain(|o| o.source["sampler"].as_u64() != Some(id));
        }
        _ => {}
    }
    if matches!(
        kind,
        "vkCreateShaderModule"
            | "vkCreatePipelineLayout"
            | "vkCreateDescriptorSetLayout"
            | "vkGetDescriptorSetLayoutBindingOffsetEXT"
            | "vkCreateImage"
            | "vkCreateImageView"
            | "vkBindImageMemory"
            | "vkCreateSampler"
    ) {
        if kind == "vkGetDescriptorSetLayoutBindingOffsetEXT" {
            let k = (format!("binding:{}", num(p, "binding")?), id);
            s.objects.insert(k, p.clone());
        } else {
            s.objects.insert((kind.into(), id), p.clone());
        }
    }
    Ok(())
}
enum CandidateResource {
    Buffer {
        meta: BufferMeta,
        offset: u64,
        range: u64,
        before: Arc<Staging>,
        after: Option<Arc<Staging>>,
    },
    Image {
        meta: sg::Image,
        image: vk::Image,
        stage: Arc<Staging>,
        layout: vk::ImageLayout,
    },
    Sampler(sg::Sampler),
}
struct Candidate {
    oracle: Oracle,
    resource: CandidateResource,
}
struct SlotSnapshot {
    declaration: sg::manifest::Slot,
    buffer: BufferMeta,
    offset: u64,
    stage: Arc<Staging>,
    candidates: Vec<Candidate>,
}
struct Pending {
    config: Config,
    command: u64,
    device: Arc<crate::DeviceDispatch>,
    pipeline: Pipeline,
    groups: [u32; 3],
    writer: WriterState,
    slots: Vec<SlotSnapshot>,
}
unsafe fn barrier(
    d: &ash::Device,
    cmd: vk::CommandBuffer,
    src_stage: vk::PipelineStageFlags2,
    src: vk::AccessFlags2,
    dst_stage: vk::PipelineStageFlags2,
    dst: vk::AccessFlags2,
) {
    d.cmd_pipeline_barrier2(
        cmd,
        &vk::DependencyInfo::default().memory_barriers(&[vk::MemoryBarrier2::default()
            .src_stage_mask(src_stage)
            .src_access_mask(src)
            .dst_stage_mask(dst_stage)
            .dst_access_mask(dst)]),
    );
}
unsafe fn copy(
    d: &ash::Device,
    cmd: vk::CommandBuffer,
    src: u64,
    offset: u64,
    dst: &Staging,
    size: u64,
) {
    d.cmd_copy_buffer(
        cmd,
        vk::Buffer::from_raw(src),
        dst.buffer,
        &[vk::BufferCopy::default().src_offset(offset).size(size)],
    );
}
unsafe fn image_copy(
    d: &ash::Device,
    cmd: vk::CommandBuffer,
    image: vk::Image,
    meta: &sg::Image,
    layout: vk::ImageLayout,
    stage: &Staging,
) {
    let range = vk::ImageSubresourceRange::default()
        .aspect_mask(vk::ImageAspectFlags::COLOR)
        .level_count(1)
        .layer_count(1);
    let b = vk::ImageMemoryBarrier2::default()
        .image(image)
        .subresource_range(range)
        .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
        .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
        .old_layout(layout)
        .new_layout(vk::ImageLayout::TRANSFER_SRC_OPTIMAL)
        .src_stage_mask(vk::PipelineStageFlags2::ALL_COMMANDS)
        .src_access_mask(vk::AccessFlags2::MEMORY_WRITE)
        .dst_stage_mask(vk::PipelineStageFlags2::TRANSFER)
        .dst_access_mask(vk::AccessFlags2::TRANSFER_READ);
    d.cmd_pipeline_barrier2(
        cmd,
        &vk::DependencyInfo::default().image_memory_barriers(&[b]),
    );
    d.cmd_copy_image_to_buffer(
        cmd,
        image,
        vk::ImageLayout::TRANSFER_SRC_OPTIMAL,
        stage.buffer,
        &[vk::BufferImageCopy::default()
            .image_subresource(
                vk::ImageSubresourceLayers::default()
                    .aspect_mask(vk::ImageAspectFlags::COLOR)
                    .layer_count(1),
            )
            .image_extent(vk::Extent3D {
                width: meta.extent[0],
                height: meta.extent[1],
                depth: 1,
            })],
    );
    let b = b
        .old_layout(vk::ImageLayout::TRANSFER_SRC_OPTIMAL)
        .new_layout(layout)
        .src_stage_mask(vk::PipelineStageFlags2::TRANSFER)
        .src_access_mask(vk::AccessFlags2::TRANSFER_READ)
        .dst_stage_mask(vk::PipelineStageFlags2::COMPUTE_SHADER)
        .dst_access_mask(vk::AccessFlags2::SHADER_READ);
    d.cmd_pipeline_barrier2(
        cmd,
        &vk::DependencyInfo::default().image_memory_barriers(&[b]),
    );
}
fn candidate(
    s: &State,
    ctx: &Arc<crate::DeviceDispatch>,
    oracle: Oracle,
    write: bool,
) -> Result<Candidate> {
    let device = ctx.table.handle().as_raw();
    let source = &oracle.source;
    let resource = match vk::DescriptorType::from_raw(oracle.ty) {
        vk::DescriptorType::STORAGE_BUFFER => {
            let range = num(source, "range")?;
            let (meta, offset) = address(s, device, num(source, "address")?, range)?;
            ensure!(
                meta.size <= 16 * 1024 * 1024,
                "buffer candidate exceeds 16 MiB capture limit"
            );
            let before = Arc::new(Staging::new(ctx.clone(), meta.size)?);
            let after = if write {
                Some(Arc::new(Staging::new(ctx.clone(), meta.size)?))
            } else {
                None
            };
            CandidateResource::Buffer {
                meta,
                offset,
                range,
                before,
                after,
            }
        }
        vk::DescriptorType::SAMPLED_IMAGE => {
            ensure!(!write, "sampled image cannot be written");
            let view = num(source, "view")?;
            let v = object(s, "vkCreateImageView", view)?;
            let image = num(&v, "image")?;
            let i = object(s, "vkCreateImage", image)?;
            ensure!(
                num(&i, "device")? == device,
                "cross-device image provenance"
            );
            ensure!(
                i["format"] == vk::Format::R8G8B8A8_UNORM.as_raw() && v["format"] == i["format"],
                "only RGBA8 view supported"
            );
            ensure!(
                i["samples"] == 1
                    && i["mip_levels"] == 1
                    && i["array_layers"] == 1
                    && i["extent"][2] == 1,
                "unsupported image dimensions"
            );
            ensure!(
                v["range"]["base_mip"] == 0
                    && v["range"]["base_layer"] == 0
                    && v["range"]["levels"] == 1
                    && v["range"]["layers"] == 1
                    && v["range"]["aspect"] == 1,
                "unsupported image subresource"
            );
            ensure!(
                v["components"]
                    .as_array()
                    .context("missing view components")?
                    .iter()
                    .all(|v| v == 0),
                "non-identity view components"
            );
            let usage = i["effective_usage"].as_u64().unwrap_or(num(&i, "usage")?);
            ensure!(
                usage & vk::ImageUsageFlags::TRANSFER_SRC.as_raw() as u64 != 0,
                "image lacks transfer-source usage"
            );
            let binding = object(s, "vkBindImageMemory", image)?;
            ensure!(binding["result"] == 0, "image binding failed");
            let extent: [u32; 3] = serde_json::from_value(i["extent"].clone())?;
            let bytes = u64::from(extent[0])
                .checked_mul(extent[1] as u64)
                .and_then(|n| n.checked_mul(4))
                .context("image size overflow")?;
            ensure!(
                bytes > 0 && bytes <= 16 * 1024 * 1024,
                "image candidate exceeds capture limit"
            );
            let layout = vk::ImageLayout::from_raw(num(source, "layout")? as i32);
            ensure!(
                layout == vk::ImageLayout::SHADER_READ_ONLY_OPTIMAL,
                "unsupported sampled layout"
            );
            CandidateResource::Image {
                meta: sg::Image {
                    object: image,
                    allocation: num(&binding, "memory")?,
                    allocation_offset: num(&binding, "offset")?,
                    view,
                    format: vk::Format::R8G8B8A8_UNORM.as_raw(),
                    extent,
                    mip: 0,
                    layer: 0,
                    bytes: String::new(),
                },
                image: vk::Image::from_raw(image),
                stage: Arc::new(Staging::new(ctx.clone(), bytes)?),
                layout,
            }
        }
        vk::DescriptorType::SAMPLER => {
            ensure!(!write, "sampler cannot be written");
            let sampler = num(source, "sampler")?;
            let v = object(s, "vkCreateSampler", sampler)?;
            ensure!(
                v["has_pnext"] == false
                    && v["flags"] == 0
                    && v["anisotropy_enable"] == 0
                    && v["compare_enable"] == 0
                    && v["unnormalized_coordinates"] == 0
                    && v["mip_lod_bias"].as_f64() == Some(0.0),
                "unsupported sampler feature"
            );
            CandidateResource::Sampler(sg::Sampler {
                object: sampler,
                mag: num(&v, "mag_filter")? as i32,
                min: num(&v, "min_filter")? as i32,
                mipmap: num(&v, "mipmap_mode")? as i32,
                address: [
                    num(&v, "address_mode_u")? as i32,
                    num(&v, "address_mode_v")? as i32,
                    num(&v, "address_mode_w")? as i32,
                ],
                min_lod: v["min_lod"].as_f64().context("missing min LOD")? as f32,
                max_lod: v["max_lod"].as_f64().context("missing max LOD")? as f32,
            })
        }
        _ => anyhow::bail!("unsupported descriptor type {}", oracle.ty),
    };
    Ok(Candidate { oracle, resource })
}
pub(super) fn before_dispatch(cmd: vk::CommandBuffer, groups: [u32; 3]) {
    let Some(cfg) = config() else {
        return;
    };
    if let Err(e) = before_inner(cmd, groups, cfg) {
        gap(
            cmd.as_raw(),
            &format!("descriptor capture unavailable: {e:#}"),
        );
    }
}
fn before_inner(cmd: vk::CommandBuffer, groups: [u32; 3], cfg: &Config) -> Result<()> {
    let ctx = command_dispatch(cmd).context("unknown command device")?;
    let mut s = state();
    let mut c = s.commands.remove(&cmd.as_raw()).unwrap_or_default();
    let result = (|| -> Result<()> {
        c.active = None;
        let Some(pipeline) = c.pipeline.clone() else {
            return Ok(());
        };
        if pipeline.shader == cfg.manifest.writer.shader
            && pipeline.entry == cfg.manifest.writer.entry
        {
            let m = &cfg.manifest.writer;
            let read_address = |offset: usize| -> Result<u64> {
                Ok(u64::from_le_bytes(
                    c.push
                        .get(offset..offset.checked_add(8).context("push offset overflow")?)
                        .context("writer push address missing")?
                        .try_into()?,
                ))
            };
            let input_address = read_address(m.input_address_push_offset)?;
            let output_address = read_address(m.output_address_push_offset)?;
            let (source, offset) =
                address(&s, ctx.table.handle().as_raw(), input_address, m.input_size)?;
            let input = Arc::new(Staging::new(ctx.clone(), m.input_size)?);
            // Retain even when no matching consumer appears, or a later writer replaces it.
            c.retained.push(input.clone());
            unsafe {
                barrier(
                    &ctx.table,
                    cmd,
                    vk::PipelineStageFlags2::ALL_COMMANDS | vk::PipelineStageFlags2::HOST,
                    vk::AccessFlags2::MEMORY_WRITE | vk::AccessFlags2::HOST_WRITE,
                    vk::PipelineStageFlags2::TRANSFER,
                    vk::AccessFlags2::TRANSFER_READ,
                );
                copy(&ctx.table, cmd, source.object, offset, &input, m.input_size);
                barrier(
                    &ctx.table,
                    cmd,
                    vk::PipelineStageFlags2::TRANSFER,
                    vk::AccessFlags2::TRANSFER_READ | vk::AccessFlags2::TRANSFER_WRITE,
                    vk::PipelineStageFlags2::COMPUTE_SHADER,
                    vk::AccessFlags2::SHADER_READ | vk::AccessFlags2::SHADER_WRITE,
                );
            }
            c.writer = Some(WriterState {
                shader: pipeline.shader,
                entry: pipeline.entry,
                push: c.push.clone(),
                groups,
                input,
                output_address,
            });
            return Ok(());
        }
        if pipeline.shader != cfg.manifest.consumer_shader
            || pipeline.entry != cfg.manifest.consumer_entry
        {
            return Ok(());
        }
        let writer = c
            .writer
            .clone()
            .context("consumer lacks earlier matching writer in same command recording")?;
        let pl = object(&s, "vkCreatePipelineLayout", pipeline.layout)?;
        ensure!(
            pl["push_ranges"].as_array().is_some_and(Vec::is_empty),
            "consumer push constants unsupported"
        );
        let mut slots = vec![];
        for slot in &cfg.manifest.slots {
            ensure!(slot.read || slot.write, "empty slot access declaration");
            let (buffer_index, set_offset) = c
                .sets
                .get(&slot.set)
                .copied()
                .context("unbound descriptor set")?;
            let base = *c
                .descriptor_buffers
                .get(buffer_index as usize)
                .context("unbound descriptor buffer")?;
            let layout = pl["set_layouts"]
                .get(slot.set as usize)
                .and_then(Value::as_u64)
                .context("set absent from pipeline layout")?;
            let declared = object(&s, "vkCreateDescriptorSetLayout", layout)?;
            let binding = declared["bindings"]
                .as_array()
                .context("missing layout bindings")?
                .iter()
                .find(|b| b["binding"] == slot.binding)
                .context("missing descriptor binding")?;
            ensure!(
                binding["count"] == 1 && binding["type"] == slot.descriptor_type,
                "manifest/layout binding mismatch"
            );
            let binding = object(&s, &format!("binding:{}", slot.binding), layout)?;
            let binding_offset = num(&binding, "offset")?;
            let oracles: Vec<_> = s
                .oracles
                .iter()
                .filter(|o| o.device == ctx.table.handle().as_raw() && o.ty == slot.descriptor_type)
                .cloned()
                .collect();
            ensure!(
                !oracles.is_empty() && oracles.len() <= 16,
                "missing or excessive descriptor provenance candidates"
            );
            let size = oracles[0].raw.len() as u64;
            ensure!(
                size > 0 && oracles.iter().all(|o| o.raw.len() as u64 == size),
                "descriptor sizes disagree"
            );
            let absolute = base
                .checked_add(set_offset)
                .and_then(|a| a.checked_add(binding_offset))
                .context("descriptor offset overflow")?;
            let (buffer, offset) = address(&s, ctx.table.handle().as_raw(), absolute, size)?;
            if slot.gpu_written {
                ensure!(
                    writer.output_address == buffer.address,
                    "writer destination does not match consumed descriptor buffer"
                );
            }
            let mut candidates = vec![];
            for oracle in oracles {
                candidates.push(candidate(&s, &ctx, oracle, slot.write)?);
            }
            slots.push(SlotSnapshot {
                declaration: slot.clone(),
                buffer,
                offset,
                stage: Arc::new(Staging::new(ctx.clone(), size)?),
                candidates,
            });
        }
        // All planning has succeeded before any consumer injection is recorded.
        unsafe {
            barrier(
                &ctx.table,
                cmd,
                vk::PipelineStageFlags2::ALL_COMMANDS | vk::PipelineStageFlags2::HOST,
                vk::AccessFlags2::MEMORY_WRITE | vk::AccessFlags2::HOST_WRITE,
                vk::PipelineStageFlags2::TRANSFER,
                vk::AccessFlags2::TRANSFER_READ,
            );
            for slot in &slots {
                copy(
                    &ctx.table,
                    cmd,
                    slot.buffer.object,
                    slot.offset,
                    &slot.stage,
                    slot.candidates[0].oracle.raw.len() as u64,
                );
                for candidate in &slot.candidates {
                    match &candidate.resource {
                        CandidateResource::Buffer { meta, before, .. } => {
                            copy(&ctx.table, cmd, meta.object, 0, before, meta.size)
                        }
                        CandidateResource::Image {
                            meta,
                            image,
                            stage,
                            layout,
                        } => image_copy(&ctx.table, cmd, *image, meta, *layout, stage),
                        CandidateResource::Sampler(_) => {}
                    }
                }
            }
            barrier(
                &ctx.table,
                cmd,
                vk::PipelineStageFlags2::TRANSFER,
                vk::AccessFlags2::TRANSFER_READ | vk::AccessFlags2::TRANSFER_WRITE,
                vk::PipelineStageFlags2::COMPUTE_SHADER,
                vk::AccessFlags2::SHADER_READ
                    | vk::AccessFlags2::SHADER_WRITE
                    | vk::AccessFlags2::DESCRIPTOR_BUFFER_READ_EXT,
            );
        }
        let pending = Arc::new(Pending {
            config: cfg.clone(),
            command: cmd.as_raw(),
            device: ctx.clone(),
            pipeline,
            groups,
            writer,
            slots,
        });
        c.pending.push(pending.clone());
        c.active = Some(pending);
        Ok(())
    })();
    s.commands.insert(cmd.as_raw(), c);
    result
}
pub(super) fn after_dispatch(cmd: vk::CommandBuffer) {
    let pending = state()
        .commands
        .get_mut(&cmd.as_raw())
        .and_then(|c| c.active.take());
    if let Some(p) = pending {
        unsafe {
            let d = &p.device.table;
            barrier(
                d,
                cmd,
                vk::PipelineStageFlags2::COMPUTE_SHADER,
                vk::AccessFlags2::SHADER_WRITE,
                vk::PipelineStageFlags2::TRANSFER,
                vk::AccessFlags2::TRANSFER_READ,
            );
            for slot in &p.slots {
                for candidate in &slot.candidates {
                    if let CandidateResource::Buffer {
                        meta,
                        after: Some(after),
                        ..
                    } = &candidate.resource
                    {
                        copy(d, cmd, meta.object, 0, after, meta.size);
                    }
                }
            }
            barrier(
                d,
                cmd,
                vk::PipelineStageFlags2::TRANSFER,
                vk::AccessFlags2::TRANSFER_WRITE,
                vk::PipelineStageFlags2::HOST,
                vk::AccessFlags2::HOST_READ,
            );
        }
    }
}
pub(super) fn reset_command(cmd: vk::CommandBuffer) {
    state().commands.remove(&cmd.as_raw());
}
pub(super) fn device_destroyed(device: vk::Device) {
    let mut s = state();
    s.commands.retain(|cmd, _| {
        command_dispatch(vk::CommandBuffer::from_raw(*cmd))
            .is_some_and(|ctx| ctx.table.handle() != device)
    });
    s.buffers.retain(|_, b| b.device != device.as_raw());
    s.oracles.retain(|o| o.device != device.as_raw());
    // Creation handles may be recycled by the next device; don't retain provenance.
    s.objects
        .retain(|_, v| v["device"].as_u64().is_some_and(|d| d != device.as_raw()));
    s.pipelines.clear();
}
pub(super) fn submitted(queue: vk::Queue, commands: &[vk::CommandBuffer]) {
    if config().is_none() {
        return;
    }
    let (submission, pending): (u64, Vec<_>) = {
        let s = state();
        (
            s.submissions.get(&queue.as_raw()).copied().unwrap_or(0),
            commands
                .iter()
                .filter_map(|cmd| s.commands.get(&cmd.as_raw()))
                .flat_map(|c| c.pending.iter().cloned())
                .collect(),
        )
    };
    for p in pending {
        crate::completion::defer(queue, commands, move |status| {
            let result = status
                .map_err(anyhow::Error::msg)
                .and_then(|_| finish(&p, submission));
            if let Err(e) = result {
                gap(
                    p.command,
                    &format!("descriptor snapshot not accepted: {e:#}"),
                );
            }
        });
    }
}
fn finish(p: &Pending, submission: u64) -> Result<()> {
    ensure!(super::capture_healthy(), "journal persistence is degraded");
    ensure!(submission != 0, "missing observed submission identity");
    let mut capture = sg::Capture {
        label: p.config.manifest.label.clone(),
        submission,
        command: p.command,
        shader: p.pipeline.shader.clone(),
        entry: p.pipeline.entry.clone(),
        groups: p.groups,
        buffers: vec![],
        images: vec![],
        samplers: vec![],
        descriptors: vec![],
        writer: None,
    };
    let mut guard = super::store().lock().unwrap_or_else(|e| e.into_inner());
    let store = guard.as_mut().context("missing capture store")?;
    for slot in &p.slots {
        let bytes = slot.stage.read()?;
        let matching: Vec<_> = slot
            .candidates
            .iter()
            .filter(|c| c.oracle.raw == bytes)
            .collect();
        ensure!(
            matching.len() == 1,
            "consumed descriptor has unknown or ambiguous vkGetDescriptorEXT provenance"
        );
        let candidate = matching[0];
        let resource = match &candidate.resource {
            CandidateResource::Buffer {
                meta,
                offset,
                range,
                before,
                after,
            } => {
                let index = capture.buffers.len();
                capture.buffers.push(sg::Buffer {
                    object: meta.object,
                    allocation: meta.allocation,
                    allocation_offset: meta.offset,
                    address: meta.address,
                    before: store.blob(&before.read()?)?,
                    after: after.as_ref().map(|a| store.blob(&a.read()?)).transpose()?,
                });
                sg::Resource::StorageBuffer {
                    buffer: index,
                    offset: *offset,
                    range: *range,
                }
            }
            CandidateResource::Image {
                meta,
                stage,
                layout,
                ..
            } => {
                let index = capture.images.len();
                let mut meta = meta.clone();
                meta.bytes = store.blob(&stage.read()?)?;
                capture.images.push(meta);
                sg::Resource::SampledImage {
                    image: index,
                    layout: layout.as_raw(),
                }
            }
            CandidateResource::Sampler(meta) => {
                let index = capture.samplers.len();
                capture.samplers.push(meta.clone());
                sg::Resource::Sampler { sampler: index }
            }
        };
        capture.descriptors.push(sg::Descriptor {
            set: slot.declaration.set,
            binding: slot.declaration.binding,
            descriptor_buffer: slot.buffer.object,
            allocation: slot.buffer.allocation,
            allocation_offset: slot.buffer.offset,
            byte_offset: slot.offset,
            raw: store.blob(&bytes)?,
            oracle: candidate.oracle.hash.clone(),
            gpu_written: slot.declaration.gpu_written,
            resource,
        });
    }
    let w = &p.config.manifest.writer;
    capture.writer = Some(sg::Writer {
        shader: p.writer.shader.clone(),
        entry: p.writer.entry.clone(),
        groups: p.writer.groups,
        inputs: store.blob(&p.writer.input.read()?)?,
        push: store.blob(&p.writer.push)?,
        input_address_push_offset: w.input_address_push_offset,
        output_address_push_offset: w.output_address_push_offset,
        patches: w.patches.clone(),
    });
    let id = sg::record(store, &capture)?;
    store.event("descriptor-capture-identity",id as u64,&json!({"capture":id,"capture_id":p.config.identity,"manifest":p.config.hash,"through_sequence":submission,"entrypoint":"Vulkan loader layer","executable":std::env::current_exe().ok().map(|p|p.to_string_lossy().into_owned())}))?;
    eprintln!(
        "Occam normal-layer descriptor event {id}: checkpoint and consumed GPU descriptors captured"
    );
    Ok(())
}
