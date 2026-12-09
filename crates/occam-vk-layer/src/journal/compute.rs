//! Opt-in, hash-bound compute capture of real Vulkan commands. No shader execution
//! is emulated here; first-use and checkpoint bytes come from paired GPU copies.
use crate::DeviceDispatch;
use anyhow::{ensure, Context, Result};
use ash::vk::{self, Handle};
use serde_json::{json, Value};
use occam_vk_store::{Access, Allocation, Bind, Buffer, Dispatch, Relocation};
use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
};

const REVIEWED: &str = include_str!("../../../../integrations/xcl-vk-layer/copy-xor.json");
fn manifest() -> Option<&'static Value> {
    static M: OnceLock<Option<Value>> = OnceLock::new();
    M.get_or_init(|| {
        let path = std::env::var_os("SIGNUM_COMPUTE_MANIFEST")?;
        let value = std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok());
        let reviewed: Value = serde_json::from_str(REVIEWED).unwrap();
        if value.as_ref() != Some(&reviewed) {
            eprintln!("Signum compute: manifest must exactly match the reviewed copy_xor contract");
            return None;
        }
        value
    })
    .as_ref()
}

#[derive(Clone)]
struct LiveBuffer {
    device: u64,
    buffer: Buffer,
    usage: u32,
    bind_queue: u64,
}
#[derive(Clone)]
struct Pipeline {
    device: u64,
    shader: String,
    shader_id: u64,
    entry: String,
    layout: u64,
    specialization: bool,
}
#[derive(Default)]
struct Command {
    generation: u64,
    pipeline: Option<u64>,
    push: Vec<u8>,
    written: Vec<bool>,
    push_layout: u64,
    captures: Vec<Arc<Captured>>,
    active: Option<usize>,
    unsupported: bool,
}
struct Captured {
    device: Arc<DeviceDispatch>,
    command: u64,
    generation: u64,
    event: AtomicU64,
    dispatch: Dispatch,
    stages: Vec<(Staging, Staging)>,
    related: Vec<u64>,
}
#[derive(Default)]
struct State {
    invalid: bool,
    environments: HashSet<u64>,
    pnext_gaps: Vec<(u64, u64, String)>,
    buffers: HashMap<u64, LiveBuffer>,
    allocations: HashMap<u64, (u64, Allocation)>,
    shaders: HashMap<u64, (u64, String)>,
    pipelines: HashMap<u64, Pipeline>,
    layouts: HashMap<u64, Value>,
    commands: HashMap<u64, Command>,
    submits: HashMap<u64, u64>,
}
fn state() -> std::sync::MutexGuard<'static, State> {
    static S: OnceLock<Mutex<State>> = OnceLock::new();
    S.get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}
fn number(v: &Value, field: &str) -> Result<u64> {
    v[field]
        .as_u64()
        .with_context(|| format!("missing {field}"))
}
fn gap(object: u64, reason: impl std::fmt::Display) {
    super::write_event(
        "compute_capture_gap",
        object,
        &json!({"reason":reason.to_string()}),
    );
    eprintln!("Signum compute capture gap: {reason}");
}
fn blob(key: &str) -> Result<Vec<u8>> {
    let db = super::store().lock().unwrap_or_else(|p| p.into_inner());
    db.as_ref()
        .context("capture database unavailable")?
        .get_blob(key)
}

/// Staging is owned by the recorded command and every deferred completion job.
/// Calls use the downstream dispatch table so injected resources are not journaled.
pub(super) struct Staging {
    device: Arc<DeviceDispatch>,
    pub(super) buffer: vk::Buffer,
    memory: vk::DeviceMemory,
    size: u64,
    mapped: usize,
}
impl Staging {
    pub(super) fn new(device: Arc<DeviceDispatch>, size: u64) -> Result<Self> {
        ensure!(
            size > 0 && size <= 64 * 1024 * 1024,
            "capture staging exceeds 64 MiB bound"
        );
        let mut out = Self {
            device,
            buffer: vk::Buffer::null(),
            memory: vk::DeviceMemory::null(),
            size,
            mapped: 0,
        };
        unsafe {
            out.buffer = out.device.table.create_buffer(
                &vk::BufferCreateInfo::default()
                    .size(size)
                    .usage(vk::BufferUsageFlags::TRANSFER_DST)
                    .sharing_mode(vk::SharingMode::EXCLUSIVE),
                None,
            )?;
            let req = out.device.table.get_buffer_memory_requirements(out.buffer);
            let properties = out
                .device
                .instance
                .get_physical_device_memory_properties(out.device.physical_device);
            let ty = (0..properties.memory_type_count)
                .find(|&i| {
                    req.memory_type_bits & (1 << i) != 0
                        && properties.memory_types[i as usize].property_flags.contains(
                            vk::MemoryPropertyFlags::HOST_VISIBLE
                                | vk::MemoryPropertyFlags::HOST_COHERENT,
                        )
                })
                .context("no coherent staging memory type")?;
            out.memory = out.device.table.allocate_memory(
                &vk::MemoryAllocateInfo::default()
                    .allocation_size(req.size)
                    .memory_type_index(ty),
                None,
            )?;
            out.device
                .table
                .bind_buffer_memory(out.buffer, out.memory, 0)?;
            out.mapped = out.device.table.map_memory(
                out.memory,
                0,
                vk::WHOLE_SIZE,
                vk::MemoryMapFlags::empty(),
            )? as usize;
        }
        Ok(out)
    }
    pub(super) fn read(&self) -> Result<Vec<u8>> {
        unsafe {
            self.device.table.invalidate_mapped_memory_ranges(&[
                vk::MappedMemoryRange::default()
                    .memory(self.memory)
                    .size(vk::WHOLE_SIZE),
            ])?;
            Ok(std::slice::from_raw_parts(self.mapped as *const u8, self.size as usize).to_vec())
        }
    }
}
impl Drop for Staging {
    fn drop(&mut self) {
        unsafe {
            if self.mapped != 0 {
                self.device.table.unmap_memory(self.memory);
            }
            if self.buffer != vk::Buffer::null() {
                self.device.table.destroy_buffer(self.buffer, None);
            }
            if self.memory != vk::DeviceMemory::null() {
                self.device.table.free_memory(self.memory, None);
            }
        }
    }
}

/// Observer receives finalized event sequence/generation outside the journal lock.
pub(super) fn observe(kind: &str, object: u64, payload: &Value) {
    if manifest().is_none() {
        return;
    }
    let result = observe_inner(kind, object, payload);
    if let Err(e) = result {
        state().invalid = true;
        gap(object, format!("{kind}: {e:#}"));
    }
}
fn observe_inner(kind: &str, object: u64, p: &Value) -> Result<()> {
    let mut s = state();
    match kind {
        "vkCreateBuffer" => {
            s.buffers.insert(
                object,
                LiveBuffer {
                    device: number(p, "device")?,
                    usage: p["usage2"].as_u64().unwrap_or(number(p, "usage")?) as u32,
                    bind_queue: 0,
                    buffer: Buffer {
                        id: object,
                        address: 0,
                        size: number(p, "size")?,
                        sparse: number(p, "flags")?
                            & vk::BufferCreateFlags::SPARSE_BINDING.as_raw() as u64
                            != 0,
                        binds: vec![],
                    },
                },
            );
        }
        "vkDestroyBuffer" => {
            s.buffers.remove(&object);
        }
        "vkAllocateMemory" => {
            let device = number(p, "device")?;
            let ty = number(p, "memory_type")? as u32;
            let d = crate::device_dispatch(vk::Device::from_raw(device))
                .context("unknown allocation device")?;
            let props = unsafe {
                d.instance
                    .get_physical_device_memory_properties(d.physical_device)
            };
            ensure!(ty < props.memory_type_count, "invalid memory type");
            s.allocations.insert(
                object,
                (
                    device,
                    Allocation {
                        id: object,
                        size: number(p, "size")?,
                        memory_type: ty,
                        property_flags: props.memory_types[ty as usize].property_flags.as_raw(),
                    },
                ),
            );
        }
        "vkFreeMemory" => {
            s.allocations.remove(&object);
        }
        "vkBindBufferMemory" if p["result"] == 0 => {
            let b = s.buffers.get_mut(&object).context("bind unknown buffer")?;
            b.buffer.binds = vec![Bind {
                offset: 0,
                size: b.buffer.size,
                allocation: number(p, "memory")?,
                memory_offset: number(p, "offset")?,
            }];
        }
        "vkGetBufferDeviceAddress" => {
            let b = s
                .buffers
                .get_mut(&number(p, "buffer")?)
                .context("address of unknown buffer")?;
            b.buffer.address = number(p, "address")?;
        }
        "vkQueueBindSparse" if p["result"] == 0 => {
            for batch in p["batches"].as_array().context("sparse batches")? {
                for buffer in batch["buffers"].as_array().context("sparse buffers")? {
                    let b = s
                        .buffers
                        .get_mut(&number(buffer, "buffer")?)
                        .context("sparse unknown buffer")?;
                    b.bind_queue = object;
                    for bind in buffer["binds"].as_array().context("sparse binds")? {
                        ensure!(number(bind, "flags")? == 0, "unsupported sparse bind flags");
                        let start = number(bind, "offset")?;
                        let size = number(bind, "size")?;
                        let end = start.checked_add(size).context("sparse bind overflow")?;
                        ensure!(
                            size > 0 && end <= b.buffer.size,
                            "sparse bind outside resource"
                        );
                        let mut keep = Vec::new();
                        for old in &b.buffer.binds {
                            let old_end = old.offset + old.size;
                            if old_end <= start || old.offset >= end {
                                keep.push(old.clone());
                                continue;
                            }
                            if old.offset < start {
                                keep.push(Bind {
                                    size: start - old.offset,
                                    ..old.clone()
                                });
                            }
                            if old_end > end {
                                keep.push(Bind {
                                    offset: end,
                                    size: old_end - end,
                                    memory_offset: old.memory_offset + end - old.offset,
                                    ..old.clone()
                                });
                            }
                        }
                        let allocation = number(bind, "memory")?;
                        if allocation != 0 {
                            keep.push(Bind {
                                offset: start,
                                size,
                                allocation,
                                memory_offset: number(bind, "memory_offset")?,
                            });
                        }
                        keep.sort_by_key(|x| x.offset);
                        b.buffer.binds = keep;
                    }
                }
            }
        }
        "vkCreateShaderModule" => {
            s.shaders.insert(
                object,
                (
                    number(p, "device")?,
                    p["spirv"].as_str().context("shader blob")?.into(),
                ),
            );
        }
        "vkDestroyShaderModule" => {
            s.shaders.remove(&object);
        }
        "vkCreatePipelineLayout" => {
            s.layouts.insert(object, p.clone());
        }
        "vkDestroyPipelineLayout" => {
            s.layouts.remove(&object);
        }
        "vkCreateComputePipelines" => {
            let shader = s
                .shaders
                .get(&number(p, "shader")?)
                .context("unknown compute shader")?
                .1
                .clone();
            s.pipelines.insert(
                object,
                Pipeline {
                    device: number(p, "device")?,
                    shader,
                    shader_id: number(p, "shader")?,
                    entry: p["entry"].as_str().context("entry")?.into(),
                    layout: number(p, "layout")?,
                    specialization: !p["specialization"].is_null(),
                },
            );
        }
        "vkDestroyPipeline" => {
            s.pipelines.remove(&object);
        }
        "vkBeginCommandBuffer" if p["result"] == 0 => {
            s.commands.insert(
                object,
                Command {
                    generation: number(p, "generation")?,
                    unsupported: number(p, "flags")?
                        & vk::CommandBufferUsageFlags::SIMULTANEOUS_USE.as_raw() as u64
                        != 0,
                    ..Default::default()
                },
            );
        }
        "vkResetCommandBuffer" if p["result"] == 0 => {
            s.commands.remove(&object);
        }
        "vkCmdBindPipeline" if p["bind_point"] == 1 => {
            s.commands.entry(object).or_default().pipeline = Some(number(p, "pipeline")?);
        }
        "vkCmdPushConstants"
            if number(p, "stages")? & vk::ShaderStageFlags::COMPUTE.as_raw() as u64 != 0 =>
        {
            let bytes = blob(p["bytes"].as_str().context("push blob")?)?;
            let offset = number(p, "offset")? as usize;
            let end = offset.checked_add(bytes.len()).context("push overflow")?;
            ensure!(end <= 256, "push size outside capture bound");
            let c = s.commands.entry(object).or_default();
            c.push.resize(c.push.len().max(end), 0);
            c.written.resize(c.push.len(), false);
            c.push[offset..end].copy_from_slice(&bytes);
            c.written[offset..end].fill(true);
            c.push_layout = number(p, "layout")?;
        }
        "vkCmdDispatch" => {
            if let Some(c) = s.commands.get_mut(&object) {
                if let Some(i) = c.active {
                    c.captures[i]
                        .event
                        .store(number(p, "sequence")?, Ordering::Release);
                }
            }
        }
        "vkCmdExecuteCommands"
        | "vkCmdDispatchIndirect"
        | "vkCmdBindShadersEXT"
        | "vkCmdUnsupported" => {
            s.commands.entry(object).or_default().unsupported = true;
        }
        "vkQueueSubmit" | "vkQueueSubmit2" if p["result"] == 0 => {
            s.submits.insert(object, number(p, "sequence")?);
        }
        "vkDestroyDevice" => {
            // Completion callbacks have drained; the downstream device is still alive.
            s.commands.retain(|&cmd, _| {
                crate::command_dispatch(vk::CommandBuffer::from_raw(cmd))
                    .is_some_and(|d| d.table.handle().as_raw() != object)
            });
            s.buffers.retain(|_, b| b.device != object);
            s.allocations.retain(|_, (device, _)| *device != object);
            s.shaders.retain(|_, (device, _)| *device != object);
            s.pipelines.retain(|_, p| p.device != object);
            s.layouts
                .retain(|_, p| p["device"].as_u64() != Some(object));
            s.environments.remove(&object);
        }
        "gap"
            if p["reason"].as_str().is_some_and(|r| {
                r.contains("pNext") || r.contains("submit2 flags") || r.contains("device group")
            }) =>
        {
            s.pnext_gaps
                .push((object, p["sequence"].as_u64().unwrap_or(0), p.to_string()));
        }
        _ => {}
    }
    Ok(())
}

pub(super) fn command_buffers_freed(commands: &[vk::CommandBuffer]) {
    let mut s = state();
    for c in commands {
        s.commands.remove(&c.as_raw());
    }
}

fn prepare(s: &State, cmd: vk::CommandBuffer, groups: [u32; 3]) -> Result<Captured> {
    ensure!(!s.invalid, "metadata tracking failed earlier");
    let contract = manifest().context("no reviewed manifest")?;
    let device = crate::command_dispatch(cmd).context("unknown command device")?;
    let c = s
        .commands
        .get(&cmd.as_raw())
        .context("unknown command recording")?;
    ensure!(
        !c.unsupported,
        "unsupported command recording or simultaneous-use"
    );
    let pipeline = s
        .pipelines
        .get(&c.pipeline.context("no compute pipeline")?)
        .context("unknown compute pipeline")?;
    ensure!(
        pipeline.device == device.table.handle().as_raw(),
        "pipeline device mismatch"
    );
    ensure!(
        pipeline.shader == contract["shader_blake3"].as_str().unwrap()
            && pipeline.entry == "main"
            && !pipeline.specialization,
        "shader not covered by reviewed manifest"
    );
    let layout = s
        .layouts
        .get(&pipeline.layout)
        .context("missing pipeline layout")?;
    ensure!(
        layout["set_layouts"]
            .as_array()
            .is_some_and(|x| x.is_empty()),
        "descriptor layout unsupported"
    );
    ensure!(
        c.push.len() == 24 && c.written.iter().all(|b| *b) && c.push_layout == pipeline.layout,
        "missing or incompatible push constants"
    );
    let count = u32::from_le_bytes(c.push[16..20].try_into()?);
    ensure!(
        count > 0 && groups == [count.div_ceil(256), 1, 1],
        "dispatch groups violate reviewed contract"
    );
    let size = u64::from(count) * 4;
    let mut accesses = Vec::new();
    let mut relocations = Vec::new();
    let mut buffers = Vec::new();
    for index in 0..2 {
        let address = u64::from_le_bytes(c.push[index * 8..index * 8 + 8].try_into()?);
        let found: Vec<_> = s
            .buffers
            .values()
            .filter(|b| {
                b.device == pipeline.device
                    && b.buffer.address != 0
                    && address >= b.buffer.address
                    && address.checked_add(size).is_some_and(|end| {
                        b.buffer
                            .address
                            .checked_add(b.buffer.size)
                            .is_some_and(|be| end <= be)
                    })
            })
            .collect();
        ensure!(
            found.len() == 1,
            "BDA resolves to zero or multiple live buffers"
        );
        let b = found[0];
        ensure!(
            b.usage & vk::BufferUsageFlags::TRANSFER_SRC.as_raw() != 0,
            "buffer lacks TRANSFER_SRC for paired capture"
        );
        let offset = address - b.buffer.address;
        accesses.push(Access {
            buffer: b.buffer.id,
            offset,
            size,
            before: None,
            after: None,
            read: index == 0,
            write: index == 1,
        });
        relocations.push(Relocation {
            push_offset: index as u32 * 8,
            buffer: b.buffer.id,
            offset,
        });
        if !buffers.iter().any(|x: &Buffer| x.id == b.buffer.id) {
            buffers.push(b.buffer.clone());
        }
    }
    let stages = accesses
        .iter()
        .map(|a| {
            Ok((
                Staging::new(device.clone(), a.size)?,
                Staging::new(device.clone(), a.size)?,
            ))
        })
        .collect::<Result<_>>()?;
    let code = blob(&pipeline.shader)?;
    ensure!(code.len() % 4 == 0, "unaligned SPIR-V blob");
    let spirv = code
        .chunks_exact(4)
        .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
        .collect();
    Ok(Captured {
        device,
        command: cmd.as_raw(),
        generation: c.generation,
        event: AtomicU64::new(0),
        stages,
        related: vec![
            pipeline.shader_id,
            c.pipeline.unwrap(),
            pipeline.layout,
            cmd.as_raw(),
            pipeline.device,
        ],
        dispatch: Dispatch {
            label: "native-layer/copy_xor_u32".into(),
            frame: 0,
            submission: 0,
            command: 0,
            entry: pipeline.entry.clone(),
            spirv,
            push: c.push.clone(),
            groups,
            allocations: vec![],
            buffers,
            accesses,
            relocations,
            complete_accesses: true,
            gaps: vec![],
        },
    })
}

unsafe fn copies(c: &Captured, cmd: vk::CommandBuffer, before: bool) {
    let d = &c.device.table;
    let barrier = vk::MemoryBarrier2::default()
        .src_stage_mask(vk::PipelineStageFlags2::ALL_COMMANDS | vk::PipelineStageFlags2::HOST)
        .src_access_mask(vk::AccessFlags2::MEMORY_WRITE | vk::AccessFlags2::HOST_WRITE)
        .dst_stage_mask(vk::PipelineStageFlags2::TRANSFER)
        .dst_access_mask(vk::AccessFlags2::TRANSFER_READ | vk::AccessFlags2::TRANSFER_WRITE);
    d.cmd_pipeline_barrier2(
        cmd,
        &vk::DependencyInfo::default().memory_barriers(&[barrier]),
    );
    for (a, (pre, post)) in c.dispatch.accesses.iter().zip(&c.stages) {
        d.cmd_copy_buffer(
            cmd,
            vk::Buffer::from_raw(a.buffer),
            if before { pre.buffer } else { post.buffer },
            &[vk::BufferCopy {
                src_offset: a.offset,
                dst_offset: 0,
                size: a.size,
            }],
        );
    }
    let barrier = vk::MemoryBarrier2::default()
        .src_stage_mask(vk::PipelineStageFlags2::TRANSFER)
        .src_access_mask(vk::AccessFlags2::TRANSFER_READ | vk::AccessFlags2::TRANSFER_WRITE)
        .dst_stage_mask(vk::PipelineStageFlags2::ALL_COMMANDS | vk::PipelineStageFlags2::HOST)
        .dst_access_mask(
            vk::AccessFlags2::MEMORY_READ
                | vk::AccessFlags2::MEMORY_WRITE
                | vk::AccessFlags2::HOST_READ,
        );
    d.cmd_pipeline_barrier2(
        cmd,
        &vk::DependencyInfo::default().memory_barriers(&[barrier]),
    );
}
pub(super) fn before_dispatch(cmd: vk::CommandBuffer, groups: [u32; 3]) {
    if manifest().is_none() {
        return;
    }
    let result = (|| -> Result<()> {
        let mut s = state();
        let capture = Arc::new(prepare(&s, cmd, groups)?);
        if s.environments
            .insert(capture.device.table.handle().as_raw())
        {
            environment(&capture.device);
        }
        unsafe {
            copies(&capture, cmd, true);
        }
        let c = s
            .commands
            .get_mut(&cmd.as_raw())
            .context("command disappeared")?;
        c.active = Some(c.captures.len());
        c.captures.push(capture);
        Ok(())
    })();
    if let Err(e) = result {
        gap(cmd.as_raw(), format!("before dispatch: {e:#}"));
    }
}

fn environment(device: &DeviceDispatch) {
    let mut ids = vk::PhysicalDeviceIDProperties::default();
    let mut driver = vk::PhysicalDeviceDriverProperties::default();
    let mut properties = vk::PhysicalDeviceProperties2::default()
        .push_next(&mut ids)
        .push_next(&mut driver);
    unsafe {
        device
            .instance
            .get_physical_device_properties2(device.physical_device, &mut properties);
    }
    let p = properties.properties;
    super::write_event(
        "compute_capture_environment",
        device.table.handle().as_raw(),
        &json!({
            "device_name":unsafe { std::ffi::CStr::from_ptr(p.device_name.as_ptr()) }.to_string_lossy(),
            "vendor_id":p.vendor_id,"device_id":p.device_id,"driver_version":p.driver_version,
            "api_version":p.api_version,"device_uuid":ids.device_uuid,"driver_uuid":ids.driver_uuid,
            "driver_name":unsafe { std::ffi::CStr::from_ptr(driver.driver_name.as_ptr()) }.to_string_lossy(),
            "driver_info":unsafe { std::ffi::CStr::from_ptr(driver.driver_info.as_ptr()) }.to_string_lossy(),
            "submission_identity":"native vkQueueSubmit/vkQueueSubmit2 journal sequence",
            "command_identity":"native vkCmdDispatch journal sequence"
        }),
    );
}
pub(super) fn after_dispatch(cmd: vk::CommandBuffer) {
    if manifest().is_none() {
        return;
    }
    let mut s = state();
    if let Some(c) = s.commands.get_mut(&cmd.as_raw()) {
        if let Some(i) = c.active.take() {
            unsafe {
                copies(&c.captures[i], cmd, false);
            }
        }
    }
}

fn submit_metadata(
    s: &State,
    capture: &Captured,
    submission: u64,
    queue: u64,
) -> Result<(Dispatch, Vec<u64>)> {
    ensure!(!s.invalid, "metadata tracking failed earlier");
    let recording = s
        .commands
        .get(&capture.command)
        .context("recording lost before submission")?;
    ensure!(
        !recording.unsupported && recording.generation == capture.generation,
        "unsupported or replaced recording"
    );
    let mut d = capture.dispatch.clone();
    d.submission = submission;
    d.command = capture.event.load(Ordering::Acquire);
    ensure!(
        d.command != 0 && submission != 0,
        "missing actual command/submit sequence"
    );
    let mut allocation_ids = HashSet::new();
    let mut related = capture.related.clone();
    related.push(queue);
    for b in &mut d.buffers {
        let live = s
            .buffers
            .get(&b.id)
            .context("resource destroyed before submit")?;
        ensure!(
            live.device == capture.device.table.handle().as_raw()
                && live.buffer.address == b.address
                && live.buffer.size == b.size,
            "resource identity changed before submit"
        );
        *b = live.buffer.clone();
        related.push(b.id);
        related.push(live.bind_queue);
        for bind in &b.binds {
            let (device, a) = s
                .allocations
                .get(&bind.allocation)
                .context("missing live allocation at submit")?;
            ensure!(
                *device == live.device
                    && bind
                        .memory_offset
                        .checked_add(bind.size)
                        .is_some_and(|e| e <= a.size),
                "invalid physical binding"
            );
            if allocation_ids.insert(a.id) {
                d.allocations.push(a.clone());
                related.push(a.id);
            }
        }
    }
    for a in &d.accesses {
        let b = d.buffers.iter().find(|b| b.id == a.buffer).unwrap();
        let mut cursor = a.offset;
        for bind in &b.binds {
            if bind.offset <= cursor && bind.offset + bind.size > cursor {
                cursor = bind.offset + bind.size;
            }
        }
        ensure!(
            cursor >= a.offset + a.size,
            "declared access crosses sparse hole at submit"
        );
    }
    require_pnext_coverage(s, &related, submission)?;
    Ok((d, related))
}

fn require_pnext_coverage(s: &State, related: &[u64], submission: u64) -> Result<()> {
    for (object, sequence, reason) in &s.pnext_gaps {
        ensure!(*sequence>submission || !related.contains(object), "unresolved relevant extension metadata at sequence {sequence}, object {object}: {reason}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn extension_gap_is_rejected_only_for_related_prior_state() {
        let mut s = State::default();
        s.pnext_gaps
            .push((11, 7, "unsupported pNext sType 123".into()));
        assert!(require_pnext_coverage(&s, &[12], 9).is_ok());
        assert!(require_pnext_coverage(&s, &[11], 6).is_ok());
        assert!(require_pnext_coverage(&s, &[11], 7).is_err());
        assert!(require_pnext_coverage(&s, &[11, 12], 9).is_err());
    }
}

pub(super) fn submitted(queue: vk::Queue, commands: &[vk::CommandBuffer]) {
    if manifest().is_none() {
        return;
    }
    let jobs = {
        let s = state();
        let submission = s.submits.get(&queue.as_raw()).copied().unwrap_or(0);
        commands
            .iter()
            .flat_map(|cmd| {
                s.commands
                    .get(&cmd.as_raw())
                    .into_iter()
                    .flat_map(|c| c.captures.iter())
            })
            .map(|c| {
                (
                    c.clone(),
                    submit_metadata(&s, c, submission, queue.as_raw()),
                )
            })
            .collect::<Vec<_>>()
    };
    for (capture, dispatch) in jobs {
        let (mut dispatch, related) = match dispatch {
            Ok(d) => d,
            Err(e) => {
                gap(capture.command, format!("submit metadata: {e:#}"));
                continue;
            }
        };
        let queue_id = queue.as_raw();
        crate::completion::defer(queue, commands, move |completed| {
            let result = (|| -> Result<()> {
                completed.map_err(anyhow::Error::msg)?;
                ensure!(
                    super::capture_healthy(),
                    "native journal degraded before checkpoint publication"
                );
                require_pnext_coverage(&state(), &related, dispatch.submission)?;
                for (a, (before, after)) in dispatch.accesses.iter_mut().zip(&capture.stages) {
                    a.before = Some(before.read()?);
                    a.after = Some(after.read()?);
                }
                let mut db = super::store().lock().unwrap_or_else(|p| p.into_inner());
                let db = db.as_mut().context("capture database unavailable")?;
                let id = db.record_dispatch_with_contract(&dispatch, manifest().unwrap())?;
                db.event("compute_capture",capture.command,&json!({"dispatch":id,"command_buffer":capture.command,"generation":capture.generation,"command_sequence":dispatch.command,"queue":queue_id,"submit_sequence":dispatch.submission,"completion":"private-fence"}))?;
                eprintln!(
                    "Signum layer captured dispatch {id} from command {} submit {}",
                    dispatch.command, dispatch.submission
                );
                Ok(())
            })();
            if let Err(e) = result {
                gap(capture.command, format!("completion: {e:#}"));
            }
        });
    }
}
