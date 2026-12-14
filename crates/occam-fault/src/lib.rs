//! Memory-bounded Vulkan flight-recorder & GPU fault triage engine (`occam-fault`).
//!
//! Combines NVIDIA `VK_NV_device_diagnostic_checkpoints` breadcrumbs (NVIDIA-only) with
//! vendor-neutral `VK_EXT_device_fault` VA reverse-lookup, a live BDA/buffer/image/sparse-binding
//! tracker + 4,096-entry recent unbind/destroy ring, atomic `fault_report.json` output, and
//! active-only faulting shader SPIR-V dumps in bounded host RAM.

pub mod address;
pub mod aftermath;
pub mod control;
pub mod format;
pub mod report;
pub mod timeline;

use address::{AddressTracker, RecentUnbind};
use anyhow::Result;
use report::*;
use serde_json::json;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs,
    io::Write,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

pub use occam_timeline::qpc_now;

pub const OP_RING_CAPACITY: usize = 262_144;
pub const MAX_RECENT_SUBMITS: usize = 256;
pub const MAX_RECENT_SPARSE_BINDS: usize = 256;
pub const MAX_OOM_EVENTS: usize = 16;
pub const DEFAULT_SPIRV_CACHE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_TRACKED_SHADERS: usize = 65_536;
pub const MAX_PUSH_BYTES: usize = 128;

/// Encode an `op_id` + phase into a non-null 64-bit `vkCmdSetCheckpointNV` marker.
/// Bit 0: `0` = enter (before command), `1` = leave (after command).
#[inline]
pub fn encode_checkpoint_marker(op_id: u64, is_leave: bool) -> u64 {
    (op_id << 1) | u64::from(is_leave)
}

/// Decode a `vkCmdSetCheckpointNV` marker into `(op_id, is_leave)`.
/// Returns `None` if `marker == 0` or `op_id == 0`.
#[inline]
pub fn decode_checkpoint_marker(marker: u64) -> Option<(u64, bool)> {
    let op_id = marker >> 1;
    if op_id == 0 {
        None
    } else {
        Some((op_id, (marker & 1) != 0))
    }
}

#[derive(Clone, Debug)]
pub struct RecorderConfig {
    pub out_dir: PathBuf,
    pub spirv_cache_bytes: usize,
    pub spirv_disk_cache_dir: Option<PathBuf>,
    pub write_sqlite: bool,
    pub timeline_events_path: Option<PathBuf>,
    pub respect_layer_control: bool,
}

impl Default for RecorderConfig {
    fn default() -> Self {
        Self {
            out_dir: PathBuf::from("occam-fault"),
            spirv_cache_bytes: DEFAULT_SPIRV_CACHE_BYTES,
            spirv_disk_cache_dir: None,
            write_sqlite: false,
            timeline_events_path: None,
            respect_layer_control: false,
        }
    }
}

impl RecorderConfig {
    pub fn from_env() -> Self {
        let out_dir = std::env::var_os("OCCAM_FAULT_OUT")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("occam-fault"));
        let spirv_cache_bytes = std::env::var("OCCAM_FAULT_SPIRV_MEM_MB")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .map(|mb| mb.saturating_mul(1024 * 1024))
            .unwrap_or(DEFAULT_SPIRV_CACHE_BYTES);
        let spirv_disk_cache_dir =
            std::env::var_os("OCCAM_FAULT_SPIRV_CACHE_DIR").map(PathBuf::from);
        let write_sqlite = std::env::var_os("OCCAM_FAULT_SQLITE")
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        let timeline_events_path = std::env::var_os("OCCAM_TIMELINE_EVENTS").map(PathBuf::from);
        Self {
            out_dir,
            spirv_cache_bytes,
            spirv_disk_cache_dir,
            write_sqlite,
            timeline_events_path,
            respect_layer_control: true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShaderKind {
    Module,
    Object,
}

impl ShaderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ShaderKind::Module => "shader_module",
            ShaderKind::Object => "shader_object_ext",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ShaderMeta {
    pub handle: u64,
    pub device: u64,
    pub kind: ShaderKind,
    pub stage: u32,
    pub entry: String,
    pub blake3: String,
    pub code_size: usize,
    pub code_type: u32,
    pub destroyed: bool,
}

#[derive(Clone, Debug)]
pub struct PipelineStageInfo {
    pub stage: u32,
    pub shader_handle: u64,
    pub blake3: String,
    pub code_size: usize,
    pub entry: String,
}

#[derive(Clone, Debug)]
pub struct PipelineMeta {
    pub handle: u64,
    pub device: u64,
    pub bind_point: u32,
    pub stages: Vec<PipelineStageInfo>,
}

/// Strictly budget-capped FIFO cache of SPIR-V bytecode deduplicated by BLAKE3 hash.
/// Guarantees zero multi-GB RAM bloat even when 2,000+ huge shaders are loaded.
pub struct SpirvCache {
    max_bytes: usize,
    used_bytes: usize,
    disk_dir: Option<PathBuf>,
    order: VecDeque<String>,
    entries: HashMap<String, Vec<u8>>,
}

impl SpirvCache {
    pub fn new(max_bytes: usize, disk_dir: Option<PathBuf>) -> Self {
        Self {
            max_bytes,
            used_bytes: 0,
            disk_dir,
            order: VecDeque::new(),
            entries: HashMap::new(),
        }
    }

    pub fn insert(&mut self, hash: &str, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if let Some(dir) = &self.disk_dir {
            let path = dir.join(format!("{hash}.spv"));
            if !path.exists() && fs::create_dir_all(dir).is_ok() {
                let _ = fs::write(&path, bytes);
            }
        }
        if self.max_bytes == 0 || bytes.len() > self.max_bytes || self.entries.contains_key(hash) {
            return;
        }
        while self.used_bytes.saturating_add(bytes.len()) > self.max_bytes {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some(evicted) = self.entries.remove(&oldest) {
                self.used_bytes = self.used_bytes.saturating_sub(evicted.len());
            }
        }
        self.used_bytes += bytes.len();
        self.order.push_back(hash.to_owned());
        self.entries.insert(hash.to_owned(), bytes.to_vec());
    }

    pub fn get(&self, hash: &str) -> Option<Vec<u8>> {
        if let Some(b) = self.entries.get(hash) {
            return Some(b.clone());
        }
        if let Some(dir) = &self.disk_dir {
            let path = dir.join(format!("{hash}.spv"));
            if let Ok(b) = fs::read(&path) {
                return Some(b);
            }
        }
        None
    }

    pub fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }
}

#[derive(Clone, Copy, Debug)]
pub enum OpKind {
    Dispatch {
        groups: [u32; 3],
    },
    DispatchIndirect {
        buffer: u64,
        offset: u64,
    },
    DispatchBase {
        base: [u32; 3],
        groups: [u32; 3],
    },
    Draw {
        vertices: u32,
        instances: u32,
        first_vertex: u32,
        first_instance: u32,
    },
    DrawIndexed {
        indices: u32,
        instances: u32,
        first_index: u32,
        vertex_offset: i32,
        first_instance: u32,
    },
    DrawIndirect {
        buffer: u64,
        offset: u64,
        count: u32,
        stride: u32,
    },
    DrawIndexedIndirect {
        buffer: u64,
        offset: u64,
        count: u32,
        stride: u32,
    },
    DrawIndirectCount {
        buffer: u64,
        offset: u64,
        count_buffer: u64,
        count_offset: u64,
        max_count: u32,
        stride: u32,
    },
    DrawIndexedIndirectCount {
        buffer: u64,
        offset: u64,
        count_buffer: u64,
        count_offset: u64,
        max_count: u32,
        stride: u32,
    },
    DrawMeshTasks {
        groups: [u32; 3],
    },
    DrawMeshTasksIndirect {
        buffer: u64,
        offset: u64,
        count: u32,
        stride: u32,
    },
    DrawMeshTasksIndirectCount {
        buffer: u64,
        offset: u64,
        count_buffer: u64,
        count_offset: u64,
        max_count: u32,
        stride: u32,
    },
    CopyBuffer {
        src: u64,
        dst: u64,
        regions: u32,
        first_src_offset: u64,
        first_dst_offset: u64,
        first_size: u64,
    },
    CopyImage {
        src: u64,
        dst: u64,
        regions: u32,
    },
    CopyBufferToImage {
        src: u64,
        dst: u64,
        regions: u32,
    },
    CopyImageToBuffer {
        src: u64,
        dst: u64,
        regions: u32,
    },
    BlitImage {
        src: u64,
        dst: u64,
        regions: u32,
    },
    FillBuffer {
        dst: u64,
        offset: u64,
        size: u64,
        data: u32,
    },
    UpdateBuffer {
        dst: u64,
        offset: u64,
        size: u64,
    },
    ClearColorImage {
        image: u64,
    },
    ClearDepthStencilImage {
        image: u64,
    },
    ClearAttachments {
        attachment_count: u32,
        rect_count: u32,
    },
    PipelineBarrier {
        src_stage: u64,
        dst_stage: u64,
        memory_barriers: u32,
        buffer_barriers: u32,
        image_barriers: u32,
    },
}

impl OpKind {
    pub fn name(&self) -> &'static str {
        match self {
            OpKind::Dispatch { .. } => "vkCmdDispatch",
            OpKind::DispatchIndirect { .. } => "vkCmdDispatchIndirect",
            OpKind::DispatchBase { .. } => "vkCmdDispatchBase",
            OpKind::Draw { .. } => "vkCmdDraw",
            OpKind::DrawIndexed { .. } => "vkCmdDrawIndexed",
            OpKind::DrawIndirect { .. } => "vkCmdDrawIndirect",
            OpKind::DrawIndexedIndirect { .. } => "vkCmdDrawIndexedIndirect",
            OpKind::DrawIndirectCount { .. } => "vkCmdDrawIndirectCount",
            OpKind::DrawIndexedIndirectCount { .. } => "vkCmdDrawIndexedIndirectCount",
            OpKind::DrawMeshTasks { .. } => "vkCmdDrawMeshTasksEXT",
            OpKind::DrawMeshTasksIndirect { .. } => "vkCmdDrawMeshTasksIndirectEXT",
            OpKind::DrawMeshTasksIndirectCount { .. } => "vkCmdDrawMeshTasksIndirectCountEXT",
            OpKind::CopyBuffer { .. } => "vkCmdCopyBuffer",
            OpKind::CopyImage { .. } => "vkCmdCopyImage",
            OpKind::CopyBufferToImage { .. } => "vkCmdCopyBufferToImage",
            OpKind::CopyImageToBuffer { .. } => "vkCmdCopyImageToBuffer",
            OpKind::BlitImage { .. } => "vkCmdBlitImage",
            OpKind::FillBuffer { .. } => "vkCmdFillBuffer",
            OpKind::UpdateBuffer { .. } => "vkCmdUpdateBuffer",
            OpKind::ClearColorImage { .. } => "vkCmdClearColorImage",
            OpKind::ClearDepthStencilImage { .. } => "vkCmdClearDepthStencilImage",
            OpKind::ClearAttachments { .. } => "vkCmdClearAttachments",
            OpKind::PipelineBarrier { .. } => "vkCmdPipelineBarrier",
        }
    }

    pub fn is_compute(&self) -> bool {
        matches!(
            self,
            OpKind::Dispatch { .. } | OpKind::DispatchIndirect { .. } | OpKind::DispatchBase { .. }
        )
    }

    pub fn is_graphics(&self) -> bool {
        matches!(
            self,
            OpKind::Draw { .. }
                | OpKind::DrawIndexed { .. }
                | OpKind::DrawIndirect { .. }
                | OpKind::DrawIndexedIndirect { .. }
                | OpKind::DrawIndirectCount { .. }
                | OpKind::DrawIndexedIndirectCount { .. }
                | OpKind::DrawMeshTasks { .. }
                | OpKind::DrawMeshTasksIndirect { .. }
                | OpKind::DrawMeshTasksIndirectCount { .. }
        )
    }

    pub fn args_json(&self) -> serde_json::Value {
        match *self {
            OpKind::Dispatch { groups } => json!({"groups": groups}),
            OpKind::DispatchIndirect { buffer, offset } => {
                json!({"buffer": format!("0x{:x}", buffer), "offset": offset})
            }
            OpKind::DispatchBase { base, groups } => json!({"base": base, "groups": groups}),
            OpKind::Draw {
                vertices,
                instances,
                first_vertex,
                first_instance,
            } => json!({
                "vertices": vertices,
                "instances": instances,
                "first_vertex": first_vertex,
                "first_instance": first_instance
            }),
            OpKind::DrawIndexed {
                indices,
                instances,
                first_index,
                vertex_offset,
                first_instance,
            } => json!({
                "indices": indices,
                "instances": instances,
                "first_index": first_index,
                "vertex_offset": vertex_offset,
                "first_instance": first_instance
            }),
            OpKind::DrawIndirect {
                buffer,
                offset,
                count,
                stride,
            }
            | OpKind::DrawIndexedIndirect {
                buffer,
                offset,
                count,
                stride,
            }
            | OpKind::DrawMeshTasksIndirect {
                buffer,
                offset,
                count,
                stride,
            } => json!({
                "buffer": format!("0x{:x}", buffer),
                "offset": offset,
                "count": count,
                "stride": stride
            }),
            OpKind::DrawIndirectCount {
                buffer,
                offset,
                count_buffer,
                count_offset,
                max_count,
                stride,
            }
            | OpKind::DrawIndexedIndirectCount {
                buffer,
                offset,
                count_buffer,
                count_offset,
                max_count,
                stride,
            }
            | OpKind::DrawMeshTasksIndirectCount {
                buffer,
                offset,
                count_buffer,
                count_offset,
                max_count,
                stride,
            } => json!({
                "buffer": format!("0x{:x}", buffer),
                "offset": offset,
                "count_buffer": format!("0x{:x}", count_buffer),
                "count_offset": count_offset,
                "max_count": max_count,
                "stride": stride
            }),
            OpKind::DrawMeshTasks { groups } => json!({"groups": groups}),
            OpKind::CopyBuffer {
                src,
                dst,
                regions,
                first_src_offset,
                first_dst_offset,
                first_size,
            } => json!({
                "src": format!("0x{:x}", src),
                "dst": format!("0x{:x}", dst),
                "regions": regions,
                "first_src_offset": first_src_offset,
                "first_dst_offset": first_dst_offset,
                "first_size": first_size
            }),
            OpKind::CopyImage { src, dst, regions }
            | OpKind::CopyBufferToImage { src, dst, regions }
            | OpKind::CopyImageToBuffer { src, dst, regions }
            | OpKind::BlitImage { src, dst, regions } => json!({
                "src": format!("0x{:x}", src),
                "dst": format!("0x{:x}", dst),
                "regions": regions
            }),
            OpKind::FillBuffer {
                dst,
                offset,
                size,
                data,
            } => json!({
                "dst": format!("0x{:x}", dst),
                "offset": offset,
                "size": size,
                "data": format!("0x{:08x}", data)
            }),
            OpKind::UpdateBuffer { dst, offset, size } => {
                json!({"dst": format!("0x{:x}", dst), "offset": offset, "size": size})
            }
            OpKind::ClearColorImage { image } | OpKind::ClearDepthStencilImage { image } => {
                json!({"image": format!("0x{:x}", image)})
            }
            OpKind::ClearAttachments {
                attachment_count,
                rect_count,
            } => json!({"attachments": attachment_count, "rects": rect_count}),
            OpKind::PipelineBarrier {
                src_stage,
                dst_stage,
                memory_barriers,
                buffer_barriers,
                image_barriers,
            } => json!({
                "src_stage": pipeline_stage2_names(src_stage),
                "dst_stage": pipeline_stage2_names(dst_stage),
                "memory_barriers": memory_barriers,
                "buffer_barriers": buffer_barriers,
                "image_barriers": image_barriers
            }),
        }
    }
}

/// Compact inline snapshot of bound shader/pipeline/push/descriptor state (zero heap alloc!).
#[derive(Clone, Copy, Debug)]
pub struct BoundState {
    pub compute_pipeline: u64,
    pub graphics_pipeline: u64,
    /// Pairs of `(stage_bit, shader_object_handle)`.
    pub shader_objects: [(u32, u64); 8],
    pub shader_object_count: u8,
    pub push_bytes: [u8; MAX_PUSH_BYTES],
    pub push_len: u8,
    pub push_stages: u32,
    pub descriptor_buffers: [u64; 4],
    pub descriptor_buffer_count: u8,
}

impl Default for BoundState {
    fn default() -> Self {
        Self {
            compute_pipeline: 0,
            graphics_pipeline: 0,
            shader_objects: [(0, 0); 8],
            shader_object_count: 0,
            push_bytes: [0u8; MAX_PUSH_BYTES],
            push_len: 0,
            push_stages: 0,
            descriptor_buffers: [0u64; 4],
            descriptor_buffer_count: 0,
        }
    }
}

impl BoundState {
    pub fn bind_shader_object(&mut self, stage: u32, shader: u64) {
        let count = self.shader_object_count as usize;
        for slot in &mut self.shader_objects[..count] {
            if slot.0 == stage {
                slot.1 = shader;
                return;
            }
        }
        if count < self.shader_objects.len() {
            self.shader_objects[count] = (stage, shader);
            self.shader_object_count = (count + 1) as u8;
        }
    }

    pub fn update_push_constants(&mut self, stages: u32, offset: u32, data: &[u8]) {
        self.push_stages |= stages;
        let off = offset as usize;
        if off >= MAX_PUSH_BYTES {
            return;
        }
        let copy_len = data.len().min(MAX_PUSH_BYTES - off);
        self.push_bytes[off..off + copy_len].copy_from_slice(&data[..copy_len]);
        let end = (off + copy_len).min(MAX_PUSH_BYTES) as u8;
        if end > self.push_len {
            self.push_len = end;
        }
    }

    pub fn set_descriptor_buffers(&mut self, addresses: &[u64]) {
        let n = addresses.len().min(self.descriptor_buffers.len());
        self.descriptor_buffers[..n].copy_from_slice(&addresses[..n]);
        self.descriptor_buffer_count = n as u8;
    }
}

#[derive(Clone, Debug)]
pub struct OpRecord {
    pub op_id: u64,
    pub device: u64,
    pub cmd: u64,
    pub generation: u64,
    pub seq_in_cmd: u32,
    pub recorded_ns: u64,
    pub recorded_qpc: i64,
    pub kind: OpKind,
    pub bound: BoundState,
}

#[derive(Clone, Debug, Default)]
pub struct CmdBufferState {
    pub device: u64,
    pub generation: u64,
    pub recording: bool,
    pub seq_in_cmd: u32,
    pub bound: BoundState,
    pub op_ids: Vec<u64>,
    pub secondary: Vec<u64>,
}

#[derive(Clone, Debug)]
pub struct SubmitRecord {
    pub submit_id: u64,
    pub device: u64,
    pub queue: u64,
    pub api: &'static str,
    pub timestamp_ns: u64,
    pub ts_qpc: i64,
    pub tid: u32,
    pub command_buffers: Vec<(u64, u64)>,
    pub op_ids: Vec<u64>,
    pub result: i32,
}

#[derive(Clone, Debug)]
pub struct SparseBindRecord {
    pub sparse_bind_id: u64,
    pub seq: u64,
    pub submit_id: u64,
    pub device: u64,
    pub queue: u64,
    pub timestamp_ns: u64,
    pub ts_qpc: i64,
    pub tid: u32,
    pub fence: u64,
    pub bind_info_count: u32,
    pub buffer_bind_count: u32,
    pub image_opaque_bind_count: u32,
    pub image_bind_count: u32,
    pub unbind_count: u32,
    pub wait_semaphores: Vec<SparseSemaphoreOp>,
    pub signal_semaphores: Vec<SparseSemaphoreOp>,
    pub entries: Vec<SparseBindEntrySample>,
    pub result: i32,
}

#[derive(Clone, Debug)]
pub struct DeviceMeta {
    pub handle: u64,
    pub name: String,
    pub vendor_id: u32,
    pub device_id: u32,
    pub driver_version: u32,
    pub driver_info: String,
    pub api_version: u32,
    pub checkpoints_enabled: bool,
    pub device_fault_enabled: bool,
    pub aftermath_enabled: bool,
    pub memory_heaps: Vec<MemoryHeapMeta>,
    pub memory_types: Vec<MemoryTypeMeta>,
}

#[derive(Clone, Debug)]
pub struct QueueMeta {
    pub handle: u64,
    pub device: u64,
    pub family: u32,
    pub index: u32,
    pub checkpoint_stage_mask: u64,
}

pub struct FlightRecorder {
    pub config: RecorderConfig,
    start_qpc: i64,
    qpc_freq_hz: u64,
    timeline_sink: Option<fs::File>,
    timeline_line_buf: Vec<u8>,
    next_seq: u64,
    next_op_id: u64,
    next_submit_id: u64,
    next_sparse_bind_id: u64,
    total_oom_count: u64,
    pub address: AddressTracker,
    pub devices: HashMap<u64, DeviceMeta>,
    pub queues: HashMap<u64, QueueMeta>,
    pub shaders: HashMap<u64, ShaderMeta>,
    pub pipelines: HashMap<u64, PipelineMeta>,
    pub spirv_cache: SpirvCache,
    pub cmd_buffers: HashMap<u64, CmdBufferState>,
    op_ring: Vec<Option<OpRecord>>,
    pub submits: VecDeque<SubmitRecord>,
    pub sparse_binds: VecDeque<SparseBindRecord>,
    pub oom_events: Vec<OomEvent>,
}

#[cfg(windows)]
fn current_tid() -> u32 {
    unsafe extern "system" {
        fn GetCurrentThreadId() -> u32;
    }
    unsafe { GetCurrentThreadId() }
}

#[cfg(not(windows))]
fn current_tid() -> u32 {
    0
}

impl FlightRecorder {
    pub fn new(config: RecorderConfig) -> Self {
        let spirv_cache = SpirvCache::new(
            config.spirv_cache_bytes,
            config.spirv_disk_cache_dir.clone(),
        );
        Self {
            config,
            start_qpc: occam_timeline::qpc_now(),
            qpc_freq_hz: occam_timeline::qpc_freq(),
            timeline_sink: None,
            timeline_line_buf: Vec::with_capacity(256),
            next_seq: 0,
            next_op_id: 1,
            next_submit_id: 0,
            next_sparse_bind_id: 0,
            total_oom_count: 0,
            address: AddressTracker::default(),
            devices: HashMap::new(),
            queues: HashMap::new(),
            shaders: HashMap::new(),
            pipelines: HashMap::new(),
            spirv_cache,
            cmd_buffers: HashMap::new(),
            op_ring: Vec::new(),
            submits: VecDeque::new(),
            sparse_binds: VecDeque::new(),
            oom_events: Vec::new(),
        }
    }

    #[inline]
    pub fn now_qpc(&self) -> i64 {
        occam_timeline::qpc_now()
    }

    #[inline]
    pub fn now_ns(&self) -> u64 {
        let delta = self.now_qpc().saturating_sub(self.start_qpc).max(0);
        occam_timeline::qpc_delta_to_ns(delta, self.qpc_freq_hz).max(0) as u64
    }

    fn emit_timeline_event(&mut self, ev: timeline::LayerTimelineEvent, _flush: bool) {
        if self.config.respect_layer_control && !control::global_reader().is_armed() {
            return;
        }
        if self.timeline_sink.is_none() {
            let Some(path) = self.config.timeline_events_path.as_ref() else {
                return;
            };
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = fs::create_dir_all(parent);
            }
            let Ok(file) = fs::OpenOptions::new().create(true).append(true).open(path) else {
                return;
            };
            self.timeline_sink = Some(file);
        }
        if let Some(ref mut file) = self.timeline_sink {
            self.timeline_line_buf.clear();
            if serde_json::to_writer(&mut self.timeline_line_buf, &ev).is_ok() {
                self.timeline_line_buf.push(b'\n');
                let _ = file.write_all(&self.timeline_line_buf);
            }
        }
    }

    pub fn flush_timeline(&mut self) {
        if let Some(ref mut file) = self.timeline_sink {
            let _ = file.flush();
        }
    }

    pub fn on_queue_present(&mut self, queue: u64, swapchain_count: u32, result: i32) {
        let now = self.now_qpc();
        self.on_queue_present_timed(queue, swapchain_count, result, now, now);
    }

    pub fn on_queue_present_timed(
        &mut self,
        queue: u64,
        swapchain_count: u32,
        result: i32,
        enter_qpc: i64,
        exit_qpc: i64,
    ) {
        let dur_qpc = exit_qpc.saturating_sub(enter_qpc).max(0);
        self.emit_timeline_event(
            timeline::LayerTimelineEvent {
                ts_qpc: enter_qpc,
                dur_qpc: Some(dur_qpc),
                pid: std::process::id(),
                tid: current_tid(),
                category: "vk_present".to_string(),
                name: "vkQueuePresentKHR".to_string(),
                queue: Some(queue),
                submit_id: None,
                op_count: Some(swapchain_count as usize),
                result: Some(result),
                detail: None,
            },
            true,
        );
    }

    #[inline]
    fn bump_seq(&mut self) -> u64 {
        self.next_seq += 1;
        self.next_seq
    }

    pub fn current_submit_id(&self) -> u64 {
        self.next_submit_id
    }

    pub fn register_device(&mut self, meta: DeviceMeta) {
        let name = meta.name.clone();
        self.devices.insert(meta.handle, meta);
        let ts_qpc = self.now_qpc();
        self.emit_timeline_event(
            timeline::LayerTimelineEvent {
                ts_qpc,
                dur_qpc: None,
                pid: std::process::id(),
                tid: current_tid(),
                category: "vk_device".to_string(),
                name: "vkCreateDevice".to_string(),
                queue: None,
                submit_id: None,
                op_count: None,
                result: Some(0),
                detail: Some(name),
            },
            true,
        );
    }

    pub fn unregister_device(&mut self, device: u64) {
        let ts_qpc = self.now_qpc();
        self.emit_timeline_event(
            timeline::LayerTimelineEvent {
                ts_qpc,
                dur_qpc: None,
                pid: std::process::id(),
                tid: current_tid(),
                category: "vk_device".to_string(),
                name: "vkDestroyDevice".to_string(),
                queue: None,
                submit_id: None,
                op_count: None,
                result: Some(0),
                detail: Some(format!("0x{device:x}")),
            },
            true,
        );
        self.devices.remove(&device);
        self.queues.retain(|_, q| q.device != device);
        self.cmd_buffers.retain(|_, c| c.device != device);
        self.pipelines.retain(|_, p| p.device != device);
        self.shaders.retain(|_, s| s.device != device);
        self.address.clear_device(device);
    }

    pub fn register_queue(&mut self, meta: QueueMeta) {
        self.queues.insert(meta.handle, meta);
    }

    pub fn device_queues(&self, device: u64) -> Vec<QueueMeta> {
        self.queues
            .values()
            .filter(|q| q.device == device)
            .cloned()
            .collect()
    }

    pub fn set_debug_name(&mut self, handle: u64, name: String) {
        self.address.set_debug_name(handle, name);
    }

    // ---- Memory / Buffer / Image / Sparse ----

    pub fn on_allocate_memory(&mut self, device: u64, handle: u64, size: u64, memory_type: u32) {
        let seq = self.bump_seq();
        let ts = self.now_ns();
        self.address
            .on_allocate_memory(device, handle, size, memory_type, seq, ts);
    }

    pub fn on_free_memory(&mut self, handle: u64) {
        let seq = self.bump_seq();
        let ts = self.now_ns();
        let submit = self.next_submit_id;
        self.address.on_free_memory(handle, seq, submit, ts);
    }

    pub fn on_create_buffer(
        &mut self,
        device: u64,
        handle: u64,
        size: u64,
        usage: u32,
        flags: u32,
        sparse: bool,
    ) {
        let seq = self.bump_seq();
        let ts = self.now_ns();
        self.address.on_create_buffer(
            address::BufferCreate {
                device,
                handle,
                size,
                usage,
                flags,
                sparse,
            },
            seq,
            ts,
        );
    }

    pub fn on_buffer_device_address(&mut self, handle: u64, address: u64) {
        self.address.on_buffer_device_address(handle, address);
    }

    pub fn on_bind_buffer_memory(&mut self, handle: u64, memory: u64, memory_offset: u64) {
        let seq = self.bump_seq();
        let ts = self.now_ns();
        self.address
            .on_bind_buffer_memory(handle, memory, memory_offset, seq, ts);
    }

    pub fn on_destroy_buffer(&mut self, handle: u64) {
        let seq = self.bump_seq();
        let ts = self.now_ns();
        let submit = self.next_submit_id;
        self.address.on_destroy_buffer(handle, seq, submit, ts);
    }

    pub fn on_create_image(
        &mut self,
        device: u64,
        handle: u64,
        format: i32,
        extent: [u32; 3],
        usage: u32,
        flags: u32,
    ) {
        let seq = self.bump_seq();
        let ts = self.now_ns();
        self.address.on_create_image(
            address::ImageCreate {
                device,
                handle,
                format,
                extent,
                usage,
                flags,
            },
            seq,
            ts,
        );
    }

    pub fn on_bind_image_memory(&mut self, handle: u64, memory: u64, memory_offset: u64) {
        self.address
            .on_bind_image_memory(handle, memory, memory_offset);
    }

    pub fn on_destroy_image(&mut self, handle: u64) {
        let seq = self.bump_seq();
        let ts = self.now_ns();
        let submit = self.next_submit_id;
        self.address.on_destroy_image(handle, seq, submit, ts);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn on_sparse_buffer_bind(
        &mut self,
        queue: u64,
        buffer: u64,
        resource_offset: u64,
        size: u64,
        memory: u64,
        memory_offset: u64,
        flags: u32,
    ) {
        let seq = self.bump_seq();
        let ts = self.now_ns();
        let submit = self.next_submit_id;
        self.address.on_sparse_buffer_bind(
            queue,
            buffer,
            resource_offset,
            size,
            memory,
            memory_offset,
            flags,
            seq,
            submit,
            ts,
        );
    }

    pub fn on_sparse_image_unbind(
        &mut self,
        queue: u64,
        image: u64,
        opaque: bool,
        resource_offset: u64,
        size: u64,
    ) {
        let seq = self.bump_seq();
        let ts = self.now_ns();
        let submit = self.next_submit_id;
        self.address.on_sparse_image_unbind(
            queue,
            image,
            opaque,
            resource_offset,
            size,
            seq,
            submit,
            ts,
        );
    }

    /// Record a `vkQueueBindSparse` call into the bounded sparse-bind ring buffer.
    #[allow(clippy::too_many_arguments)]
    pub fn on_queue_bind_sparse(
        &mut self,
        device: u64,
        queue: u64,
        fence: u64,
        bind_info_count: u32,
        buffer_bind_count: u32,
        image_opaque_bind_count: u32,
        image_bind_count: u32,
        unbind_count: u32,
        wait_semaphores: Vec<SparseSemaphoreOp>,
        signal_semaphores: Vec<SparseSemaphoreOp>,
        mut entries: Vec<SparseBindEntrySample>,
        result: i32,
        enter_qpc: i64,
        exit_qpc: i64,
    ) -> u64 {
        let seq = self.bump_seq();
        self.next_sparse_bind_id += 1;
        let sparse_bind_id = self.next_sparse_bind_id;
        let submit_id = self.next_submit_id;
        let tid = current_tid();
        let ts_ns = occam_timeline::qpc_delta_to_ns(
            enter_qpc.saturating_sub(self.start_qpc).max(0),
            self.qpc_freq_hz,
        )
        .max(0) as u64;

        // Enrich sample entries with BDA base VA and debug names from AddressTracker.
        for e in &mut entries {
            if e.debug_name.is_none() {
                e.debug_name = self.address.debug_names.get(&e.resource).cloned();
            }
            if e.kind == "buffer"
                && e.va_start.is_none()
                && let Some(buf) = self.address.buffers.get(&e.resource)
            {
                if e.debug_name.is_none() {
                    e.debug_name = buf.debug_name.clone();
                }
                if let Some(bda) = buf.bda {
                    let va = bda.saturating_add(e.resource_offset);
                    e.va_start = Some(va);
                    e.va_start_hex = Some(format!("0x{va:x}"));
                }
            }
        }

        if self.sparse_binds.len() >= MAX_RECENT_SPARSE_BINDS {
            self.sparse_binds.pop_front();
        }
        self.sparse_binds.push_back(SparseBindRecord {
            sparse_bind_id,
            seq,
            submit_id,
            device,
            queue,
            timestamp_ns: ts_ns,
            ts_qpc: enter_qpc,
            tid,
            fence,
            bind_info_count,
            buffer_bind_count,
            image_opaque_bind_count,
            image_bind_count,
            unbind_count,
            wait_semaphores,
            signal_semaphores,
            entries,
            result,
        });

        let dur_qpc = exit_qpc.saturating_sub(enter_qpc).max(0);
        self.emit_timeline_event(
            timeline::LayerTimelineEvent {
                ts_qpc: enter_qpc,
                dur_qpc: Some(dur_qpc),
                pid: std::process::id(),
                tid,
                category: "vk_sparse".to_string(),
                name: "vkQueueBindSparse".to_string(),
                queue: Some(queue),
                submit_id: Some(submit_id),
                op_count: Some(
                    (buffer_bind_count + image_opaque_bind_count + image_bind_count) as usize,
                ),
                result: Some(result),
                detail: Some(format!(
                    "sb#{sparse_bind_id} buf={buffer_bind_count} img_opq={image_opaque_bind_count} img={image_bind_count} unbinds={unbind_count}"
                )),
            },
            result != 0,
        );

        sparse_bind_id
    }

    /// Build an `OomReport` for a failed `vkAllocateMemory` call, record it in `oom_events`,
    /// and atomically write `oom_report.json` in `self.config.out_dir`.
    pub fn capture_and_write_oom(
        &mut self,
        device: u64,
        raw: &RawOomInfo,
    ) -> Result<(OomReport, PathBuf)> {
        let report = self.build_oom_report(device, raw);
        let path = write_oom_report_atomic(&self.config.out_dir, &report)?;
        Ok((report, path))
    }

    pub fn build_oom_report(&mut self, device: u64, raw: &RawOomInfo) -> OomReport {
        self.total_oom_count += 1;
        let oom_seq = self.total_oom_count;
        let oom_qpc = self.now_qpc();
        let tid = current_tid();
        let oom_ns = occam_timeline::qpc_delta_to_ns(
            oom_qpc.saturating_sub(self.start_qpc).max(0),
            self.qpc_freq_hz,
        )
        .max(0) as u64;
        let uptime_ms = (oom_ns as f64) / 1_000_000.0;
        let unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        let dev_meta = self.devices.get(&device);
        let device_summary = dev_meta
            .map(|d| DeviceSummary {
                handle: d.handle,
                handle_hex: format!("0x{:x}", d.handle),
                name: d.name.clone(),
                vendor_id: d.vendor_id,
                device_id: d.device_id,
                driver_version: d.driver_version,
                driver_info: d.driver_info.clone(),
                api_version: d.api_version,
                checkpoints_enabled: d.checkpoints_enabled,
                device_fault_enabled: d.device_fault_enabled,
                aftermath_enabled: d.aftermath_enabled,
            })
            .unwrap_or_else(|| DeviceSummary {
                handle: device,
                handle_hex: format!("0x{:x}", device),
                name: "unknown".into(),
                vendor_id: 0,
                device_id: 0,
                driver_version: 0,
                driver_info: String::new(),
                api_version: 0,
                checkpoints_enabled: false,
                device_fault_enabled: false,
                aftermath_enabled: false,
            });

        let mem_type_heaps: Vec<(u32, Vec<String>)> = dev_meta
            .map(|d| {
                d.memory_types
                    .iter()
                    .map(|mt| (mt.heap_index, mt.property_flags.clone()))
                    .collect()
            })
            .unwrap_or_default();

        let memory_types = self.address.memory_type_breakdown(device, &mem_type_heaps);
        let largest_live_allocations =
            self.address
                .largest_live_memories(device, &mem_type_heaps, 16);
        let total_live_allocs: u64 = memory_types.iter().map(|m| m.live_count).sum();
        let total_live_bytes: u64 = memory_types.iter().map(|m| m.live_bytes).sum();

        // Aggregate tracked live count & bytes per heapIndex.
        let mut tracked_by_heap: HashMap<u32, (u64, u64)> = HashMap::new();
        for mt in &memory_types {
            if let Some(hi) = mt.heap_index {
                let entry = tracked_by_heap.entry(hi).or_insert((0, 0));
                entry.0 = entry.0.saturating_add(mt.live_count);
                entry.1 = entry.1.saturating_add(mt.live_bytes);
            }
        }

        let heaps: Vec<MemoryHeapBudget> = if !raw.heap_budgets.is_empty() {
            raw.heap_budgets
                .iter()
                .map(|hb| {
                    let (cnt, bytes) = tracked_by_heap
                        .get(&hb.heap_index)
                        .copied()
                        .unwrap_or((0, 0));
                    MemoryHeapBudget {
                        heap_index: hb.heap_index,
                        size: hb.size,
                        device_local: hb.device_local,
                        budget_queried: hb.budget_queried,
                        usage: hb.usage,
                        budget: hb.budget,
                        tracked_live_count: cnt,
                        tracked_live_bytes: bytes,
                    }
                })
                .collect()
        } else if let Some(d) = dev_meta {
            d.memory_heaps
                .iter()
                .map(|h| {
                    let (cnt, bytes) = tracked_by_heap
                        .get(&h.heap_index)
                        .copied()
                        .unwrap_or((0, 0));
                    MemoryHeapBudget {
                        heap_index: h.heap_index,
                        size: h.size,
                        device_local: h.device_local,
                        budget_queried: false,
                        usage: None,
                        budget: None,
                        tracked_live_count: cnt,
                        tracked_live_bytes: bytes,
                    }
                })
                .collect()
        } else {
            Vec::new()
        };

        let (req_heap_index, req_flags) = mem_type_heaps
            .get(raw.memory_type_index as usize)
            .map(|(h, f)| (Some(*h), f.clone()))
            .unwrap_or((None, Vec::new()));

        let vk_result_name = vk_oom_result_name(raw.vk_result).to_string();
        let win32_last_error_hex = raw.win32_last_error.map(|e| format!("0x{e:08x}"));
        let nt_last_status_hex = raw.nt_last_status.map(|s| format!("0x{s:08x}"));

        if self.oom_events.len() < MAX_OOM_EVENTS {
            self.oom_events.push(OomEvent {
                oom_seq,
                ts_qpc: oom_qpc,
                tid,
                uptime_ms,
                vk_result: raw.vk_result,
                vk_result_name: vk_result_name.clone(),
                allocation_size: raw.allocation_size,
                memory_type_index: raw.memory_type_index,
                heap_index: req_heap_index,
                win32_last_error: raw.win32_last_error,
                win32_last_error_hex: win32_last_error_hex.clone(),
                nt_last_status: raw.nt_last_status,
                nt_last_status_hex: nt_last_status_hex.clone(),
                total_live_allocs,
                total_live_bytes,
            });
        }

        self.emit_timeline_event(
            timeline::LayerTimelineEvent {
                ts_qpc: oom_qpc,
                dur_qpc: None,
                pid: std::process::id(),
                tid,
                category: "vk_oom".to_string(),
                name: "vkAllocateMemory".to_string(),
                queue: None,
                submit_id: Some(self.next_submit_id),
                op_count: Some(total_live_allocs as usize),
                result: Some(raw.vk_result),
                detail: Some(format!(
                    "{vk_result_name} size={} mt={} heap={:?} win32={:?} nt={:?}",
                    raw.allocation_size,
                    raw.memory_type_index,
                    req_heap_index,
                    win32_last_error_hex,
                    nt_last_status_hex
                )),
            },
            true,
        );

        OomReport {
            schema_version: REPORT_SCHEMA_VERSION,
            timestamp_unix_ms: unix_ms,
            qpc_freq_hz: self.qpc_freq_hz,
            oom_qpc,
            pid: std::process::id(),
            tid,
            uptime_ms,
            oom_count: oom_seq,
            vk_result: raw.vk_result,
            vk_result_name,
            allocation_size: raw.allocation_size,
            memory_type_index: raw.memory_type_index,
            heap_index: req_heap_index,
            memory_type_flags: req_flags,
            allocate_flags: raw.allocate_flags,
            dedicated_buffer: raw.dedicated_buffer.map(|b| format!("0x{b:x}")),
            dedicated_image: raw.dedicated_image.map(|i| format!("0x{i:x}")),
            win32_last_error: raw.win32_last_error,
            win32_last_error_hex,
            nt_last_status: raw.nt_last_status,
            nt_last_status_hex,
            device: device_summary,
            heaps,
            memory_types,
            total_live_allocs,
            total_live_bytes,
            largest_live_allocations,
            caller_stack: raw.caller_stack.clone(),
        }
    }

    // ---- Shaders & Pipelines ----

    #[allow(clippy::too_many_arguments)]
    pub fn on_create_shader(
        &mut self,
        device: u64,
        handle: u64,
        kind: ShaderKind,
        stage: u32,
        entry: String,
        code_type: u32,
        code: &[u8],
    ) -> String {
        let hash = blake3::hash(code).to_hex().to_string();
        self.spirv_cache.insert(&hash, code);
        if self.shaders.len() >= MAX_TRACKED_SHADERS {
            self.shaders.retain(|_, s| !s.destroyed);
        }
        self.shaders.insert(
            handle,
            ShaderMeta {
                handle,
                device,
                kind,
                stage,
                entry,
                blake3: hash.clone(),
                code_size: code.len(),
                code_type,
                destroyed: false,
            },
        );
        hash
    }

    pub fn on_destroy_shader(&mut self, handle: u64) {
        if let Some(s) = self.shaders.get_mut(&handle) {
            s.destroyed = true;
        }
    }

    pub fn on_create_pipeline(
        &mut self,
        device: u64,
        handle: u64,
        bind_point: u32,
        stages: Vec<(u32, u64, String)>,
    ) {
        let resolved: Vec<PipelineStageInfo> = stages
            .into_iter()
            .map(|(stage, shader_handle, entry)| {
                if let Some(meta) = self.shaders.get(&shader_handle) {
                    PipelineStageInfo {
                        stage,
                        shader_handle,
                        blake3: meta.blake3.clone(),
                        code_size: meta.code_size,
                        entry,
                    }
                } else {
                    PipelineStageInfo {
                        stage,
                        shader_handle,
                        blake3: String::new(),
                        code_size: 0,
                        entry,
                    }
                }
            })
            .collect();
        self.pipelines.insert(
            handle,
            PipelineMeta {
                handle,
                device,
                bind_point,
                stages: resolved,
            },
        );
    }

    pub fn on_destroy_pipeline(&mut self, handle: u64) {
        self.pipelines.remove(&handle);
    }

    // ---- Command Buffers & Operations ----

    pub fn on_allocate_command_buffers(&mut self, device: u64, cmds: &[u64]) {
        for &cmd in cmds {
            self.cmd_buffers.insert(
                cmd,
                CmdBufferState {
                    device,
                    ..Default::default()
                },
            );
        }
    }

    pub fn on_free_command_buffers(&mut self, cmds: &[u64]) {
        for &cmd in cmds {
            self.cmd_buffers.remove(&cmd);
        }
    }

    pub fn on_begin_command_buffer(&mut self, device: u64, cmd: u64) {
        let state = self.cmd_buffers.entry(cmd).or_default();
        state.device = device;
        state.generation += 1;
        state.recording = true;
        state.seq_in_cmd = 0;
        state.bound = BoundState::default();
        state.op_ids.clear();
        state.secondary.clear();
    }

    pub fn on_end_command_buffer(&mut self, cmd: u64) {
        if let Some(state) = self.cmd_buffers.get_mut(&cmd) {
            state.recording = false;
        }
    }

    pub fn on_reset_command_buffer(&mut self, cmd: u64) {
        if let Some(state) = self.cmd_buffers.get_mut(&cmd) {
            state.recording = false;
            state.seq_in_cmd = 0;
            state.bound = BoundState::default();
            state.op_ids.clear();
            state.secondary.clear();
        }
    }

    pub fn on_bind_pipeline(&mut self, cmd: u64, bind_point: u32, pipeline: u64) {
        let state = self.cmd_buffers.entry(cmd).or_default();
        match bind_point {
            0 => state.bound.graphics_pipeline = pipeline,
            1 => state.bound.compute_pipeline = pipeline,
            _ => {}
        }
    }

    pub fn on_bind_shaders(&mut self, cmd: u64, stages: &[u32], shaders: &[u64]) {
        let state = self.cmd_buffers.entry(cmd).or_default();
        for (&st, &sh) in stages.iter().zip(shaders.iter()) {
            state.bound.bind_shader_object(st, sh);
        }
    }

    pub fn on_push_constants(&mut self, cmd: u64, stages: u32, offset: u32, data: &[u8]) {
        let state = self.cmd_buffers.entry(cmd).or_default();
        state.bound.update_push_constants(stages, offset, data);
    }

    pub fn on_bind_descriptor_buffers(&mut self, cmd: u64, addresses: &[u64]) {
        let state = self.cmd_buffers.entry(cmd).or_default();
        state.bound.set_descriptor_buffers(addresses);
    }

    pub fn on_execute_commands(&mut self, primary: u64, secondaries: &[u64]) {
        let state = self.cmd_buffers.entry(primary).or_default();
        state.secondary.extend_from_slice(secondaries);
    }

    /// Record a GPU operation and return its `op_id` for `vkCmdSetCheckpointNV` stamping.
    pub fn record_op(&mut self, device: u64, cmd: u64, kind: OpKind) -> u64 {
        let op_id = self.next_op_id;
        self.next_op_id += 1;
        let ts_qpc = self.now_qpc();
        let ts = occam_timeline::qpc_delta_to_ns(
            ts_qpc.saturating_sub(self.start_qpc).max(0),
            self.qpc_freq_hz,
        )
        .max(0) as u64;

        let (generation, seq_in_cmd, bound) = {
            let state = self.cmd_buffers.entry(cmd).or_default();
            if state.device == 0 {
                state.device = device;
            }
            state.seq_in_cmd += 1;
            // Cap per-CB op_ids vector so a pathological mega-CB never blows memory.
            if state.op_ids.len() < OP_RING_CAPACITY {
                state.op_ids.push(op_id);
            }
            (state.generation, state.seq_in_cmd, state.bound)
        };

        let rec = OpRecord {
            op_id,
            device,
            cmd,
            generation,
            seq_in_cmd,
            recorded_ns: ts,
            recorded_qpc: ts_qpc,
            kind,
            bound,
        };
        let slot = (op_id as usize) & (OP_RING_CAPACITY - 1);
        if self.op_ring.len() < OP_RING_CAPACITY {
            self.op_ring.resize(OP_RING_CAPACITY, None);
        }
        self.op_ring[slot] = Some(rec);
        op_id
    }

    pub fn get_op(&self, op_id: u64) -> Option<&OpRecord> {
        if self.op_ring.is_empty() || op_id == 0 {
            return None;
        }
        let slot = (op_id as usize) & (OP_RING_CAPACITY - 1);
        self.op_ring
            .get(slot)
            .and_then(|o| o.as_ref())
            .filter(|o| o.op_id == op_id)
    }

    pub fn on_queue_submit(
        &mut self,
        device: u64,
        queue: u64,
        api: &'static str,
        command_buffers: &[u64],
        result: i32,
    ) -> u64 {
        let now = self.now_qpc();
        self.on_queue_submit_timed(device, queue, api, command_buffers, result, now, now)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn on_queue_submit_timed(
        &mut self,
        device: u64,
        queue: u64,
        api: &'static str,
        command_buffers: &[u64],
        result: i32,
        enter_qpc: i64,
        exit_qpc: i64,
    ) -> u64 {
        self.next_submit_id += 1;
        let submit_id = self.next_submit_id;
        let ts_qpc = enter_qpc;
        let dur_qpc = exit_qpc.saturating_sub(enter_qpc).max(0);
        let ts = occam_timeline::qpc_delta_to_ns(
            ts_qpc.saturating_sub(self.start_qpc).max(0),
            self.qpc_freq_hz,
        )
        .max(0) as u64;
        let tid = current_tid();

        let mut cb_refs = Vec::with_capacity(command_buffers.len());
        let mut op_ids = Vec::new();
        let mut stack: Vec<u64> = command_buffers.iter().rev().copied().collect();
        let mut visited = HashSet::new();
        while let Some(cb) = stack.pop() {
            if !visited.insert(cb) {
                continue;
            }
            if let Some(st) = self.cmd_buffers.get(&cb) {
                cb_refs.push((cb, st.generation));
                let remain = 4096usize.saturating_sub(op_ids.len());
                if remain > 0 {
                    let take = st.op_ids.len().min(remain);
                    op_ids.extend_from_slice(&st.op_ids[..take]);
                }
                for &sec in st.secondary.iter().rev() {
                    stack.push(sec);
                }
            } else {
                cb_refs.push((cb, 0));
            }
        }

        let op_count = op_ids.len();
        if self.submits.len() >= MAX_RECENT_SUBMITS {
            self.submits.pop_front();
        }
        self.submits.push_back(SubmitRecord {
            submit_id,
            device,
            queue,
            api,
            timestamp_ns: ts,
            ts_qpc,
            tid,
            command_buffers: cb_refs,
            op_ids,
            result,
        });
        let should_flush = result != 0 || (submit_id & 0x0F) == 0;
        self.emit_timeline_event(
            timeline::LayerTimelineEvent {
                ts_qpc,
                dur_qpc: Some(dur_qpc),
                pid: std::process::id(),
                tid,
                category: "vk_submit".to_string(),
                name: api.to_string(),
                queue: Some(queue),
                submit_id: Some(submit_id),
                op_count: Some(op_count),
                result: Some(result),
                detail: None,
            },
            should_flush,
        );
        submit_id
    }

    /// Format a concise human-readable description for a 64-bit `vkCmdSetCheckpointNV` marker token
    /// (used by Aftermath's `resolve_marker_cb` during crash-dump generation).
    pub fn describe_checkpoint_marker(&self, marker_raw: u64) -> Option<String> {
        let (op_id, is_leave) = decode_checkpoint_marker(marker_raw)?;
        let phase = if is_leave { "leave" } else { "enter" };
        let Some(rec) = self.get_op(op_id) else {
            return Some(format!("op#{op_id}({phase})"));
        };
        let mut s = format!(
            "op#{op_id}({phase}) {} {}",
            rec.kind.name(),
            rec.kind.args_json()
        );
        let mut sh_labels = Vec::new();
        for &(stage, handle) in &rec.bound.shader_objects[..rec.bound.shader_object_count as usize]
        {
            if handle == 0 {
                continue;
            }
            if let Some(meta) = self.shaders.get(&handle) {
                let dn = self
                    .address
                    .debug_names
                    .get(&handle)
                    .map(|n| format!("'{n}'"))
                    .unwrap_or_else(|| meta.blake3[..meta.blake3.len().min(10)].to_string());
                sh_labels.push(format!("{}:{dn}({})", shader_stage_name(stage), meta.entry));
            }
        }
        let bound_pipe = if rec.kind.is_compute() {
            rec.bound.compute_pipeline
        } else if rec.kind.is_graphics() {
            rec.bound.graphics_pipeline
        } else {
            0
        };
        if sh_labels.is_empty()
            && bound_pipe != 0
            && let Some(pipe) = self.pipelines.get(&bound_pipe)
        {
            for st in &pipe.stages {
                let dn = self
                    .address
                    .debug_names
                    .get(&st.shader_handle)
                    .map(|n| format!("'{n}'"))
                    .unwrap_or_else(|| st.blake3[..st.blake3.len().min(10)].to_string());
                sh_labels.push(format!(
                    "{}:{dn}({})",
                    shader_stage_name(st.stage),
                    st.entry
                ));
            }
        }
        if !sh_labels.is_empty() {
            s.push_str(" shaders=[");
            s.push_str(&sh_labels.join(","));
            s.push(']');
        }
        Some(s)
    }

    // ---- Fault Report Construction ----

    pub fn build_and_write_fault_report(
        &self,
        device: u64,
        trigger_api: &str,
        trigger_queue: Option<u64>,
        raw_fault: &RawDeviceFault,
        raw_queues: &[RawQueueCheckpoints],
    ) -> Result<(FaultReport, PathBuf)> {
        self.build_and_write_fault_report_with_aftermath(
            device,
            trigger_api,
            trigger_queue,
            raw_fault,
            raw_queues,
            None,
        )
    }

    pub fn build_and_write_fault_report_with_aftermath(
        &self,
        device: u64,
        trigger_api: &str,
        trigger_queue: Option<u64>,
        raw_fault: &RawDeviceFault,
        raw_queues: &[RawQueueCheckpoints],
        aftermath: Option<aftermath::AftermathReportSection>,
    ) -> Result<(FaultReport, PathBuf)> {
        let mut report =
            self.build_fault_report(device, trigger_api, trigger_queue, raw_fault, raw_queues);
        report.aftermath = aftermath;

        // Dump vendor binary if present.
        let mut vendor_bin_path: Option<PathBuf> = None;
        if !raw_fault.vendor_binary.is_empty() {
            let _ = fs::create_dir_all(&self.config.out_dir);
            let bin_path = self.config.out_dir.join("vendor_fault.bin");
            if fs::write(&bin_path, &raw_fault.vendor_binary).is_ok() {
                report.device_fault.vendor_binary_path = Some(bin_path.display().to_string());
                vendor_bin_path = Some(bin_path);
            }
        }

        // Dump SPIR-V ONLY for active in-flight / faulting shaders (never bulk-dump all shaders).
        let mut dumped_paths: HashMap<String, String> = HashMap::new();
        let shader_dir = self.config.out_dir.join("shaders");
        for op in &mut report.in_flight_ops {
            for sh in &mut op.shaders {
                if sh.blake3.is_empty() {
                    continue;
                }
                if let Some(path) = dumped_paths.get(&sh.blake3) {
                    sh.dumped_spirv_path = Some(path.clone());
                    continue;
                }
                if let Some(bytes) = self.spirv_cache.get(&sh.blake3)
                    && fs::create_dir_all(&shader_dir).is_ok()
                {
                    let spv_path = shader_dir.join(format!("{}.spv", sh.blake3));
                    if fs::write(&spv_path, &bytes).is_ok() {
                        let s = spv_path.display().to_string();
                        dumped_paths.insert(sh.blake3.clone(), s.clone());
                        sh.dumped_spirv_path = Some(s);
                    }
                }
            }
        }

        // Even under --no-aftermath, NVIDIA's VK_EXT_device_fault vendor_fault.bin embeds a full
        // .nv-gpudmp after its 56-byte VkDeviceFaultVendorBinaryHeaderVersionOneEXT header.
        // Auto-decode it if Aftermath capture didn't already populate dumps.
        if report.aftermath.as_ref().is_none_or(|a| a.dumps.is_empty())
            && aftermath::strip_vk_vendor_fault_header(&raw_fault.vendor_binary).is_some()
        {
            let spv_opt = if shader_dir.is_dir() {
                Some(shader_dir.as_path())
            } else {
                None
            };
            if let Ok(mut decoded) =
                aftermath::decode_crash_dump_bytes(&raw_fault.vendor_binary, spv_opt, None)
            {
                if let Some(ref p) = vendor_bin_path {
                    decoded.dump_path = Some(p.display().to_string());
                }
                let dll_path = decoded.dll_path.clone();
                report.aftermath = Some(aftermath::AftermathReportSection {
                    enabled: false,
                    dll_path,
                    output_dir: Some(self.config.out_dir.display().to_string()),
                    status: "DecodedFromVkDeviceFaultVendorBinary".into(),
                    waited_ms: 0,
                    nvdbg_count: 0,
                    registered_spirv_count: dumped_paths.len(),
                    dumps: vec![decoded],
                });
            }
        }

        let path = write_report_atomic(&self.config.out_dir, &report)?;
        if self.config.write_sqlite {
            let _ = write_sqlite_snapshot(&self.config.out_dir, &report);
        }
        Ok((report, path))
    }

    pub fn build_fault_report(
        &self,
        device: u64,
        trigger_api: &str,
        trigger_queue: Option<u64>,
        raw_fault: &RawDeviceFault,
        raw_queues: &[RawQueueCheckpoints],
    ) -> FaultReport {
        let fault_qpc = self.now_qpc();
        let fault_ns = occam_timeline::qpc_delta_to_ns(
            fault_qpc.saturating_sub(self.start_qpc).max(0),
            self.qpc_freq_hz,
        )
        .max(0) as u64;
        let unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        // Build op_id -> (submit_id, queue) map from recent submits (newest wins if CB resubmitted).
        let mut op_submit: HashMap<u64, (u64, u64)> = HashMap::new();
        for sub in &self.submits {
            for &op_id in &sub.op_ids {
                op_submit.insert(op_id, (sub.submit_id, sub.queue));
            }
        }

        // Correlate per-queue hardware checkpoints.
        let mut queue_reports = Vec::new();
        let mut in_flight_ids: Vec<u64> = Vec::new();
        let mut completed_ids: Vec<u64> = Vec::new();

        for rq in raw_queues {
            let mut entries = Vec::with_capacity(rq.checkpoints.len());
            let mut max_enter_any: Option<u64> = None;
            let mut max_top_op: Option<u64> = None;
            let mut bottom_enter: Option<u64> = None;
            let mut bottom_leave: Option<u64> = None;
            let mut active_enter_set: HashSet<u64> = HashSet::new();
            let mut completed_leave_set: HashSet<u64> = HashSet::new();

            const STAGE_TOP_OF_PIPE: u64 = 0x0001;
            const STAGE_BOTTOM_OF_PIPE: u64 = 0x2000;

            for cp in &rq.checkpoints {
                let stages = pipeline_stage2_names(cp.stage_mask);
                let is_top_only = (cp.stage_mask & STAGE_TOP_OF_PIPE) != 0
                    && (cp.stage_mask & !STAGE_TOP_OF_PIPE) == 0;
                let is_bottom = (cp.stage_mask & STAGE_BOTTOM_OF_PIPE) != 0;

                let (op_id, phase) = match decode_checkpoint_marker(cp.marker_raw) {
                    Some((id, is_leave)) => {
                        if is_top_only {
                            max_top_op = Some(max_top_op.map_or(id, |m| m.max(id)));
                        }
                        if is_leave {
                            // A LEAVE marker at TOP_OF_PIPE only means the front-end fetched past
                            // the op, NOT that the GPU finished executing it!
                            if is_bottom {
                                completed_leave_set.insert(id);
                                bottom_leave = Some(bottom_leave.map_or(id, |m| m.max(id)));
                            } else if !is_top_only {
                                // Shader/transfer stage leave implies execution reached end of that stage.
                                max_top_op = Some(max_top_op.map_or(id, |m| m.max(id)));
                            }
                            (Some(id), "leave".to_string())
                        } else {
                            if is_bottom {
                                bottom_enter = Some(bottom_enter.map_or(id, |m| m.max(id)));
                            }
                            active_enter_set.insert(id);
                            max_enter_any = Some(max_enter_any.map_or(id, |m| m.max(id)));
                            (Some(id), "enter".to_string())
                        }
                    }
                    None => (None, "external_or_null".to_string()),
                };
                let op = op_id.and_then(|id| self.build_op_detail(id, &op_submit));
                entries.push(CheckpointEntry {
                    stage_mask: cp.stage_mask,
                    stages,
                    marker_raw: cp.marker_raw,
                    op_id,
                    phase,
                    op,
                });
            }

            // Determine exact in-flight op IDs for this queue:
            // 1. If BOTTOM_OF_PIPE is at `op#K(enter)` (not `leave`), `op#K` entered execution and
            //    NEVER retired -> `op#K` is definitively in-flight!
            // 2. Any op with an ENTER marker whose LEAVE has NOT reached BOTTOM_OF_PIPE.
            // 3. Any submitted op strictly after `last_completed` and up to `max(max_top_op, max_enter_any)`.
            let mut q_in_flight: Vec<u64> = active_enter_set
                .iter()
                .copied()
                .filter(|id| !completed_leave_set.contains(id))
                .collect();
            if let Some(id) = bottom_enter
                && !completed_leave_set.contains(&id)
                && !q_in_flight.contains(&id)
            {
                q_in_flight.push(id);
            }
            q_in_flight.sort_unstable();

            // Determine last_completed_op_id:
            // - If BOTTOM_OF_PIPE reached `op#L(leave)`, `L` completed.
            // - Else if BOTTOM_OF_PIPE reached `op#K(enter)`, the previous op on this queue completed.
            let last_completed = bottom_leave
                .or_else(|| bottom_enter.and_then(|k| self.prev_op_before_on_queue(rq.queue, k)));

            let furthest_started = match (max_top_op, max_enter_any) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };
            if let Some(hi) = furthest_started {
                let lo = last_completed.unwrap_or(0);
                if hi > lo {
                    for sub in self.submits.iter().rev() {
                        if sub.queue != rq.queue {
                            continue;
                        }
                        for &id in &sub.op_ids {
                            if id > lo && id <= hi && !q_in_flight.contains(&id) {
                                q_in_flight.push(id);
                            }
                        }
                        if q_in_flight.len() >= 16 {
                            break;
                        }
                    }
                    q_in_flight.sort_unstable();
                    q_in_flight.truncate(16);
                }
            }
            if q_in_flight.is_empty()
                && let Some(last_done) = last_completed
                && let Some(next_op) = self.next_op_after_on_queue(rq.queue, last_done)
            {
                q_in_flight.push(next_op);
            }

            for &id in &q_in_flight {
                if !in_flight_ids.contains(&id) {
                    in_flight_ids.push(id);
                }
            }
            if let Some(done) = last_completed
                && !completed_ids.contains(&done)
            {
                completed_ids.push(done);
            }

            queue_reports.push(QueueCheckpointReport {
                queue: rq.queue,
                queue_hex: format!("0x{:x}", rq.queue),
                family: rq.family,
                index: rq.index,
                queried: rq.queried,
                checkpoints: entries,
                in_flight_op_ids: q_in_flight,
                last_completed_op_id: last_completed,
            });
        }

        // If checkpoints weren't available or returned empty, fall back to the most recent submitted ops
        // on the triggering queue (or device) so the report still identifies likely culprits.
        let in_flight_ops: Vec<OpDetail> = in_flight_ids
            .iter()
            .filter_map(|&id| self.build_op_detail(id, &op_submit))
            .collect();
        let last_completed_ops: Vec<OpDetail> = completed_ids
            .iter()
            .filter_map(|&id| self.build_op_detail(id, &op_submit))
            .collect();

        // Collect last 16 submitted ops leading up to the fault.
        let mut recent_op_ids: Vec<u64> = Vec::new();
        for sub in self.submits.iter().rev() {
            if sub.device != device {
                continue;
            }
            for &id in sub.op_ids.iter().rev() {
                recent_op_ids.push(id);
                if recent_op_ids.len() >= 16 {
                    break;
                }
            }
            if recent_op_ids.len() >= 16 {
                break;
            }
        }
        recent_op_ids.reverse();
        let recent_ops: Vec<OpDetail> = recent_op_ids
            .iter()
            .filter_map(|&id| self.build_op_detail(id, &op_submit))
            .collect();

        // Reverse-lookup every faulting VA + check push-constant pointer hints against active ops.
        let candidate_ops: Vec<&OpDetail> = if !in_flight_ops.is_empty() {
            in_flight_ops.iter().collect()
        } else {
            recent_ops.iter().rev().take(4).collect()
        };
        let addresses: Vec<FaultAddressReport> = raw_fault
            .addresses
            .iter()
            .map(|a| {
                // INSTRUCTION_POINTER_* (4..=6) is a shader program counter, not a data buffer VA.
                let is_instruction_ptr = matches!(a.address_type, 4..=6);
                let lookup = if is_instruction_ptr {
                    address::AddressLookup {
                        status: "shader_instruction_pointer".into(),
                        live_buffer: None,
                        recent_unbind: None,
                        nearest_below: None,
                        nearest_above: None,
                        precision_note: None,
                    }
                } else {
                    self.address.resolve_va(
                        a.reported_address,
                        a.address_precision,
                        fault_ns,
                        self.next_submit_id,
                    )
                };
                let push_constant_hints = if is_instruction_ptr {
                    Vec::new()
                } else {
                    find_push_constant_va_hints(a.reported_address, &candidate_ops)
                };
                FaultAddressReport {
                    address_type: fault_address_type_name(a.address_type).to_string(),
                    address_type_raw: a.address_type,
                    reported_address: a.reported_address,
                    reported_address_hex: format!("0x{:x}", a.reported_address),
                    address_precision: a.address_precision,
                    lookup,
                    push_constant_hints,
                }
            })
            .collect();

        let vendor_infos: Vec<VendorFaultReport> = raw_fault
            .vendor_infos
            .iter()
            .map(|v| VendorFaultReport {
                description: v.description.clone(),
                vendor_fault_code: v.vendor_fault_code,
                vendor_fault_code_hex: format!("0x{:x}", v.vendor_fault_code),
                vendor_fault_data: v.vendor_fault_data,
                vendor_fault_data_hex: format!("0x{:x}", v.vendor_fault_data),
            })
            .collect();

        let device_summary = self
            .devices
            .get(&device)
            .map(|d| DeviceSummary {
                handle: d.handle,
                handle_hex: format!("0x{:x}", d.handle),
                name: d.name.clone(),
                vendor_id: d.vendor_id,
                device_id: d.device_id,
                driver_version: d.driver_version,
                driver_info: d.driver_info.clone(),
                api_version: d.api_version,
                checkpoints_enabled: d.checkpoints_enabled,
                device_fault_enabled: d.device_fault_enabled,
                aftermath_enabled: d.aftermath_enabled,
            })
            .unwrap_or_else(|| DeviceSummary {
                handle: device,
                handle_hex: format!("0x{:x}", device),
                name: "unknown".into(),
                vendor_id: 0,
                device_id: 0,
                driver_version: 0,
                driver_info: String::new(),
                api_version: 0,
                checkpoints_enabled: false,
                device_fault_enabled: false,
                aftermath_enabled: false,
            });

        let recent_submits: Vec<RecentSubmitSummary> = self
            .submits
            .iter()
            .rev()
            .filter(|s| s.device == device)
            .take(16)
            .map(|s| RecentSubmitSummary {
                submit_id: s.submit_id,
                queue: s.queue,
                queue_hex: format!("0x{:x}", s.queue),
                api: s.api.to_string(),
                ts_qpc: s.ts_qpc,
                tid: s.tid,
                ms_ago: (fault_ns.saturating_sub(s.timestamp_ns) as f64) / 1_000_000.0,
                command_buffer_count: s.command_buffers.len(),
                op_count: s.op_ids.len(),
                first_op_id: s.op_ids.first().copied(),
                last_op_id: s.op_ids.last().copied(),
                result: s.result,
            })
            .collect();

        let recent_sparse_binds: Vec<RecentSparseBindSummary> = self
            .sparse_binds
            .iter()
            .rev()
            .filter(|s| s.device == device)
            .take(32)
            .map(|s| RecentSparseBindSummary {
                sparse_bind_id: s.sparse_bind_id,
                seq: s.seq,
                submit_id: s.submit_id,
                queue: s.queue,
                queue_hex: format!("0x{:x}", s.queue),
                ts_qpc: s.ts_qpc,
                tid: s.tid,
                ms_ago: (fault_ns.saturating_sub(s.timestamp_ns) as f64) / 1_000_000.0,
                fence: s.fence,
                fence_hex: format!("0x{:x}", s.fence),
                bind_info_count: s.bind_info_count,
                buffer_bind_count: s.buffer_bind_count,
                image_opaque_bind_count: s.image_opaque_bind_count,
                image_bind_count: s.image_bind_count,
                unbind_count: s.unbind_count,
                wait_semaphores: s.wait_semaphores.clone(),
                signal_semaphores: s.signal_semaphores.clone(),
                entries: s.entries.clone(),
                result: s.result,
            })
            .collect();

        let recent_unbinds: Vec<RecentUnbind> = self
            .address
            .recent_unbinds
            .iter()
            .rev()
            .take(32)
            .cloned()
            .collect();

        let live_bda_buffers = self
            .address
            .buffers
            .values()
            .filter(|b| b.bda.is_some())
            .count();

        FaultReport {
            schema_version: REPORT_SCHEMA_VERSION,
            timestamp_unix_ms: unix_ms,
            qpc_freq_hz: self.qpc_freq_hz,
            fault_qpc,
            pid: std::process::id(),
            uptime_ms: (fault_ns as f64) / 1_000_000.0,
            trigger_api: trigger_api.to_string(),
            trigger_queue,
            device: device_summary,
            device_fault: DeviceFaultReport {
                queried: raw_fault.queried,
                query_result: raw_fault.query_result,
                description: raw_fault.description.clone(),
                addresses,
                vendor_infos,
                vendor_binary_bytes: raw_fault.vendor_binary.len(),
                vendor_binary_path: None,
            },
            queues: queue_reports,
            in_flight_ops,
            last_completed_ops,
            recent_ops,
            recent_submits,
            recent_sparse_binds,
            recent_unbinds,
            oom_events: self.oom_events.clone(),
            aftermath: None,
            stats: RecorderStats {
                live_buffers: self.address.buffers.len(),
                live_bda_buffers,
                live_images: self.address.images.len(),
                live_memories: self.address.live_memory_count(),
                tracked_shaders: self.shaders.len(),
                tracked_pipelines: self.pipelines.len(),
                spirv_cache_bytes: self.spirv_cache.used_bytes(),
                spirv_cache_entries: self.spirv_cache.entry_count(),
                recent_unbinds_recorded: self.address.recent_unbinds.len(),
                total_ops_recorded: self.next_op_id.saturating_sub(1),
                total_submits: self.next_submit_id,
                total_sparse_binds: self.next_sparse_bind_id,
                oom_count: self.total_oom_count,
            },
        }
    }

    fn next_op_after_on_queue(&self, queue: u64, last_done: u64) -> Option<u64> {
        let mut found_last = false;
        for sub in &self.submits {
            if sub.queue != queue {
                continue;
            }
            for &id in &sub.op_ids {
                if found_last {
                    return Some(id);
                }
                if id == last_done {
                    found_last = true;
                }
            }
        }
        None
    }

    fn prev_op_before_on_queue(&self, queue: u64, target: u64) -> Option<u64> {
        let mut prev = None;
        for sub in &self.submits {
            if sub.queue != queue {
                continue;
            }
            for &id in &sub.op_ids {
                if id == target {
                    return prev;
                }
                prev = Some(id);
            }
        }
        None
    }

    fn build_op_detail(
        &self,
        op_id: u64,
        op_submit: &HashMap<u64, (u64, u64)>,
    ) -> Option<OpDetail> {
        let rec = self.get_op(op_id)?;
        let (submit_id, queue) = op_submit
            .get(&op_id)
            .map(|&(s, q)| (Some(s), Some(q)))
            .unwrap_or((None, None));

        let mut shaders = Vec::new();
        let mut pipeline_handle = None;

        // Resolve active shaders for compute vs graphics ops.
        let stage_filter = |stage: u32| -> bool {
            if rec.kind.is_compute() {
                stage == 0x20 // VK_SHADER_STAGE_COMPUTE_BIT
            } else if rec.kind.is_graphics() {
                stage != 0x20
            } else {
                false
            }
        };

        // 1. Check shader objects first (`VK_EXT_shader_object`).
        for &(stage, handle) in &rec.bound.shader_objects[..rec.bound.shader_object_count as usize]
        {
            if handle == 0 || !stage_filter(stage) {
                continue;
            }
            if let Some(meta) = self.shaders.get(&handle) {
                shaders.push(ShaderRef {
                    stage: shader_stage_name(stage),
                    stage_raw: stage,
                    handle,
                    handle_hex: format!("0x{:x}", handle),
                    kind: meta.kind.as_str().to_string(),
                    blake3: meta.blake3.clone(),
                    code_size: meta.code_size,
                    entry: meta.entry.clone(),
                    debug_name: self.address.debug_names.get(&handle).cloned(),
                    dumped_spirv_path: None,
                });
            }
        }

        // 2. Check bound pipeline if no shader objects matched (or pipeline is bound).
        let bound_pipe = if rec.kind.is_compute() {
            rec.bound.compute_pipeline
        } else if rec.kind.is_graphics() {
            rec.bound.graphics_pipeline
        } else {
            0
        };
        if bound_pipe != 0 {
            pipeline_handle = Some(bound_pipe);
            if shaders.is_empty()
                && let Some(pipe) = self.pipelines.get(&bound_pipe)
            {
                for st in &pipe.stages {
                    shaders.push(ShaderRef {
                        stage: shader_stage_name(st.stage),
                        stage_raw: st.stage,
                        handle: st.shader_handle,
                        handle_hex: format!("0x{:x}", st.shader_handle),
                        kind: "pipeline_shader".to_string(),
                        blake3: st.blake3.clone(),
                        code_size: st.code_size,
                        entry: st.entry.clone(),
                        debug_name: self.address.debug_names.get(&st.shader_handle).cloned(),
                        dumped_spirv_path: None,
                    });
                }
            }
        }

        let push_len = rec.bound.push_len as usize;
        let (push_constants_hex, push_constants_u32, push_constants_u64) = if push_len > 0 {
            let slice = &rec.bound.push_bytes[..push_len];
            let hex: String = slice.iter().map(|b| format!("{:02x}", b)).collect();
            let u32s: Vec<u32> = slice
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| u32::from_le_bytes(*c))
                .collect();
            let u64s: Vec<String> = slice
                .as_chunks::<8>()
                .0
                .iter()
                .map(|c| format!("0x{:016x}", u64::from_le_bytes(*c)))
                .collect();
            (Some(hex), u32s, u64s)
        } else {
            (None, Vec::new(), Vec::new())
        };

        let descriptor_buffers: Vec<String> = rec.bound.descriptor_buffers
            [..rec.bound.descriptor_buffer_count as usize]
            .iter()
            .map(|a| format!("0x{:x}", a))
            .collect();

        Some(OpDetail {
            op_id,
            command_buffer: rec.cmd,
            command_buffer_hex: format!("0x{:x}", rec.cmd),
            generation: rec.generation,
            seq_in_cmd: rec.seq_in_cmd,
            submit_id,
            queue,
            op: rec.kind.name().to_string(),
            args: rec.kind.args_json(),
            shaders,
            pipeline: pipeline_handle,
            push_constants_hex,
            push_constants_u32,
            push_constants_u64,
            descriptor_buffers,
        })
    }
}

fn find_push_constant_va_hints(va: u64, ops: &[&OpDetail]) -> Vec<PushConstantVaHint> {
    if va == 0 {
        return Vec::new();
    }
    let mut hints = Vec::new();
    for op in ops {
        for (idx, hex_str) in op.push_constants_u64.iter().enumerate() {
            let Some(raw) = hex_str.strip_prefix("0x") else {
                continue;
            };
            let Ok(pval) = u64::from_str_radix(raw, 16) else {
                continue;
            };
            if pval < 0x10000 {
                continue;
            }
            let diff = (va as i128) - (pval as i128);
            // Within +/- 64 MiB of the faulting VA.
            if diff.abs() <= (64 * 1024 * 1024) {
                hints.push(PushConstantVaHint {
                    op_id: op.op_id,
                    push_byte_offset: idx * 8,
                    push_va: pval,
                    push_va_hex: format!("0x{:x}", pval),
                    delta_bytes: diff as i64,
                });
            }
        }
    }
    hints
}

#[cfg(test)]
mod tests {
    use super::*;
    use address::UnbindKind;
    use std::path::Path;

    #[test]
    fn sparse_extent_split_and_recent_unbind_reverse_lookup() {
        let mut rec = FlightRecorder::new(RecorderConfig::default());
        rec.on_allocate_memory(1, 0x100, 0x100000, 0);
        rec.on_create_buffer(1, 0x200, 0x400000, 0x80, 0x1, true);
        rec.set_debug_name(0x200, "xbox_256gib_aperture".into());
        rec.on_buffer_device_address(0x200, 0x55_0000_0000);

        // Bind [0x10000..0x40000) (192 KiB)
        rec.on_sparse_buffer_bind(0x300, 0x200, 0x10000, 0x30000, 0x100, 0x0, 0);
        // Unbind middle page [0x20000..0x30000) (64 KiB)
        rec.on_sparse_buffer_bind(0x300, 0x200, 0x20000, 0x10000, 0, 0, 0);

        // Still mapped before and after the hole:
        let before = rec
            .address
            .resolve_va(0x55_0001_5000, 4096, rec.now_ns(), 5);
        assert_eq!(before.status, "mapped_sparse_tile");
        assert_eq!(before.live_buffer.as_ref().unwrap().memory, Some(0x100));

        let after = rec
            .address
            .resolve_va(0x55_0003_1000, 4096, rec.now_ns(), 5);
        assert_eq!(after.status, "mapped_sparse_tile");
        assert_eq!(
            after.live_buffer.as_ref().unwrap().memory_offset,
            Some(0x21000)
        );

        // Fault inside the unbound hole:
        let hole = rec
            .address
            .resolve_va(0x55_0002_0400, 4096, rec.now_ns(), 5);
        assert_eq!(hole.status, "recently_unbound_sparse_tile");
        let u = hole.recent_unbind.as_ref().unwrap();
        assert_eq!(u.kind, UnbindKind::SparseBufferUnbind);
        assert_eq!(u.resource_handle, 0x200);
        assert_eq!(u.debug_name.as_deref(), Some("xbox_256gib_aperture"));
        assert_eq!(u.resource_offset, 0x20000);
        assert_eq!(u.size, 0x10000);
        assert_eq!(u.offset_in_unbind, Some(0x400));
        assert_eq!(u.previous_memory, Some(0x100));
        assert_eq!(u.submits_ago, 5);
    }

    #[test]
    fn oob_past_buffer_end_resolves_nearest_neighbor() {
        let mut rec = FlightRecorder::new(RecorderConfig::default());
        rec.on_allocate_memory(1, 0x10, 0x10000, 0);
        rec.on_create_buffer(1, 0x20, 0x10000, 0x80, 0, false);
        rec.set_debug_name(0x20, "storage_out".into());
        rec.on_bind_buffer_memory(0x20, 0x10, 0);
        rec.on_buffer_device_address(0x20, 0x70_0000_0000);

        let hit = rec
            .address
            .resolve_va(0x70_0001_0100, 4096, rec.now_ns(), 1);
        assert_eq!(hit.status, "unmapped_near_buffer");
        let nb = hit.nearest_below.as_ref().unwrap();
        assert_eq!(nb.buffer, 0x20);
        assert_eq!(nb.debug_name.as_deref(), Some("storage_out"));
        assert_eq!(nb.distance_bytes, 0x100);
        assert_eq!(nb.offset_from_base, 0x10100);
    }

    #[test]
    fn spirv_cache_enforces_strict_byte_budget() {
        let mut cache = SpirvCache::new(1024, None);
        for i in 0..50u32 {
            let mut blob = vec![0u8; 256];
            blob[..4].copy_from_slice(&i.to_le_bytes());
            let hash = blake3::hash(&blob).to_hex().to_string();
            cache.insert(&hash, &blob);
            assert!(cache.used_bytes() <= 1024);
        }
        assert_eq!(cache.entry_count(), 4);
        assert_eq!(cache.used_bytes(), 1024);
    }

    #[test]
    fn report_correlates_checkpoints_and_roundtrips_json_and_sqlite() {
        let mut rec = FlightRecorder::new(RecorderConfig::default());
        rec.register_device(DeviceMeta {
            handle: 1,
            name: "Test GPU".into(),
            vendor_id: 0x10de,
            device_id: 0x2c05,
            driver_version: 610,
            driver_info: "610.74".into(),
            api_version: 0x0040_4000,
            checkpoints_enabled: true,
            device_fault_enabled: true,
            aftermath_enabled: false,
            memory_heaps: Vec::new(),
            memory_types: Vec::new(),
        });
        let spv = [0x0723_0203u32, 0x0001_0600, 0, 1, 0];
        let spv_bytes: Vec<u8> = spv.iter().flat_map(|w| w.to_le_bytes()).collect();
        rec.on_create_shader(
            1,
            0x500,
            ShaderKind::Object,
            0x20,
            "main".into(),
            1,
            &spv_bytes,
        );
        rec.on_create_buffer(1, 0x20, 0x10000, 0x80, 0, false);
        rec.on_buffer_device_address(0x20, 0x80_0000_0000);

        rec.on_begin_command_buffer(1, 0x700);
        rec.on_bind_shaders(0x700, &[0x20], &[0x500]);
        let mut push = [0u8; 16];
        push[0..8].copy_from_slice(&0x80_0000_0000u64.to_le_bytes());
        push[8..12].copy_from_slice(&0x10100u32.to_le_bytes());
        rec.on_push_constants(0x700, 0x20, 0, &push);
        let op1 = rec.record_op(1, 0x700, OpKind::Dispatch { groups: [1, 1, 1] });
        let op2 = rec.record_op(1, 0x700, OpKind::Dispatch { groups: [8, 1, 1] });
        rec.on_end_command_buffer(0x700);
        rec.on_queue_submit(1, 0x900, "vkQueueSubmit2", &[0x700], 0);

        let raw_fault = RawDeviceFault {
            queried: true,
            query_result: 0,
            description: "GPU page fault".into(),
            addresses: vec![RawFaultAddress {
                address_type: 2, // WRITE_INVALID
                reported_address: 0x80_0001_0100,
                address_precision: 4096,
            }],
            vendor_infos: vec![],
            vendor_binary: vec![],
        };
        let raw_queues = vec![RawQueueCheckpoints {
            queue: 0x900,
            family: Some(0),
            index: Some(0),
            queried: true,
            checkpoints: vec![
                RawQueueCheckpoint {
                    stage_mask: 0x2000, // BOTTOM_OF_PIPE
                    marker_raw: encode_checkpoint_marker(op1, true),
                },
                RawQueueCheckpoint {
                    stage_mask: 0x0800, // COMPUTE_SHADER
                    marker_raw: encode_checkpoint_marker(op2, false),
                },
            ],
        }];

        let dir = std::env::temp_dir().join(format!("occam-fault-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        rec.config.out_dir = dir.clone();
        rec.config.write_sqlite = true;
        let (report, json_path) = rec
            .build_and_write_fault_report(
                1,
                "vkQueueWaitIdle",
                Some(0x900),
                &raw_fault,
                &raw_queues,
            )
            .unwrap();
        assert_eq!(report.in_flight_ops.len(), 1);
        assert_eq!(report.in_flight_ops[0].op_id, op2);
        assert_eq!(report.in_flight_ops[0].shaders.len(), 1);
        assert!(
            report.in_flight_ops[0].shaders[0]
                .dumped_spirv_path
                .as_deref()
                .is_some_and(|p| Path::new(p).is_file())
        );
        assert_eq!(
            report.device_fault.addresses[0].address_type,
            "WRITE_INVALID"
        );
        assert_eq!(
            report.device_fault.addresses[0].push_constant_hints.len(),
            1
        );

        let reloaded_json = load_report(&json_path).unwrap();
        assert_eq!(reloaded_json.in_flight_ops[0].op_id, op2);
        let reloaded_db = load_report(&dir.join("fault_snapshot.sqlite")).unwrap();
        assert_eq!(reloaded_db.in_flight_ops[0].op_id, op2);

        let summary = format::format_summary(&reloaded_json);
        assert!(summary.contains("WRITE_INVALID"));
        assert!(summary.contains("OOB +0x100"));
        assert!(summary.contains("vkCmdDispatch"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn nvidia_top_leave_bottom_enter_pinpoints_exact_faulting_op() {
        let mut rec = FlightRecorder::new(RecorderConfig::default());
        rec.on_begin_command_buffer(1, 0x700);
        let op1 = rec.record_op(1, 0x700, OpKind::Dispatch { groups: [1, 1, 1] });
        let op2 = rec.record_op(1, 0x700, OpKind::Dispatch { groups: [4, 1, 1] });
        rec.on_end_command_buffer(0x700);
        rec.on_queue_submit(1, 0x900, "vkQueueSubmit2", &[0x700], 0);

        let raw_queues = vec![RawQueueCheckpoints {
            queue: 0x900,
            family: Some(0),
            index: Some(0),
            queried: true,
            checkpoints: vec![
                RawQueueCheckpoint {
                    stage_mask: 0x0001, // TOP_OF_PIPE reached leave of op2
                    marker_raw: encode_checkpoint_marker(op2, true),
                },
                RawQueueCheckpoint {
                    stage_mask: 0x2000, // BOTTOM_OF_PIPE still at enter of op2
                    marker_raw: encode_checkpoint_marker(op2, false),
                },
            ],
        }];
        let report = rec.build_fault_report(
            1,
            "vkQueueWaitIdle",
            Some(0x900),
            &RawDeviceFault::default(),
            &raw_queues,
        );
        assert_eq!(report.in_flight_ops.len(), 1);
        assert_eq!(report.in_flight_ops[0].op_id, op2);
        assert_eq!(report.last_completed_ops.len(), 1);
        assert_eq!(report.last_completed_ops[0].op_id, op1);
    }

    #[test]
    fn shader_object_debug_name_propagates_to_fault_report_and_summary() {
        let mut rec = FlightRecorder::new(RecorderConfig::default());
        let shader_handle = 0x5000u64;
        // Code type 1 = VK_SHADER_CODE_TYPE_BINARY_EXT (also covers SPIRV = 0).
        rec.on_create_shader(
            1,
            shader_handle,
            ShaderKind::Object,
            0x20, // VK_SHADER_STAGE_COMPUTE_BIT
            "main".into(),
            1,
            &[0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04],
        );
        rec.set_debug_name(shader_handle, "0123456789abcdef_CS".into());
        rec.on_begin_command_buffer(1, 0x700);
        rec.on_bind_shaders(0x700, &[0x20], &[shader_handle]);
        let op1 = rec.record_op(1, 0x700, OpKind::Dispatch { groups: [8, 1, 1] });
        rec.on_end_command_buffer(0x700);
        rec.on_queue_submit(1, 0x900, "vkQueueSubmit", &[0x700], 0);

        let raw_queues = vec![RawQueueCheckpoints {
            queue: 0x900,
            family: Some(0),
            index: Some(0),
            queried: true,
            checkpoints: vec![
                RawQueueCheckpoint {
                    stage_mask: 0x0001,
                    marker_raw: encode_checkpoint_marker(op1, true),
                },
                RawQueueCheckpoint {
                    stage_mask: 0x2000,
                    marker_raw: encode_checkpoint_marker(op1, false),
                },
            ],
        }];
        let report = rec.build_fault_report(
            1,
            "vkQueueSubmit",
            Some(0x900),
            &RawDeviceFault::default(),
            &raw_queues,
        );
        assert_eq!(report.in_flight_ops.len(), 1);
        assert_eq!(report.in_flight_ops[0].shaders.len(), 1);
        assert_eq!(
            report.in_flight_ops[0].shaders[0].debug_name.as_deref(),
            Some("0123456789abcdef_CS")
        );
        let json_str = serde_json::to_string(&report).unwrap();
        assert!(json_str.contains("\"debug_name\":\"0123456789abcdef_CS\""));
        let summary = format::format_summary(&report);
        assert!(
            summary.contains("0123456789abcdef_CS"),
            "expected debug_name in occam fault summary:\n{summary}"
        );
    }

    #[test]
    fn oom_attribution_tracks_live_histogram_heaps_and_roundtrips_json() {
        let dir = std::env::temp_dir().join(format!("occam_fault_oom_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut rec = FlightRecorder::new(RecorderConfig {
            out_dir: dir.clone(),
            ..Default::default()
        });
        rec.register_device(DeviceMeta {
            handle: 0x10,
            name: "RTX 5070 Ti".into(),
            vendor_id: 0x10de,
            device_id: 0x2c05,
            driver_version: 610,
            driver_info: "610.74".into(),
            api_version: 0x0040_3000,
            checkpoints_enabled: true,
            device_fault_enabled: true,
            aftermath_enabled: false,
            memory_heaps: vec![
                MemoryHeapMeta {
                    heap_index: 0,
                    size: 16u64 << 30,
                    flags: 1,
                    device_local: true,
                },
                MemoryHeapMeta {
                    heap_index: 1,
                    size: 16u64 << 30,
                    flags: 0,
                    device_local: false,
                },
            ],
            memory_types: vec![
                MemoryTypeMeta {
                    memory_type_index: 0,
                    heap_index: 0,
                    property_flags_raw: 1,
                    property_flags: vec!["DEVICE_LOCAL".into()],
                },
                MemoryTypeMeta {
                    memory_type_index: 1,
                    heap_index: 1,
                    property_flags_raw: 6,
                    property_flags: vec!["HOST_VISIBLE".into(), "HOST_COHERENT".into()],
                },
            ],
        });

        // Allocate 3 live + 1 freed on mt=1 (heap 1), and 1 live on mt=0 (heap 0).
        rec.on_allocate_memory(0x10, 0x1001, 64 * 1024, 1);
        rec.on_allocate_memory(0x10, 0x1002, 2 * 1024 * 1024, 1);
        rec.on_allocate_memory(0x10, 0x1003, 8 * 1024 * 1024, 1);
        rec.on_allocate_memory(0x10, 0x1004, 16 * 1024 * 1024, 1);
        rec.on_free_memory(0x1004);
        rec.on_allocate_memory(0x10, 0x2001, 128 * 1024 * 1024, 0);

        let raw_oom = RawOomInfo {
            vk_result: -2, // VK_ERROR_OUT_OF_DEVICE_MEMORY
            allocation_size: 4 * 1024 * 1024,
            memory_type_index: 1,
            allocate_flags: Some(0x2),
            dedicated_buffer: None,
            dedicated_image: None,
            win32_last_error: Some(1455),      // ERROR_COMMITMENT_LIMIT
            nt_last_status: Some(0xC000_0017), // STATUS_NO_MEMORY
            heap_budgets: vec![
                RawHeapBudget {
                    heap_index: 0,
                    size: 16u64 << 30,
                    device_local: true,
                    budget_queried: true,
                    usage: Some(128 << 20),
                    budget: Some(15u64 << 30),
                },
                RawHeapBudget {
                    heap_index: 1,
                    size: 16u64 << 30,
                    device_local: false,
                    budget_queried: true,
                    usage: Some(10u64 << 30),
                    budget: Some(10u64 << 30),
                },
            ],
            caller_stack: vec![CallerStackFrame {
                address: 0x7ff6_1234_5678,
                address_hex: "0x7ff612345678".into(),
                module: Some("xcl-vk.exe".into()),
                module_offset_hex: Some("0x45678".into()),
            }],
        };

        let (_oom_rep, path) = rec.capture_and_write_oom(0x10, &raw_oom).unwrap();
        assert!(path.is_file());
        let loaded = report::load_oom_report(&path).unwrap();
        assert_eq!(loaded.vk_result_name, "VK_ERROR_OUT_OF_DEVICE_MEMORY");
        assert_eq!(loaded.heap_index, Some(1));
        assert_eq!(loaded.win32_last_error, Some(1455));
        assert_eq!(loaded.nt_last_status_hex.as_deref(), Some("0xc0000017"));
        assert_eq!(loaded.total_live_allocs, 4);
        let mt1 = loaded
            .memory_types
            .iter()
            .find(|m| m.memory_type_index == 1)
            .expect("mt 1 present");
        assert_eq!(mt1.live_count, 3);
        assert_eq!(mt1.total_allocs, 4);
        assert_eq!(mt1.total_frees, 1);
        assert_eq!(
            mt1.live_bytes,
            64 * 1024 + 2 * 1024 * 1024 + 8 * 1024 * 1024
        );
        assert_eq!(mt1.size_histogram.len(), 3);
        let summary = format::format_oom_summary(&loaded);
        assert!(summary.contains("VK_ERROR_OUT_OF_DEVICE_MEMORY"));
        assert!(summary.contains("0xc0000017"));
        assert!(summary.contains("xcl-vk.exe+0x45678"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sparse_bind_ring_captures_unbinds_timelines_and_bda_vas() {
        let mut rec = FlightRecorder::new(RecorderConfig::default());
        rec.register_device(DeviceMeta {
            handle: 0x10,
            name: "Test GPU".into(),
            vendor_id: 0x10de,
            device_id: 0x2c05,
            driver_version: 1,
            driver_info: "610.74".into(),
            api_version: 0x0040_3000,
            checkpoints_enabled: false,
            device_fault_enabled: false,
            aftermath_enabled: false,
            memory_heaps: Vec::new(),
            memory_types: Vec::new(),
        });
        rec.on_create_buffer(0x10, 0x777, 16 << 20, 0x80, 0x1, true);
        rec.on_buffer_device_address(0x777, 0x1_0000_0000);
        rec.set_debug_name(0x777, "sparse_heap_buf".into());

        let qpc = rec.now_qpc();
        rec.on_queue_bind_sparse(
            0x10,
            0x900,
            0x555,
            1,
            2,
            0,
            0,
            1,
            vec![SparseSemaphoreOp {
                semaphore: 0xA1,
                semaphore_hex: "0xa1".into(),
                timeline_value: Some(42),
            }],
            vec![SparseSemaphoreOp {
                semaphore: 0xB2,
                semaphore_hex: "0xb2".into(),
                timeline_value: Some(43),
            }],
            vec![SparseBindEntrySample {
                kind: "buffer".into(),
                resource: 0x777,
                resource_hex: "0x777".into(),
                debug_name: None,
                va_start: None,
                va_start_hex: None,
                resource_offset: 0x20000,
                size: 0x10000,
                memory: 0,
                memory_hex: "0x0".into(),
                memory_offset: 0,
                is_unbind: true,
            }],
            -4,
            qpc,
            qpc + 100,
        );

        let report = rec.build_fault_report(
            0x10,
            "vkQueueBindSparse",
            Some(0x900),
            &RawDeviceFault::default(),
            &[],
        );
        assert_eq!(report.trigger_api, "vkQueueBindSparse");
        assert_eq!(report.stats.total_sparse_binds, 1);
        assert_eq!(report.recent_sparse_binds.len(), 1);
        let sb = &report.recent_sparse_binds[0];
        assert_eq!(sb.buffer_bind_count, 2);
        assert_eq!(sb.unbind_count, 1);
        assert_eq!(sb.wait_semaphores[0].timeline_value, Some(42));
        assert_eq!(sb.signal_semaphores[0].timeline_value, Some(43));
        assert_eq!(sb.entries[0].va_start, Some(0x1_0002_0000));
        assert_eq!(sb.entries[0].debug_name.as_deref(), Some("sparse_heap_buf"));
        let summary = format::format_summary(&report);
        assert!(summary.contains("RECENT SPARSE BINDS"));
        assert!(summary.contains("va=0x100020000"));
    }
}
