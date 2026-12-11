//! Agent-first `fault_report.json` schema, atomic writer, SPIR-V dumper,
//! and optional compact SQLite snapshot export/import.

use crate::address::{
    AddressLookup, LiveMemorySample, MemoryTypeBreakdown, RecentUnbind,
};
use crate::aftermath::AftermathReportSection;
use anyhow::{Context, Result};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

pub const REPORT_SCHEMA_VERSION: u32 = 1;

/// Raw fault address entry captured from `vkGetDeviceFaultInfoEXT`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawFaultAddress {
    pub address_type: i32,
    pub reported_address: u64,
    pub address_precision: u64,
}

/// Raw vendor fault entry captured from `vkGetDeviceFaultInfoEXT`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawFaultVendorInfo {
    pub description: String,
    pub vendor_fault_code: u64,
    pub vendor_fault_data: u64,
}

/// Raw `VK_EXT_device_fault` payload passed in by the Vulkan layer.
#[derive(Clone, Debug, Default)]
pub struct RawDeviceFault {
    pub queried: bool,
    pub query_result: i32,
    pub description: String,
    pub addresses: Vec<RawFaultAddress>,
    pub vendor_infos: Vec<RawFaultVendorInfo>,
    pub vendor_binary: Vec<u8>,
}

/// Raw `VK_NV_device_diagnostic_checkpoints` marker returned for a queue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawQueueCheckpoint {
    pub stage_mask: u64,
    pub marker_raw: u64,
}

/// All raw checkpoints returned for one queue.
#[derive(Clone, Debug)]
pub struct RawQueueCheckpoints {
    pub queue: u64,
    pub family: Option<u32>,
    pub index: Option<u32>,
    pub queried: bool,
    pub checkpoints: Vec<RawQueueCheckpoint>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceSummary {
    pub handle: u64,
    pub handle_hex: String,
    pub name: String,
    pub vendor_id: u32,
    pub device_id: u32,
    pub driver_version: u32,
    pub driver_info: String,
    pub api_version: u32,
    pub checkpoints_enabled: bool,
    pub device_fault_enabled: bool,
    #[serde(default)]
    pub aftermath_enabled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FaultAddressReport {
    pub address_type: String,
    pub address_type_raw: i32,
    pub reported_address: u64,
    pub reported_address_hex: String,
    pub address_precision: u64,
    pub lookup: AddressLookup,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub push_constant_hints: Vec<PushConstantVaHint>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PushConstantVaHint {
    pub op_id: u64,
    pub push_byte_offset: usize,
    pub push_va: u64,
    pub push_va_hex: String,
    pub delta_bytes: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VendorFaultReport {
    pub description: String,
    pub vendor_fault_code: u64,
    pub vendor_fault_code_hex: String,
    pub vendor_fault_data: u64,
    pub vendor_fault_data_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceFaultReport {
    pub queried: bool,
    pub query_result: i32,
    pub description: String,
    pub addresses: Vec<FaultAddressReport>,
    pub vendor_infos: Vec<VendorFaultReport>,
    pub vendor_binary_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vendor_binary_path: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ShaderRef {
    pub stage: String,
    pub stage_raw: u32,
    pub handle: u64,
    pub handle_hex: String,
    pub kind: String,
    pub blake3: String,
    pub code_size: usize,
    pub entry: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub debug_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dumped_spirv_path: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OpDetail {
    pub op_id: u64,
    pub command_buffer: u64,
    pub command_buffer_hex: String,
    pub generation: u64,
    pub seq_in_cmd: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub submit_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queue: Option<u64>,
    pub op: String,
    pub args: serde_json::Value,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shaders: Vec<ShaderRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pipeline: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub push_constants_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub push_constants_u32: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub push_constants_u64: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub descriptor_buffers: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CheckpointEntry {
    pub stage_mask: u64,
    pub stages: Vec<String>,
    pub marker_raw: u64,
    pub op_id: Option<u64>,
    pub phase: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op: Option<OpDetail>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QueueCheckpointReport {
    pub queue: u64,
    pub queue_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<u32>,
    pub queried: bool,
    pub checkpoints: Vec<CheckpointEntry>,
    pub in_flight_op_ids: Vec<u64>,
    pub last_completed_op_id: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RecentSubmitSummary {
    pub submit_id: u64,
    pub queue: u64,
    pub queue_hex: String,
    pub api: String,
    #[serde(default)]
    pub ts_qpc: i64,
    #[serde(default)]
    pub tid: u32,
    pub ms_ago: f64,
    pub command_buffer_count: usize,
    pub op_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_op_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_op_id: Option<u64>,
    pub result: i32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MemoryHeapMeta {
    pub heap_index: u32,
    pub size: u64,
    pub flags: u32,
    pub device_local: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MemoryTypeMeta {
    pub memory_type_index: u32,
    pub heap_index: u32,
    pub property_flags_raw: u32,
    pub property_flags: Vec<String>,
}

/// Live `VK_EXT_memory_budget` + static heap snapshot captured at OOM instant.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MemoryHeapBudget {
    pub heap_index: u32,
    pub size: u64,
    pub device_local: bool,
    pub budget_queried: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget: Option<u64>,
    pub tracked_live_count: u64,
    pub tracked_live_bytes: u64,
}

/// One resolved host caller stack frame captured at `vkAllocateMemory` failure.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CallerStackFrame {
    pub address: u64,
    pub address_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module_offset_hex: Option<String>,
}

/// Raw OOM failure payload passed in from the Vulkan layer immediately after `vkAllocateMemory` fails.
#[derive(Clone, Debug, Default)]
pub struct RawOomInfo {
    pub vk_result: i32,
    pub allocation_size: u64,
    pub memory_type_index: u32,
    pub allocate_flags: Option<u32>,
    pub dedicated_buffer: Option<u64>,
    pub dedicated_image: Option<u64>,
    pub win32_last_error: Option<u32>,
    pub nt_last_status: Option<u32>,
    pub heap_budgets: Vec<RawHeapBudget>,
    pub caller_stack: Vec<CallerStackFrame>,
}

#[derive(Clone, Debug, Default)]
pub struct RawHeapBudget {
    pub heap_index: u32,
    pub size: u64,
    pub device_local: bool,
    pub budget_queried: bool,
    pub usage: Option<u64>,
    pub budget: Option<u64>,
}

/// Compact summary of one OOM event (embedded in `FaultReport` if a fault follows).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OomEvent {
    pub oom_seq: u64,
    pub ts_qpc: i64,
    pub tid: u32,
    pub uptime_ms: f64,
    pub vk_result: i32,
    pub vk_result_name: String,
    pub allocation_size: u64,
    pub memory_type_index: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heap_index: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub win32_last_error: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub win32_last_error_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nt_last_status: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nt_last_status_hex: Option<String>,
    pub total_live_allocs: u64,
    pub total_live_bytes: u64,
}

/// Standalone structured `oom_report.json` emitted on `VK_ERROR_OUT_OF_DEVICE_MEMORY` /
/// `VK_ERROR_OUT_OF_HOST_MEMORY`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OomReport {
    pub schema_version: u32,
    pub timestamp_unix_ms: u64,
    pub qpc_freq_hz: u64,
    pub oom_qpc: i64,
    pub pid: u32,
    pub tid: u32,
    pub uptime_ms: f64,
    pub oom_count: u64,
    pub vk_result: i32,
    pub vk_result_name: String,
    pub allocation_size: u64,
    pub memory_type_index: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heap_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub memory_type_flags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allocate_flags: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dedicated_buffer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dedicated_image: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub win32_last_error: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub win32_last_error_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nt_last_status: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nt_last_status_hex: Option<String>,
    pub device: DeviceSummary,
    pub heaps: Vec<MemoryHeapBudget>,
    pub memory_types: Vec<MemoryTypeBreakdown>,
    pub total_live_allocs: u64,
    pub total_live_bytes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub largest_live_allocations: Vec<LiveMemorySample>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub caller_stack: Vec<CallerStackFrame>,
}

/// Wait or signal semaphore recorded on a `vkQueueBindSparse` call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SparseSemaphoreOp {
    pub semaphore: u64,
    pub semaphore_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeline_value: Option<u64>,
}

/// First few VA/offset/size bind or unbind entries captured on a `vkQueueBindSparse` call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SparseBindEntrySample {
    pub kind: String,
    pub resource: u64,
    pub resource_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub debug_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub va_start: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub va_start_hex: Option<String>,
    pub resource_offset: u64,
    pub size: u64,
    pub memory: u64,
    pub memory_hex: String,
    pub memory_offset: u64,
    pub is_unbind: bool,
}

/// Recent `vkQueueBindSparse` operation recorded in the bounded flight-recorder ring buffer.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RecentSparseBindSummary {
    pub sparse_bind_id: u64,
    pub seq: u64,
    pub submit_id: u64,
    pub queue: u64,
    pub queue_hex: String,
    #[serde(default)]
    pub ts_qpc: i64,
    #[serde(default)]
    pub tid: u32,
    pub ms_ago: f64,
    pub fence: u64,
    pub fence_hex: String,
    pub bind_info_count: u32,
    pub buffer_bind_count: u32,
    pub image_opaque_bind_count: u32,
    pub image_bind_count: u32,
    pub unbind_count: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wait_semaphores: Vec<SparseSemaphoreOp>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signal_semaphores: Vec<SparseSemaphoreOp>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<SparseBindEntrySample>,
    pub result: i32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RecorderStats {
    pub live_buffers: usize,
    pub live_bda_buffers: usize,
    pub live_images: usize,
    pub live_memories: usize,
    pub tracked_shaders: usize,
    pub tracked_pipelines: usize,
    pub spirv_cache_bytes: usize,
    pub spirv_cache_entries: usize,
    pub recent_unbinds_recorded: usize,
    pub total_ops_recorded: u64,
    pub total_submits: u64,
    #[serde(default)]
    pub total_sparse_binds: u64,
    #[serde(default)]
    pub oom_count: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FaultReport {
    pub schema_version: u32,
    pub timestamp_unix_ms: u64,
    #[serde(default)]
    pub qpc_freq_hz: u64,
    #[serde(default)]
    pub fault_qpc: i64,
    #[serde(default)]
    pub pid: u32,
    pub uptime_ms: f64,
    pub trigger_api: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trigger_queue: Option<u64>,
    pub device: DeviceSummary,
    pub device_fault: DeviceFaultReport,
    pub queues: Vec<QueueCheckpointReport>,
    pub in_flight_ops: Vec<OpDetail>,
    pub last_completed_ops: Vec<OpDetail>,
    pub recent_ops: Vec<OpDetail>,
    pub recent_submits: Vec<RecentSubmitSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_sparse_binds: Vec<RecentSparseBindSummary>,
    pub recent_unbinds: Vec<RecentUnbind>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub oom_events: Vec<OomEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aftermath: Option<AftermathReportSection>,
    pub stats: RecorderStats,
}

pub fn vk_memory_property_names(flags: u32) -> Vec<String> {
    let table: &[(u32, &str)] = &[
        (0x0000_0001, "DEVICE_LOCAL"),
        (0x0000_0002, "HOST_VISIBLE"),
        (0x0000_0004, "HOST_COHERENT"),
        (0x0000_0008, "HOST_CACHED"),
        (0x0000_0010, "LAZILY_ALLOCATED"),
        (0x0000_0020, "PROTECTED"),
        (0x0000_0040, "DEVICE_COHERENT_AMD"),
        (0x0000_0080, "DEVICE_UNCACHED_AMD"),
        (0x0000_0100, "RDMA_CAPABLE_NV"),
    ];
    let mut out = Vec::new();
    for &(bit, name) in table {
        if (flags & bit) != 0 {
            out.push(name.to_string());
        }
    }
    out
}

pub fn vk_oom_result_name(raw: i32) -> &'static str {
    match raw {
        -1 => "VK_ERROR_OUT_OF_HOST_MEMORY",
        -2 => "VK_ERROR_OUT_OF_DEVICE_MEMORY",
        -4 => "VK_ERROR_DEVICE_LOST",
        -1000072003 => "VK_ERROR_INVALID_EXTERNAL_HANDLE",
        _ => "VK_ERROR_OTHER",
    }
}

pub fn fault_address_type_name(raw: i32) -> &'static str {
    match raw {
        0 => "NONE",
        1 => "READ_INVALID",
        2 => "WRITE_INVALID",
        3 => "EXECUTE_INVALID",
        4 => "INSTRUCTION_POINTER_UNKNOWN",
        5 => "INSTRUCTION_POINTER_INVALID",
        6 => "INSTRUCTION_POINTER_FAULT",
        _ => "UNKNOWN",
    }
}

pub fn shader_stage_name(raw: u32) -> String {
    let mut parts = Vec::new();
    let table: &[(u32, &str)] = &[
        (0x0000_0001, "VERTEX"),
        (0x0000_0002, "TESSELLATION_CONTROL"),
        (0x0000_0004, "TESSELLATION_EVALUATION"),
        (0x0000_0008, "GEOMETRY"),
        (0x0000_0010, "FRAGMENT"),
        (0x0000_0020, "COMPUTE"),
        (0x0000_0040, "TASK_EXT"),
        (0x0000_0080, "MESH_EXT"),
        (0x0000_0100, "RAYGEN_KHR"),
        (0x0000_0200, "ANY_HIT_KHR"),
        (0x0000_0400, "CLOSEST_HIT_KHR"),
        (0x0000_0800, "MISS_KHR"),
        (0x0000_1000, "INTERSECTION_KHR"),
        (0x0000_2000, "CALLABLE_KHR"),
    ];
    for &(bit, name) in table {
        if (raw & bit) != 0 {
            parts.push(name);
        }
    }
    if parts.is_empty() {
        format!("STAGE_0x{:x}", raw)
    } else {
        parts.join("|")
    }
}

pub fn pipeline_stage2_names(mask: u64) -> Vec<String> {
    if mask == 0 {
        return vec!["NONE".into()];
    }
    let table: &[(u64, &str)] = &[
        (0x0000_0001, "TOP_OF_PIPE"),
        (0x0000_0002, "DRAW_INDIRECT"),
        (0x0000_0004, "VERTEX_INPUT"),
        (0x0000_0008, "VERTEX_SHADER"),
        (0x0000_0010, "TESSELLATION_CONTROL_SHADER"),
        (0x0000_0020, "TESSELLATION_EVALUATION_SHADER"),
        (0x0000_0040, "GEOMETRY_SHADER"),
        (0x0000_0080, "FRAGMENT_SHADER"),
        (0x0000_0100, "EARLY_FRAGMENT_TESTS"),
        (0x0000_0200, "LATE_FRAGMENT_TESTS"),
        (0x0000_0400, "COLOR_ATTACHMENT_OUTPUT"),
        (0x0000_0800, "COMPUTE_SHADER"),
        (0x0000_1000, "TRANSFER"),
        (0x0000_2000, "BOTTOM_OF_PIPE"),
        (0x0000_4000, "HOST"),
        (0x0000_8000, "ALL_GRAPHICS"),
        (0x0001_0000, "ALL_COMMANDS"),
        (0x0008_0000, "TASK_SHADER_EXT"),
        (0x0010_0000, "MESH_SHADER_EXT"),
        (0x0020_0000, "RAY_TRACING_SHADER_KHR"),
        (0x0200_0000, "ACCELERATION_STRUCTURE_BUILD_KHR"),
        (1u64 << 32, "COPY"),
        (1u64 << 33, "RESOLVE"),
        (1u64 << 34, "BLIT"),
        (1u64 << 35, "CLEAR"),
        (1u64 << 36, "INDEX_INPUT"),
        (1u64 << 37, "VERTEX_ATTRIBUTE_INPUT"),
        (1u64 << 38, "PRE_RASTERIZATION_SHADERS"),
    ];
    let mut out = Vec::new();
    let mut matched = 0u64;
    for &(bit, name) in table {
        if (mask & bit) != 0 {
            out.push(name.to_string());
            matched |= bit;
        }
    }
    let rem = mask & !matched;
    if rem != 0 {
        out.push(format!("STAGE2_0x{:x}", rem));
    }
    out
}

/// Atomically write `oom_report.json` inside `out_dir`.
pub fn write_oom_report_atomic(out_dir: &Path, report: &OomReport) -> Result<PathBuf> {
    fs::create_dir_all(out_dir)
        .with_context(|| format!("create fault output dir {}", out_dir.display()))?;
    let report_path = out_dir.join("oom_report.json");
    let tmp_path = out_dir.join(format!("oom_report.{}.tmp", std::process::id()));
    let bytes = serde_json::to_vec_pretty(report)?;
    {
        let mut f = fs::File::create(&tmp_path)
            .with_context(|| format!("create temp oom report {}", tmp_path.display()))?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, &report_path).with_context(|| {
        format!(
            "atomically move {} -> {}",
            tmp_path.display(),
            report_path.display()
        )
    })?;
    Ok(report_path)
}

/// Load an `OomReport` from an `oom_report.json` path or output directory.
pub fn load_oom_report(path: &Path) -> Result<OomReport> {
    let resolved = if path.is_dir() {
        path.join("oom_report.json")
    } else {
        path.to_path_buf()
    };
    let bytes =
        fs::read(&resolved).with_context(|| format!("read oom report {}", resolved.display()))?;
    serde_json::from_slice(&bytes)
        .with_context(|| format!("parse oom report JSON {}", resolved.display()))
}

/// Atomically write `fault_report.json` inside `out_dir`.
pub fn write_report_atomic(out_dir: &Path, report: &FaultReport) -> Result<PathBuf> {
    fs::create_dir_all(out_dir)
        .with_context(|| format!("create fault output dir {}", out_dir.display()))?;
    let report_path = out_dir.join("fault_report.json");
    let tmp_path = out_dir.join(format!("fault_report.{}.tmp", std::process::id()));
    let bytes = serde_json::to_vec_pretty(report)?;
    {
        let mut f = fs::File::create(&tmp_path)
            .with_context(|| format!("create temp fault report {}", tmp_path.display()))?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, &report_path).with_context(|| {
        format!(
            "atomically move {} -> {}",
            tmp_path.display(),
            report_path.display()
        )
    })?;
    Ok(report_path)
}

/// Write a compact SQLite snapshot alongside `fault_report.json` when requested.
pub fn write_sqlite_snapshot(out_dir: &Path, report: &FaultReport) -> Result<PathBuf> {
    fs::create_dir_all(out_dir)?;
    let db_path = out_dir.join("fault_snapshot.sqlite");
    let tmp_path = out_dir.join(format!("fault_snapshot.{}.tmp", std::process::id()));
    let _ = fs::remove_file(&tmp_path);
    let conn = Connection::open(&tmp_path)?;
    conn.execute_batch(
        "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
         CREATE TABLE fault_addresses (
             idx INTEGER PRIMARY KEY,
             address_type TEXT NOT NULL,
             reported_address TEXT NOT NULL,
             precision INTEGER NOT NULL,
             status TEXT NOT NULL,
             lookup_json TEXT NOT NULL
         );
         CREATE TABLE in_flight_ops (
             op_id INTEGER PRIMARY KEY,
             submit_id INTEGER,
             op TEXT NOT NULL,
             detail_json TEXT NOT NULL
         );
         CREATE TABLE recent_unbinds (
             idx INTEGER PRIMARY KEY,
             seq INTEGER NOT NULL,
             submit_id INTEGER NOT NULL,
             kind TEXT NOT NULL,
             resource_handle TEXT NOT NULL,
             va_start TEXT,
             size INTEGER NOT NULL,
             event_json TEXT NOT NULL
         );",
    )?;
    conn.execute(
        "INSERT INTO meta(key, value) VALUES('schema_version', ?1), ('fault_report_json', ?2)",
        params![
            report.schema_version.to_string(),
            serde_json::to_string(report)?
        ],
    )?;
    for (idx, addr) in report.device_fault.addresses.iter().enumerate() {
        conn.execute(
            "INSERT INTO fault_addresses VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                idx as i64,
                &addr.address_type,
                &addr.reported_address_hex,
                addr.address_precision as i64,
                &addr.lookup.status,
                serde_json::to_string(&addr.lookup)?
            ],
        )?;
    }
    for op in &report.in_flight_ops {
        conn.execute(
            "INSERT OR REPLACE INTO in_flight_ops VALUES(?1, ?2, ?3, ?4)",
            params![
                op.op_id as i64,
                op.submit_id.map(|v| v as i64),
                &op.op,
                serde_json::to_string(op)?
            ],
        )?;
    }
    for (idx, ev) in report.recent_unbinds.iter().enumerate() {
        conn.execute(
            "INSERT INTO recent_unbinds VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                idx as i64,
                ev.seq as i64,
                ev.submit_id as i64,
                serde_json::to_string(&ev.kind)?,
                format!("0x{:x}", ev.resource_handle),
                ev.va_start.map(|v| format!("0x{:x}", v)),
                ev.size as i64,
                serde_json::to_string(ev)?
            ],
        )?;
    }
    drop(conn);
    let _ = fs::remove_file(&db_path);
    fs::rename(&tmp_path, &db_path)?;
    Ok(db_path)
}

/// Load a `FaultReport` from a `fault_report.json` path, an output directory
/// containing `fault_report.json`, or a `fault_snapshot.sqlite` file.
pub fn load_report(path: &Path) -> Result<FaultReport> {
    let resolved = if path.is_dir() {
        let json_path = path.join("fault_report.json");
        if json_path.is_file() {
            json_path
        } else {
            let db_path = path.join("fault_snapshot.sqlite");
            if db_path.is_file() {
                db_path
            } else {
                anyhow::bail!(
                    "no fault_report.json or fault_snapshot.sqlite found in {}",
                    path.display()
                );
            }
        }
    } else {
        path.to_path_buf()
    };

    if resolved
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("sqlite") || e.eq_ignore_ascii_case("db"))
    {
        let conn = Connection::open(&resolved)
            .with_context(|| format!("open fault sqlite {}", resolved.display()))?;
        let raw: String = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'fault_report_json'",
                [],
                |r| r.get(0),
            )
            .context("sqlite file does not contain a occam fault_report_json record")?;
        return serde_json::from_str(&raw).context("parse fault_report_json from sqlite");
    }

    let bytes =
        fs::read(&resolved).with_context(|| format!("read fault report {}", resolved.display()))?;
    serde_json::from_slice(&bytes)
        .with_context(|| format!("parse fault report JSON {}", resolved.display()))
}
