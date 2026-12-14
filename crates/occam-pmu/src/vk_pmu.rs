//! Layer C — Native Vulkan `VK_KHR_performance_query` discovery/enumeration and
//! per-dispatch compute shader benchmark driver (`occam pmu counters`, `occam pmu bench`).
//!
//! Features:
//! - Enumerates `VK_KHR_performance_query` availability and all hardware counters per queue family
//! - Inspects `VK_KHR_pipeline_executable_properties` (registers, LMEM/stack, SMEM)
//! - Measures exact per-dispatch GPU duration via `VK_QUERY_TYPE_TIMESTAMP`
//! - Supports `VK_EXT_external_memory_host` zero-copy host DDR5 buffers for PCIe streaming proofs
//! - Runs concurrent CUPTI hardware PMU + NVML/DXGI telemetry during steady-state dispatches

#![allow(unsafe_op_in_unsafe_fn)]

use std::ffi::{CStr, CString, c_void};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use ash::vk;
use serde::{Deserialize, Serialize};
use windows::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
};

use crate::cupti_pm::{CuptiPmReport, PmuCaptureOptions, PmuStatusKind, sample_cupti_pmu_around};
use crate::diagnose::{DiagnoseVerdict, PipelineHints, classify_bottleneck_with_context};
use crate::nvml_watch::{NvmlWatchReport, WatchOptions, watch_nvml};
use crate::nvperf_pm::sample_nvperf_pmu_around;
use crate::spirv_gen::{
    SynthPushConstants, build_alu_spv, build_lmem_spill_spv, build_stream_uvec4_spv,
};
use crate::stats::SeriesStats;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VkPerformanceCounterInfo {
    pub index: u32,
    pub name: String,
    pub category: String,
    pub description: String,
    pub unit: String,
    pub storage: String,
    pub scope: String,
    pub uuid: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VkQueueFamilyCounters {
    pub queue_family_index: u32,
    pub queue_flags: String,
    pub counter_count: usize,
    pub counters: Vec<VkPerformanceCounterInfo>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VkDevicePmuCapabilities {
    pub device_index: u32,
    pub device_name: String,
    pub vendor_id: u32,
    pub device_id: u32,
    pub api_version: String,
    pub driver_version: u32,
    pub performance_query_supported: bool,
    pub pipeline_executable_properties_supported: bool,
    pub external_memory_host_supported: bool,
    pub memory_budget_supported: bool,
    pub calibrated_timestamps_supported: bool,
    pub queue_families: Vec<VkQueueFamilyCounters>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SyntheticKind {
    Alu,
    Gddr7,
    Pcie,
    Lmem,
}

impl SyntheticKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Alu => "alu",
            Self::Gddr7 => "gddr7",
            Self::Pcie => "pcie",
            Self::Lmem => "lmem",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BenchOptions {
    pub device_index: u32,
    pub synthetic: Option<SyntheticKind>,
    pub spv_path: Option<String>,
    pub entry: String,
    pub workgroups: [u32; 3],
    pub buffer_mib: usize,
    pub duration_ms: u64,
    pub sample_hz: u32,
    pub metrics_spec: String,
    pub backend: String,
    pub include_samples: bool,
}

impl Default for BenchOptions {
    fn default() -> Self {
        Self {
            device_index: 0,
            synthetic: Some(SyntheticKind::Alu),
            spv_path: None,
            entry: "main".to_string(),
            workgroups: [1024, 1, 1],
            buffer_mib: 256,
            duration_ms: 1500,
            sample_hz: 500,
            metrics_spec: "overview".to_string(),
            backend: "auto".to_string(),
            include_samples: false,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PipelineExecSummary {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registers: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lmem_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stack_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub smem_bytes: Option<u64>,
    pub raw_stats: Vec<(String, String)>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BenchReport {
    pub workload: String,
    pub device_name: String,
    pub shader_blake3: String,
    pub workgroups: [u32; 3],
    pub memory_backing: String,
    pub buffer_mib: usize,
    pub dispatches_executed: usize,
    pub dispatch_gpu_ms: SeriesStats,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub achieved_effective_gb_s: Option<f64>,
    pub pipeline_stats: PipelineExecSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pmu: Option<CuptiPmReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nvml: Option<NvmlWatchReport>,
    pub verdict: DiagnoseVerdict,
}

/// Probe all Vulkan physical devices for `VK_KHR_performance_query` and enumerate all
/// per-queue-family counters when exposed.
pub fn probe_vk_pmu_capabilities(filter: Option<&str>) -> Result<Vec<VkDevicePmuCapabilities>> {
    let entry = unsafe { ash::Entry::load() }.context("failed to load vulkan-1.dll")?;
    let app_name = CString::new("occam-pmu")?;
    let app_info = vk::ApplicationInfo::default()
        .application_name(&app_name)
        .engine_name(&app_name)
        .api_version(vk::make_api_version(0, 1, 3, 0));
    let create_info = vk::InstanceCreateInfo::default().application_info(&app_info);
    let instance =
        unsafe { entry.create_instance(&create_info, None) }.context("vkCreateInstance failed")?;

    let phys_devs = unsafe { instance.enumerate_physical_devices() }
        .context("vkEnumeratePhysicalDevices failed")?;
    let perf_fn = ash::khr::performance_query::Instance::new(&entry, &instance);
    let filter_lc = filter.map(|f| f.to_ascii_lowercase());

    let mut out = Vec::new();
    for (idx, pdev) in phys_devs.into_iter().enumerate() {
        let props = unsafe { instance.get_physical_device_properties(pdev) };
        let name = unsafe { CStr::from_ptr(props.device_name.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        let exts =
            unsafe { instance.enumerate_device_extension_properties(pdev) }.unwrap_or_default();
        let has_ext = |target: &str| -> bool {
            exts.iter().any(|e| {
                unsafe { CStr::from_ptr(e.extension_name.as_ptr()) }
                    .to_str()
                    .is_ok_and(|s| s == target)
            })
        };

        let perf_supported = has_ext("VK_KHR_performance_query");
        let pipe_exec_supported = has_ext("VK_KHR_pipeline_executable_properties");
        let ext_host_supported = has_ext("VK_EXT_external_memory_host");
        let mem_budget_supported = has_ext("VK_EXT_memory_budget");
        let cal_ts_supported =
            has_ext("VK_KHR_calibrated_timestamps") || has_ext("VK_EXT_calibrated_timestamps");

        let qf_props = unsafe { instance.get_physical_device_queue_family_properties(pdev) };
        let mut queue_families = Vec::new();
        for (qf_idx, qfp) in qf_props.iter().enumerate() {
            let mut flags = Vec::new();
            if qfp.queue_flags.contains(vk::QueueFlags::GRAPHICS) {
                flags.push("GRAPHICS");
            }
            if qfp.queue_flags.contains(vk::QueueFlags::COMPUTE) {
                flags.push("COMPUTE");
            }
            if qfp.queue_flags.contains(vk::QueueFlags::TRANSFER) {
                flags.push("TRANSFER");
            }
            if qfp.queue_flags.contains(vk::QueueFlags::SPARSE_BINDING) {
                flags.push("SPARSE");
            }

            let mut counters = Vec::new();
            if perf_supported
                && let Ok(cnt) = unsafe {
                    perf_fn.enumerate_physical_device_queue_family_performance_query_counters_len(
                        pdev,
                        qf_idx as u32,
                    )
                }
                && cnt > 0
            {
                let mut raw_counters = vec![vk::PerformanceCounterKHR::default(); cnt];
                let mut raw_descs = vec![vk::PerformanceCounterDescriptionKHR::default(); cnt];
                if unsafe {
                    perf_fn.enumerate_physical_device_queue_family_performance_query_counters(
                        pdev,
                        qf_idx as u32,
                        &mut raw_counters,
                        &mut raw_descs,
                    )
                }
                .is_ok()
                {
                    for (ci, (c, d)) in raw_counters.iter().zip(raw_descs.iter()).enumerate() {
                        let cname = unsafe { CStr::from_ptr(d.name.as_ptr()) }
                            .to_string_lossy()
                            .into_owned();
                        let cat = unsafe { CStr::from_ptr(d.category.as_ptr()) }
                            .to_string_lossy()
                            .into_owned();
                        let desc = unsafe { CStr::from_ptr(d.description.as_ptr()) }
                            .to_string_lossy()
                            .into_owned();
                        if let Some(ref pat) = filter_lc
                            && !cname.to_ascii_lowercase().contains(pat)
                            && !cat.to_ascii_lowercase().contains(pat)
                        {
                            continue;
                        }
                        let uuid = c
                            .uuid
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect::<String>();
                        counters.push(VkPerformanceCounterInfo {
                            index: ci as u32,
                            name: cname,
                            category: cat,
                            description: desc,
                            unit: format!("{:?}", c.unit),
                            storage: format!("{:?}", c.storage),
                            scope: format!("{:?}", c.scope),
                            uuid,
                        });
                    }
                }
            }

            queue_families.push(VkQueueFamilyCounters {
                queue_family_index: qf_idx as u32,
                queue_flags: flags.join("|"),
                counter_count: counters.len(),
                counters,
            });
        }

        let api_version = format!(
            "{}.{}.{}",
            vk::api_version_major(props.api_version),
            vk::api_version_minor(props.api_version),
            vk::api_version_patch(props.api_version)
        );
        out.push(VkDevicePmuCapabilities {
            device_index: idx as u32,
            device_name: name,
            vendor_id: props.vendor_id,
            device_id: props.device_id,
            api_version,
            driver_version: props.driver_version,
            performance_query_supported: perf_supported,
            pipeline_executable_properties_supported: pipe_exec_supported,
            external_memory_host_supported: ext_host_supported,
            memory_budget_supported: mem_budget_supported,
            calibrated_timestamps_supported: cal_ts_supported,
            queue_families,
        });
    }

    unsafe { instance.destroy_instance(None) };
    Ok(out)
}

struct HostAlignedBuffer {
    ptr: *mut c_void,
}

impl HostAlignedBuffer {
    fn alloc_initialized(len: usize) -> Result<Self> {
        // VirtualAlloc always returns 64 KiB aligned pages (exceeds all Vulkan minImportedHostPointerAlignment).
        let ptr = unsafe { VirtualAlloc(None, len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) };
        if ptr.is_null() {
            bail!("VirtualAlloc({len} bytes) failed");
        }
        // Fault every 4 KiB page with non-zero pattern so Windows maps physical DDR5 pages (not shared zero page).
        let slice = unsafe { std::slice::from_raw_parts_mut(ptr as *mut u32, len / 4) };
        let mut i = 0usize;
        while i < slice.len() {
            slice[i] = (i as u32).wrapping_mul(2654435761) ^ 0xA5A5_5A5A;
            i += 1024; // 1 write per 4 KiB page faults it into physical RAM fast (~15 ms for 256 MiB)
        }
        Ok(Self { ptr })
    }
}

impl Drop for HostAlignedBuffer {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                let _ = VirtualFree(self.ptr, 0, MEM_RELEASE);
            }
        }
    }
}

/// Run a real Vulkan compute shader benchmark (either built-in synthetic proof or custom `.spv`)
/// with GPU timestamps, pipeline executable stats, and concurrent CUPTI PMU + NVML telemetry.
pub fn run_bench(opts: &BenchOptions) -> Result<BenchReport> {
    let (workload_name, spv_words, is_stream, use_host_ext) = if let Some(kind) = opts.synthetic {
        match kind {
            SyntheticKind::Alu => ("synthetic:alu".to_string(), build_alu_spv(), false, false),
            SyntheticKind::Gddr7 => (
                "synthetic:gddr7".to_string(),
                build_stream_uvec4_spv(),
                true,
                false,
            ),
            SyntheticKind::Pcie => (
                "synthetic:pcie".to_string(),
                build_stream_uvec4_spv(),
                true,
                true,
            ),
            SyntheticKind::Lmem => (
                "synthetic:lmem".to_string(),
                build_lmem_spill_spv(),
                false,
                false,
            ),
        }
    } else if let Some(ref spv_path) = opts.spv_path {
        let bytes = std::fs::read(Path::new(spv_path))
            .with_context(|| format!("failed to read SPIR-V {spv_path}"))?;
        if bytes.len() < 20 || bytes.len() % 4 != 0 {
            bail!("invalid SPIR-V file size ({} bytes)", bytes.len());
        }
        let words: Vec<u32> = bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        (format!("spv:{spv_path}"), words, false, false)
    } else {
        bail!("either --synthetic or a .spv path must be specified");
    };

    let spv_bytes: Vec<u8> = spv_words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let shader_blake3 = blake3::hash(&spv_bytes).to_hex().to_string();

    let entry = unsafe { ash::Entry::load() }.context("failed to load vulkan-1.dll")?;
    let app_name = CString::new("occam-pmu-bench")?;
    let app_info = vk::ApplicationInfo::default()
        .application_name(&app_name)
        .engine_name(&app_name)
        .api_version(vk::make_api_version(0, 1, 3, 0));
    let ici = vk::InstanceCreateInfo::default().application_info(&app_info);
    let instance = unsafe { entry.create_instance(&ici, None) }.context("vkCreateInstance")?;

    let phys_devs = unsafe { instance.enumerate_physical_devices() }?;
    let pdev = *phys_devs
        .get(opts.device_index as usize)
        .context("Vulkan physical device index out of range")?;
    let props = unsafe { instance.get_physical_device_properties(pdev) };
    let device_name = unsafe { CStr::from_ptr(props.device_name.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    let timestamp_period_ns = props.limits.timestamp_period as f64;

    let exts = unsafe { instance.enumerate_device_extension_properties(pdev) }?;
    let has_ext = |target: &str| -> bool {
        exts.iter().any(|e| {
            unsafe { CStr::from_ptr(e.extension_name.as_ptr()) }
                .to_str()
                .is_ok_and(|s| s == target)
        })
    };

    let has_pipe_exec = has_ext("VK_KHR_pipeline_executable_properties");
    let has_ext_host = has_ext("VK_EXT_external_memory_host");
    if use_host_ext && !has_ext_host {
        unsafe { instance.destroy_instance(None) };
        bail!(
            "device '{device_name}' does not expose VK_EXT_external_memory_host required for PCIe DDR5 proof"
        );
    }

    // Pick a compute queue family with timestamp support
    let qf_props = unsafe { instance.get_physical_device_queue_family_properties(pdev) };
    let qf_index = qf_props
        .iter()
        .position(|q| q.queue_flags.contains(vk::QueueFlags::COMPUTE) && q.timestamp_valid_bits > 0)
        .or_else(|| {
            qf_props
                .iter()
                .position(|q| q.queue_flags.contains(vk::QueueFlags::COMPUTE))
        })
        .context("no compute queue family found")? as u32;

    let mut enabled_exts: Vec<*const i8> = Vec::new();
    let ext_pipe = CString::new("VK_KHR_pipeline_executable_properties")?;
    let ext_host = CString::new("VK_EXT_external_memory_host")?;
    if has_pipe_exec {
        enabled_exts.push(ext_pipe.as_ptr());
    }
    if use_host_ext {
        enabled_exts.push(ext_host.as_ptr());
    }

    let q_prio = [1.0f32];
    let qci = [vk::DeviceQueueCreateInfo::default()
        .queue_family_index(qf_index)
        .queue_priorities(&q_prio)];
    let mut pipe_exec_feat = vk::PhysicalDevicePipelineExecutablePropertiesFeaturesKHR::default()
        .pipeline_executable_info(true);
    let mut dci = vk::DeviceCreateInfo::default()
        .queue_create_infos(&qci)
        .enabled_extension_names(&enabled_exts);
    if has_pipe_exec {
        dci = dci.push_next(&mut pipe_exec_feat);
    }

    let device = unsafe { instance.create_device(pdev, &dci, None) }.context("vkCreateDevice")?;
    let queue = unsafe { device.get_device_queue(qf_index, 0) };
    let mem_props = unsafe { instance.get_physical_device_memory_properties(pdev) };

    // Allocate primary buffer (512 MiB for GDDR7 to completely defeat 48-96 MiB L2 caches,
    // 256 MiB for PCIe host DDR5, 4 MiB sink for ALU/LMEM)
    let default_mib = match opts.synthetic {
        Some(SyntheticKind::Gddr7) => opts.buffer_mib.max(512),
        _ => opts.buffer_mib.max(16),
    };
    let buf_mib = default_mib.next_power_of_two();
    let stream_bytes = buf_mib * 1024 * 1024;
    let sink_bytes: usize = 4 * 1024 * 1024;

    let mut host_backing: Option<HostAlignedBuffer> = None;
    let (primary_buf, primary_mem, memory_backing) = if is_stream && use_host_ext {
        let hb = HostAlignedBuffer::alloc_initialized(stream_bytes)?;
        let ext_host_fn = ash::ext::external_memory_host::Device::new(&instance, &device);
        let mut host_props = vk::MemoryHostPointerPropertiesEXT::default();
        unsafe {
            (ext_host_fn.fp().get_memory_host_pointer_properties_ext)(
                device.handle(),
                vk::ExternalMemoryHandleTypeFlags::HOST_ALLOCATION_EXT,
                hb.ptr,
                &mut host_props,
            )
            .result()
        }
        .context("vkGetMemoryHostPointerPropertiesEXT")?;

        let mut ext_buf_ci = vk::ExternalMemoryBufferCreateInfo::default()
            .handle_types(vk::ExternalMemoryHandleTypeFlags::HOST_ALLOCATION_EXT);
        let bci = vk::BufferCreateInfo::default()
            .size(stream_bytes as u64)
            .usage(vk::BufferUsageFlags::STORAGE_BUFFER)
            .sharing_mode(vk::SharingMode::EXCLUSIVE)
            .push_next(&mut ext_buf_ci);
        let buf = unsafe { device.create_buffer(&bci, None) }?;
        let req = unsafe { device.get_buffer_memory_requirements(buf) };
        let combined_bits = req.memory_type_bits & host_props.memory_type_bits;
        let mem_type =
            find_mem_type(&mem_props, combined_bits, vk::MemoryPropertyFlags::empty())
                .context("no compatible Vulkan memory type for VK_EXT_external_memory_host")?;
        let mut import_info = vk::ImportMemoryHostPointerInfoEXT::default()
            .handle_type(vk::ExternalMemoryHandleTypeFlags::HOST_ALLOCATION_EXT)
            .host_pointer(hb.ptr);
        let mai = vk::MemoryAllocateInfo::default()
            .allocation_size(req.size)
            .memory_type_index(mem_type)
            .push_next(&mut import_info);
        let mem = unsafe { device.allocate_memory(&mai, None) }
            .context("vkAllocateMemory(HOST_ALLOCATION_EXT)")?;
        unsafe { device.bind_buffer_memory(buf, mem, 0) }?;
        host_backing = Some(hb);
        (
            buf,
            mem,
            "VK_EXT_external_memory_host (System DDR5 over PCIe)".to_string(),
        )
    } else if is_stream {
        let (buf, mem) = create_device_buffer(
            &device,
            &mem_props,
            stream_bytes as u64,
            vk::BufferUsageFlags::STORAGE_BUFFER | vk::BufferUsageFlags::TRANSFER_DST,
            vk::MemoryPropertyFlags::DEVICE_LOCAL,
        )?;
        (buf, mem, "DEVICE_LOCAL (GDDR7 VRAM)".to_string())
    } else {
        let (buf, mem) = create_device_buffer(
            &device,
            &mem_props,
            sink_bytes as u64,
            vk::BufferUsageFlags::STORAGE_BUFFER,
            vk::MemoryPropertyFlags::DEVICE_LOCAL,
        )?;
        (buf, mem, "DEVICE_LOCAL (GDDR7 VRAM)".to_string())
    };

    let sink_pair = if is_stream {
        Some(create_device_buffer(
            &device,
            &mem_props,
            sink_bytes as u64,
            vk::BufferUsageFlags::STORAGE_BUFFER,
            vk::MemoryPropertyFlags::DEVICE_LOCAL,
        )?)
    } else {
        None
    };

    // Descriptor set layout & pool
    let mut bindings = vec![
        vk::DescriptorSetLayoutBinding::default()
            .binding(0)
            .descriptor_type(vk::DescriptorType::STORAGE_BUFFER)
            .descriptor_count(1)
            .stage_flags(vk::ShaderStageFlags::COMPUTE),
    ];
    if is_stream {
        bindings.push(
            vk::DescriptorSetLayoutBinding::default()
                .binding(1)
                .descriptor_type(vk::DescriptorType::STORAGE_BUFFER)
                .descriptor_count(1)
                .stage_flags(vk::ShaderStageFlags::COMPUTE),
        );
    }
    let dsl = unsafe {
        device.create_descriptor_set_layout(
            &vk::DescriptorSetLayoutCreateInfo::default().bindings(&bindings),
            None,
        )
    }?;
    let pc_ranges = [vk::PushConstantRange::default()
        .stage_flags(vk::ShaderStageFlags::COMPUTE)
        .offset(0)
        .size(std::mem::size_of::<SynthPushConstants>() as u32)];
    let set_layouts = [dsl];
    let pipe_layout = unsafe {
        device.create_pipeline_layout(
            &vk::PipelineLayoutCreateInfo::default()
                .set_layouts(&set_layouts)
                .push_constant_ranges(&pc_ranges),
            None,
        )
    }?;

    let shader_mod = unsafe {
        device.create_shader_module(
            &vk::ShaderModuleCreateInfo::default().code(&spv_words),
            None,
        )
    }
    .context("vkCreateShaderModule failed")?;

    let entry_c = CString::new(opts.entry.as_str())?;
    let stage = vk::PipelineShaderStageCreateInfo::default()
        .stage(vk::ShaderStageFlags::COMPUTE)
        .module(shader_mod)
        .name(&entry_c);
    let mut pipe_flags = vk::PipelineCreateFlags::empty();
    if has_pipe_exec {
        pipe_flags |= vk::PipelineCreateFlags::CAPTURE_STATISTICS_KHR;
    }
    let cpci = [vk::ComputePipelineCreateInfo::default()
        .flags(pipe_flags)
        .stage(stage)
        .layout(pipe_layout)];
    let pipelines =
        unsafe { device.create_compute_pipelines(vk::PipelineCache::null(), &cpci, None) }
            .map_err(|(_, e)| anyhow::anyhow!("vkCreateComputePipelines failed: {e:?}"))?;
    let pipeline = pipelines[0];

    let pipeline_stats = if has_pipe_exec {
        query_pipeline_exec_stats(&instance, &device, pipeline)
    } else {
        PipelineExecSummary::default()
    };

    // Allocate descriptor set
    let pool_sizes = [vk::DescriptorPoolSize::default()
        .ty(vk::DescriptorType::STORAGE_BUFFER)
        .descriptor_count(if is_stream { 2 } else { 1 })];
    let desc_pool = unsafe {
        device.create_descriptor_pool(
            &vk::DescriptorPoolCreateInfo::default()
                .max_sets(1)
                .pool_sizes(&pool_sizes),
            None,
        )
    }?;
    let desc_set = unsafe {
        device.allocate_descriptor_sets(
            &vk::DescriptorSetAllocateInfo::default()
                .descriptor_pool(desc_pool)
                .set_layouts(&set_layouts),
        )
    }?[0];

    let bi0 = [vk::DescriptorBufferInfo::default()
        .buffer(primary_buf)
        .offset(0)
        .range(vk::WHOLE_SIZE)];
    let mut writes = vec![
        vk::WriteDescriptorSet::default()
            .dst_set(desc_set)
            .dst_binding(0)
            .descriptor_type(vk::DescriptorType::STORAGE_BUFFER)
            .buffer_info(&bi0),
    ];
    let bi1;
    if let Some((sink_buf, _)) = sink_pair {
        bi1 = [vk::DescriptorBufferInfo::default()
            .buffer(sink_buf)
            .offset(0)
            .range(vk::WHOLE_SIZE)];
        writes.push(
            vk::WriteDescriptorSet::default()
                .dst_set(desc_set)
                .dst_binding(1)
                .descriptor_type(vk::DescriptorType::STORAGE_BUFFER)
                .buffer_info(&bi1),
        );
    }
    unsafe { device.update_descriptor_sets(&writes, &[]) };

    let cmd_pool = unsafe {
        device.create_command_pool(
            &vk::CommandPoolCreateInfo::default()
                .queue_family_index(qf_index)
                .flags(vk::CommandPoolCreateFlags::RESET_COMMAND_BUFFER),
            None,
        )
    }?;
    let cmd = unsafe {
        device.allocate_command_buffers(
            &vk::CommandBufferAllocateInfo::default()
                .command_pool(cmd_pool)
                .level(vk::CommandBufferLevel::PRIMARY)
                .command_buffer_count(1),
        )
    }?[0];
    let query_pool = unsafe {
        device.create_query_pool(
            &vk::QueryPoolCreateInfo::default()
                .query_type(vk::QueryType::TIMESTAMP)
                .query_count(2),
            None,
        )
    }?;
    let fence = unsafe { device.create_fence(&vk::FenceCreateInfo::default(), None) }?;

    // Initialize DEVICE_LOCAL GDDR7 buffer with pseudo-random uncompressible data via staging copy
    // so NVIDIA L2/CBC compression cannot collapse reads (measures true physical GDDR7 bandwidth).
    if is_stream && !use_host_ext {
        let chunk_bytes: usize = 32 * 1024 * 1024;
        let (stg_buf, stg_mem) = create_device_buffer(
            &device,
            &mem_props,
            chunk_bytes as u64,
            vk::BufferUsageFlags::TRANSFER_SRC,
            vk::MemoryPropertyFlags::HOST_VISIBLE | vk::MemoryPropertyFlags::HOST_COHERENT,
        )?;
        unsafe {
            let mapped =
                device.map_memory(stg_mem, 0, chunk_bytes as u64, vk::MemoryMapFlags::empty())?;
            let words = std::slice::from_raw_parts_mut(mapped as *mut u32, chunk_bytes / 4);
            let mut state = 0x9E37_79B9u32;
            for w in words.iter_mut() {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                *w = state;
            }
            device.unmap_memory(stg_mem);

            device.begin_command_buffer(
                cmd,
                &vk::CommandBufferBeginInfo::default()
                    .flags(vk::CommandBufferUsageFlags::ONE_TIME_SUBMIT),
            )?;
            let mut off = 0u64;
            while (off as usize) < stream_bytes {
                let copy_len = (chunk_bytes as u64).min((stream_bytes as u64) - off);
                let region = vk::BufferCopy::default()
                    .src_offset(0)
                    .dst_offset(off)
                    .size(copy_len);
                device.cmd_copy_buffer(cmd, stg_buf, primary_buf, &[region]);
                off += copy_len;
            }
            let barrier = vk::BufferMemoryBarrier::default()
                .src_access_mask(vk::AccessFlags::TRANSFER_WRITE)
                .dst_access_mask(vk::AccessFlags::SHADER_READ)
                .buffer(primary_buf)
                .offset(0)
                .size(vk::WHOLE_SIZE);
            device.cmd_pipeline_barrier(
                cmd,
                vk::PipelineStageFlags::TRANSFER,
                vk::PipelineStageFlags::COMPUTE_SHADER,
                vk::DependencyFlags::empty(),
                &[],
                &[barrier],
                &[],
            );
            device.end_command_buffer(cmd)?;
            let cmds = [cmd];
            let si = [vk::SubmitInfo::default().command_buffers(&cmds)];
            device.queue_submit(queue, &si, fence)?;
            device.wait_for_fences(&[fence], true, u64::MAX)?;
            device.reset_fences(&[fence])?;
            device.destroy_buffer(stg_buf, None);
            device.free_memory(stg_mem, None);
        }
    }

    // Calibrate workload parameters so each dispatch runs ~3-100 ms (clean, steady GPU saturation without TDR!)
    let (wg, push_base, bytes_per_dispatch): ([u32; 3], SynthPushConstants, Option<u64>) =
        match opts.synthetic {
            Some(SyntheticKind::Alu) => (
                [4096, 1, 1], // 1,048,576 threads
                SynthPushConstants {
                    iters: 16384, // ~3.0 ms/dispatch of pure FP32 FMA compute
                    mask: 1023,
                    stride: 1,
                    seed: 0x1337,
                },
                None,
            ),
            Some(SyntheticKind::Gddr7) => {
                // Single sequential pass over the entire >=512 MiB buffer per dispatch (zero L2 reuse!):
                // every byte is read exactly once per dispatch, completely evicting the L2 cache
                // and saturating physical GDDR7 DRAM bandwidth (~750-850 GB/s on RTX 5070 Ti).
                let num_uvec4 = (stream_bytes / 16) as u32;
                let wgx = 16384u32; // 4,194,304 threads -> 4M * 16 B = 64 MiB per load
                let threads = wgx * 256;
                // Each loop iter does 4 unrolled uvec4 loads = 64 B/thread = 256 MiB across all threads.
                let iters = (stream_bytes / (threads as usize * 64)).max(1) as u32;
                let bytes = threads as u64 * iters as u64 * 64;
                (
                    [wgx, 1, 1],
                    SynthPushConstants {
                        iters,
                        mask: num_uvec4 - 1,
                        stride: threads,
                        seed: 0,
                    },
                    Some(bytes),
                )
            }
            Some(SyntheticKind::Pcie) => {
                // Stream host DDR5 over PCIe Gen4 x16 (~25 GB/s): 512 MiB/dispatch = ~20 ms/dispatch!
                let num_uvec4 = (stream_bytes / 16) as u32;
                let wgx = 2048u32; // 524,288 threads
                let threads = wgx * 256;
                let iters = 16u32; // 16 * 32 MiB = 512 MiB read across PCIe per dispatch (~20 ms)
                let bytes = threads as u64 * iters as u64 * 64;
                (
                    [wgx, 1, 1],
                    SynthPushConstants {
                        iters,
                        mask: num_uvec4 - 1,
                        stride: threads,
                        seed: 0,
                    },
                    Some(bytes),
                )
            }
            Some(SyntheticKind::Lmem) => (
                [2048, 1, 1], // 524,288 threads * 2048 B LMEM = 1 GiB working set spilling heavily!
                SynthPushConstants {
                    iters: 128, // ~95 ms/dispatch, heavy LMEM spill traffic well below TDR
                    mask: 1023,
                    stride: 137,
                    seed: 0x9E37_79B9,
                },
                None,
            ),
            None => (
                opts.workgroups,
                SynthPushConstants {
                    iters: 1024,
                    mask: 1023,
                    stride: 1,
                    seed: 1,
                },
                None,
            ),
        };

    let submit_one = |seed_offset: u32| -> Result<f64> {
        let mut pc = push_base;
        pc.seed = pc.seed.wrapping_add(seed_offset.wrapping_mul(17));
        let pc_bytes = unsafe {
            std::slice::from_raw_parts(
                (&pc as *const SynthPushConstants) as *const u8,
                std::mem::size_of::<SynthPushConstants>(),
            )
        };
        unsafe {
            device
                .reset_command_buffer(cmd, vk::CommandBufferResetFlags::empty())
                .context("reset_command_buffer")?;
            device
                .begin_command_buffer(
                    cmd,
                    &vk::CommandBufferBeginInfo::default()
                        .flags(vk::CommandBufferUsageFlags::ONE_TIME_SUBMIT),
                )
                .context("begin_command_buffer")?;
            device.cmd_reset_query_pool(cmd, query_pool, 0, 2);
            device.cmd_bind_pipeline(cmd, vk::PipelineBindPoint::COMPUTE, pipeline);
            device.cmd_bind_descriptor_sets(
                cmd,
                vk::PipelineBindPoint::COMPUTE,
                pipe_layout,
                0,
                &[desc_set],
                &[],
            );
            device.cmd_push_constants(cmd, pipe_layout, vk::ShaderStageFlags::COMPUTE, 0, pc_bytes);
            device.cmd_write_timestamp(cmd, vk::PipelineStageFlags::TOP_OF_PIPE, query_pool, 0);
            device.cmd_dispatch(cmd, wg[0], wg[1], wg[2]);
            device.cmd_write_timestamp(cmd, vk::PipelineStageFlags::BOTTOM_OF_PIPE, query_pool, 1);
            device
                .end_command_buffer(cmd)
                .context("end_command_buffer")?;

            let cmds = [cmd];
            let si = [vk::SubmitInfo::default().command_buffers(&cmds)];
            device
                .queue_submit(queue, &si, fence)
                .context("queue_submit")?;
            device
                .wait_for_fences(&[fence], true, 15_000_000_000)
                .with_context(|| format!("wait_for_fences(seed_offset={seed_offset})"))?;
            device.reset_fences(&[fence]).context("reset_fences")?;

            let mut ts = [0u64; 2];
            device
                .get_query_pool_results(query_pool, 0, &mut ts, vk::QueryResultFlags::TYPE_64)
                .context("get_query_pool_results")?;
            let delta_ns = ts[1].saturating_sub(ts[0]) as f64 * timestamp_period_ns;
            Ok(delta_ns / 1e6)
        }
    };

    // Warmup dispatches (bring clocks up to boost before opening PMU window)
    for w in 0..3 {
        let _ = submit_one(w)?;
    }
    unsafe {
        let _ = device.device_wait_idle();
    }

    // Run steady-state dispatches cleanly bracketed by CUPTI PMU + NVML telemetry
    // so CUPTI init/teardown NEVER overlaps an active Vulkan submit!
    let stop_flag = Arc::new(AtomicBool::new(false));
    let backend_lc = opts.backend.to_ascii_lowercase();
    let want_pmu = matches!(backend_lc.as_str(), "auto" | "cupti" | "nvperf");
    let want_nvml = matches!(backend_lc.as_str(), "auto" | "nvml" | "cupti" | "nvperf");

    let nvml_handle = if want_nvml {
        let nvml_opts = WatchOptions {
            device_index: opts.device_index,
            interval_ms: 20,
            delay_ms: 0,
            duration_ms: 0, // stopped explicitly via stop_flag after all passes finish
            pid: Some(std::process::id()),
            follow_child: false,
            exe_name: None,
            include_samples: opts.include_samples,
        };
        let sf = stop_flag.clone();
        Some(std::thread::spawn(move || watch_nvml(&nvml_opts, Some(sf))))
    } else {
        None
    };

    let mut dispatch_ms = Vec::new();
    let mut iter = 0u32;
    let pmu_report = if want_pmu {
        let pmu_opts = PmuCaptureOptions {
            device_index: opts.device_index,
            delay_ms: 0,
            duration_ms: opts.duration_ms.max(400),
            sample_hz: opts.sample_hz,
            metrics_spec: opts.metrics_spec.clone(),
            include_samples: opts.include_samples,
        };
        let mut run_win = |_pass_idx: usize, pass_ms: u64, _sf: &Option<Arc<AtomicBool>>| {
            let t0 = Instant::now();
            let win = Duration::from_millis(pass_ms);
            while t0.elapsed() < win {
                let ms = submit_one(iter)?;
                dispatch_ms.push(ms);
                iter = iter.wrapping_add(1);
            }
            unsafe {
                let _ = device.device_wait_idle();
            }
            Ok(())
        };
        let rep = match backend_lc.as_str() {
            "nvperf" => sample_nvperf_pmu_around(&pmu_opts, None, &mut run_win)?,
            "cupti" => sample_cupti_pmu_around(&pmu_opts, None, &mut run_win)?,
            _ => {
                let r = sample_nvperf_pmu_around(&pmu_opts, None, &mut run_win)?;
                if r.status == PmuStatusKind::LibraryNotFound {
                    sample_cupti_pmu_around(&pmu_opts, None, &mut run_win)?
                } else {
                    r
                }
            }
        };
        Some(rep)
    } else {
        let t0 = Instant::now();
        let win = Duration::from_millis(opts.duration_ms.max(400));
        while t0.elapsed() < win {
            let ms = submit_one(iter)?;
            dispatch_ms.push(ms);
            iter = iter.wrapping_add(1);
        }
        unsafe {
            let _ = device.device_wait_idle();
        }
        None
    };

    stop_flag.store(true, Ordering::Relaxed);
    let nvml_report = match nvml_handle {
        Some(h) => h
            .join()
            .map_err(|_| anyhow::anyhow!("NVML thread panicked"))?
            .ok(),
        None => None,
    };

    // Cleanly tear down Vulkan BEFORE dropping HostAlignedBuffer!
    unsafe {
        let _ = device.device_wait_idle();
        device.destroy_fence(fence, None);
        device.destroy_query_pool(query_pool, None);
        device.destroy_command_pool(cmd_pool, None);
        device.destroy_descriptor_pool(desc_pool, None);
        device.destroy_pipeline(pipeline, None);
        device.destroy_shader_module(shader_mod, None);
        device.destroy_pipeline_layout(pipe_layout, None);
        device.destroy_descriptor_set_layout(dsl, None);
        if let Some((sb, sm)) = sink_pair {
            device.destroy_buffer(sb, None);
            device.free_memory(sm, None);
        }
        device.destroy_buffer(primary_buf, None);
        device.free_memory(primary_mem, None);
        device.destroy_device(None);
        instance.destroy_instance(None);
    }
    drop(host_backing);

    let dispatch_stats = SeriesStats::from_values(&dispatch_ms);
    let achieved_effective_gb_s = bytes_per_dispatch.and_then(|b| {
        (dispatch_stats.p50 > 0.0).then(|| (b as f64 / 1e9) / (dispatch_stats.p50 / 1000.0))
    });

    let empty_map = std::collections::BTreeMap::new();
    let pmu_metrics = pmu_report
        .as_ref()
        .map(|r| &r.metrics)
        .unwrap_or(&empty_map);
    let pmu_derived = pmu_report.as_ref().map(|r| &r.derived);
    let pmu_idle_gaps = pmu_report.as_ref().and_then(|r| r.idle_gaps.as_ref());
    let hints = PipelineHints {
        lmem_bytes: pipeline_stats.lmem_bytes,
        stack_bytes: pipeline_stats.stack_bytes,
        registers: pipeline_stats.registers,
    };
    let verdict = classify_bottleneck_with_context(
        pmu_metrics,
        pmu_derived,
        pmu_idle_gaps,
        nvml_report.as_ref(),
        Some(&hints),
    );

    Ok(BenchReport {
        workload: workload_name,
        device_name,
        shader_blake3,
        workgroups: wg,
        memory_backing,
        buffer_mib: if is_stream {
            buf_mib
        } else {
            sink_bytes / (1024 * 1024)
        },
        dispatches_executed: dispatch_ms.len(),
        dispatch_gpu_ms: dispatch_stats,
        achieved_effective_gb_s,
        pipeline_stats,
        pmu: pmu_report,
        nvml: nvml_report,
        verdict,
    })
}

fn find_mem_type(
    mem_props: &vk::PhysicalDeviceMemoryProperties,
    type_bits: u32,
    required: vk::MemoryPropertyFlags,
) -> Option<u32> {
    (0..mem_props.memory_type_count).find(|&i| {
        (type_bits & (1 << i)) != 0
            && mem_props.memory_types[i as usize]
                .property_flags
                .contains(required)
    })
}

fn create_device_buffer(
    device: &ash::Device,
    mem_props: &vk::PhysicalDeviceMemoryProperties,
    size: u64,
    usage: vk::BufferUsageFlags,
    props: vk::MemoryPropertyFlags,
) -> Result<(vk::Buffer, vk::DeviceMemory)> {
    let buf = unsafe {
        device.create_buffer(
            &vk::BufferCreateInfo::default()
                .size(size)
                .usage(usage)
                .sharing_mode(vk::SharingMode::EXCLUSIVE),
            None,
        )
    }?;
    let req = unsafe { device.get_buffer_memory_requirements(buf) };
    let mem_type = find_mem_type(mem_props, req.memory_type_bits, props)
        .or_else(|| {
            find_mem_type(
                mem_props,
                req.memory_type_bits,
                vk::MemoryPropertyFlags::empty(),
            )
        })
        .context("no suitable Vulkan memory type")?;
    let mem = unsafe {
        device.allocate_memory(
            &vk::MemoryAllocateInfo::default()
                .allocation_size(req.size)
                .memory_type_index(mem_type),
            None,
        )
    }?;
    unsafe { device.bind_buffer_memory(buf, mem, 0) }?;
    Ok((buf, mem))
}

fn query_pipeline_exec_stats(
    instance: &ash::Instance,
    device: &ash::Device,
    pipeline: vk::Pipeline,
) -> PipelineExecSummary {
    let mut summary = PipelineExecSummary::default();
    let pipe_fn = ash::khr::pipeline_executable_properties::Device::new(instance, device);
    let info = vk::PipelineInfoKHR::default().pipeline(pipeline);
    let Ok(execs) = (unsafe { pipe_fn.get_pipeline_executable_properties(&info) }) else {
        return summary;
    };
    for idx in 0..execs.len() {
        let ei = vk::PipelineExecutableInfoKHR::default()
            .pipeline(pipeline)
            .executable_index(idx as u32);
        let Ok(stats) = (unsafe { pipe_fn.get_pipeline_executable_statistics(&ei) }) else {
            continue;
        };
        for st in stats {
            let name = unsafe { CStr::from_ptr(st.name.as_ptr()) }
                .to_string_lossy()
                .into_owned();
            let (val_str, as_u64) = match st.format {
                vk::PipelineExecutableStatisticFormatKHR::BOOL32 => {
                    let v = unsafe { st.value.b32 } != 0;
                    (v.to_string(), Some(v as u64))
                }
                vk::PipelineExecutableStatisticFormatKHR::INT64 => {
                    let v = unsafe { st.value.i64 };
                    (v.to_string(), u64::try_from(v).ok())
                }
                vk::PipelineExecutableStatisticFormatKHR::UINT64 => {
                    let v = unsafe { st.value.u64 };
                    (v.to_string(), Some(v))
                }
                vk::PipelineExecutableStatisticFormatKHR::FLOAT64 => {
                    let v = unsafe { st.value.f64 };
                    (format!("{v:.3}"), None)
                }
                _ => ("?".to_string(), None),
            };
            let lc = name.to_ascii_lowercase();
            if let Some(v) = as_u64 {
                if lc.contains("register") {
                    summary.registers = Some(v);
                } else if lc.contains("local memory") || lc.contains("local_memory") {
                    // NVIDIA encodes a high flag bit (2^36) in Local Memory Size on some drivers; low 32 bits = spill bytes/thread.
                    summary.lmem_bytes = Some(v & 0xFFFF_FFFF);
                } else if lc.contains("stack") {
                    summary.stack_bytes = Some(v);
                } else if lc.contains("shared memory") || lc.contains("shared_memory") {
                    summary.smem_bytes = Some(v);
                }
            }
            summary.raw_stats.push((name, val_str));
        }
    }
    summary
}
