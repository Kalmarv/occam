//! Live Vulkan GPU shader profiler:
//! - `VK_KHR_pipeline_executable_properties`: Register / Stack / LMEM / SMEM / SASS + compile ms
//! - `VK_EXT_memory_budget`: per-shader VRAM & host-heap jump scanning across `.spv` / shader binaries

use crate::census::{self, SpirvCensus};
use crate::sass::{self, AuditOptions, SassAudit};
use anyhow::{Context, Result, bail, ensure};
use ash::{Entry, vk};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    ffi::{CStr, CString, c_char},
    fs,
    path::{Path, PathBuf},
    time::Instant,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExecutableStat {
    pub name: String,
    pub description: String,
    pub format: String,
    pub value: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InternalRep {
    pub name: String,
    pub description: String,
    pub is_text: bool,
    pub byte_size: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// SM120 SASS pattern audit of this representation (`--audit`), when it is SASS text.
    #[serde(skip_serializing_if = "Option::is_none", skip_deserializing)]
    pub sass_audit: Option<SassAudit>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HighlightStats {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registers: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stack_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lmem_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub smem_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instruction_count: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExecutableInfo {
    pub name: String,
    pub description: String,
    pub stages: Vec<String>,
    pub subgroup_size: u32,
    pub highlights: HighlightStats,
    pub statistics: Vec<ExecutableStat>,
    pub internal_representations: Vec<InternalRep>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ShaderStatsReport {
    pub gpu_name: String,
    pub driver_info: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub blake3: String,
    pub size_bytes: usize,
    pub stage: String,
    pub entry: String,
    pub compile_ms: f64,
    pub executables: Vec<ExecutableInfo>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HeapBudgetSample {
    pub vram_used_bytes: u64,
    pub vram_budget_bytes: u64,
    pub host_used_bytes: u64,
    pub host_budget_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VramScanEntry {
    pub path: String,
    pub blake3: String,
    pub size_bytes: usize,
    pub stage: String,
    pub entry: String,
    pub mode: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub compile_ms: f64,
    pub vram_delta_bytes: i64,
    pub host_heap_delta_bytes: i64,
    pub vram_after_bytes: u64,
    pub host_heap_after_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VramScanReport {
    pub gpu_name: String,
    pub driver_info: String,
    pub memory_budget_supported: bool,
    pub mode: String,
    pub keep_live: bool,
    pub total_files: usize,
    pub compiled_ok: usize,
    pub failed: usize,
    pub total_compile_ms: f64,
    pub baseline: HeapBudgetSample,
    pub final_sample: HeapBudgetSample,
    pub total_vram_delta_bytes: i64,
    pub total_host_delta_bytes: i64,
    pub entries: Vec<VramScanEntry>,
}

pub struct StatsOptions {
    pub entry_override: Option<String>,
    pub stage_override: Option<String>,
    pub include_sass_text: bool,
    pub out_sass_dir: Option<PathBuf>,
    /// Run the SASS pattern audit on text representations.
    pub sass_audit: Option<AuditOptions>,
}

pub struct VramScanOptions {
    pub use_shader_object: bool,
    pub keep_live: bool,
}

pub struct VulkanShaderProfiler {
    _entry: Entry,
    instance: ash::Instance,
    physical: vk::PhysicalDevice,
    device: ash::Device,
    pub gpu_name: String,
    pub driver_info: String,
    pub memory_budget_supported: bool,
    pub shader_object_supported: bool,
    exec_props_ext: Option<ash::khr::pipeline_executable_properties::Device>,
    create_shaders_ext: Option<vk::PFN_vkCreateShadersEXT>,
    destroy_shader_ext: Option<vk::PFN_vkDestroyShaderEXT>,
    device_local_heaps: Vec<usize>,
    host_heaps: Vec<usize>,
}

impl Drop for VulkanShaderProfiler {
    fn drop(&mut self) {
        unsafe {
            self.device.destroy_device(None);
            self.instance.destroy_instance(None);
        }
    }
}

impl VulkanShaderProfiler {
    pub fn new(require_exec_props: bool) -> Result<Self> {
        unsafe {
            let entry = Entry::load().context("load Vulkan loader")?;
            let app = vk::ApplicationInfo::default().api_version(vk::API_VERSION_1_3);
            let instance = entry
                .create_instance(
                    &vk::InstanceCreateInfo::default().application_info(&app),
                    None,
                )
                .context("vkCreateInstance")?;
            let physicals = instance
                .enumerate_physical_devices()
                .context("vkEnumeratePhysicalDevices")?;
            ensure!(!physicals.is_empty(), "no Vulkan physical devices found");
            // Prefer discrete GPU.
            let physical = physicals
                .iter()
                .copied()
                .find(|&p| {
                    instance.get_physical_device_properties(p).device_type
                        == vk::PhysicalDeviceType::DISCRETE_GPU
                })
                .unwrap_or(physicals[0]);

            let props = instance.get_physical_device_properties(physical);
            let gpu_name = CStr::from_ptr(props.device_name.as_ptr())
                .to_string_lossy()
                .into_owned();
            let mut drv = vk::PhysicalDeviceDriverProperties::default();
            let mut p2 = vk::PhysicalDeviceProperties2::default().push_next(&mut drv);
            instance.get_physical_device_properties2(physical, &mut p2);
            let driver_info = CStr::from_ptr(drv.driver_info.as_ptr())
                .to_string_lossy()
                .into_owned();

            let avail = instance
                .enumerate_device_extension_properties(physical)
                .unwrap_or_default();
            let has_ext = |name: &CStr| {
                avail
                    .iter()
                    .any(|e| CStr::from_ptr(e.extension_name.as_ptr()) == name)
            };

            let has_exec_props = has_ext(c"VK_KHR_pipeline_executable_properties");
            if require_exec_props {
                ensure!(
                    has_exec_props,
                    "GPU {gpu_name} does not support VK_KHR_pipeline_executable_properties"
                );
            }
            let memory_budget_supported = has_ext(c"VK_EXT_memory_budget");
            let shader_object_supported = has_ext(c"VK_EXT_shader_object");
            let has_mesh = has_ext(c"VK_EXT_mesh_shader");
            let has_desc_buf = has_ext(c"VK_EXT_descriptor_buffer");

            // Query supported features so arbitrary game/xcl-vk SPIR-V shaders compile cleanly.
            let mut f11 = vk::PhysicalDeviceVulkan11Features::default();
            let mut f12 = vk::PhysicalDeviceVulkan12Features::default();
            let mut f13 = vk::PhysicalDeviceVulkan13Features::default();
            let mut f_exec = vk::PhysicalDevicePipelineExecutablePropertiesFeaturesKHR::default();
            let mut f_shobj = vk::PhysicalDeviceShaderObjectFeaturesEXT::default();
            let mut f_mesh = vk::PhysicalDeviceMeshShaderFeaturesEXT::default();
            let mut f_descbuf = vk::PhysicalDeviceDescriptorBufferFeaturesEXT::default();

            let mut f2 = vk::PhysicalDeviceFeatures2::default()
                .push_next(&mut f11)
                .push_next(&mut f12)
                .push_next(&mut f13);
            if has_exec_props {
                f2 = f2.push_next(&mut f_exec);
            }
            if shader_object_supported {
                f2 = f2.push_next(&mut f_shobj);
            }
            if has_mesh {
                f2 = f2.push_next(&mut f_mesh);
            }
            if has_desc_buf {
                f2 = f2.push_next(&mut f_descbuf);
            }
            instance.get_physical_device_features2(physical, &mut f2);

            let mut exts: Vec<*const c_char> = Vec::new();
            if has_exec_props {
                exts.push(c"VK_KHR_pipeline_executable_properties".as_ptr());
            }
            if memory_budget_supported {
                exts.push(c"VK_EXT_memory_budget".as_ptr());
            }
            if shader_object_supported {
                exts.push(c"VK_EXT_shader_object".as_ptr());
            }
            if has_mesh {
                exts.push(c"VK_EXT_mesh_shader".as_ptr());
            }
            if has_desc_buf {
                exts.push(c"VK_EXT_descriptor_buffer".as_ptr());
            }

            let priorities = [1.0f32];
            let qcis = [vk::DeviceQueueCreateInfo::default()
                .queue_family_index(0)
                .queue_priorities(&priorities)];
            let dci = vk::DeviceCreateInfo::default()
                .queue_create_infos(&qcis)
                .enabled_extension_names(&exts)
                .push_next(&mut f2);

            let device = instance
                .create_device(physical, &dci, None)
                .context("vkCreateDevice for occam-spv")?;

            let exec_props_ext = has_exec_props
                .then(|| ash::khr::pipeline_executable_properties::Device::new(&instance, &device));
            let create_shaders_ext: Option<vk::PFN_vkCreateShadersEXT> = if shader_object_supported
            {
                instance
                    .get_device_proc_addr(device.handle(), c"vkCreateShadersEXT".as_ptr())
                    .map(|p| std::mem::transmute(p))
            } else {
                None
            };
            let destroy_shader_ext: Option<vk::PFN_vkDestroyShaderEXT> = if shader_object_supported
            {
                instance
                    .get_device_proc_addr(device.handle(), c"vkDestroyShaderEXT".as_ptr())
                    .map(|p| std::mem::transmute(p))
            } else {
                None
            };

            let mem_props = instance.get_physical_device_memory_properties(physical);
            let mut device_local_heaps = Vec::new();
            let mut host_heaps = Vec::new();
            for i in 0..(mem_props.memory_heap_count as usize) {
                if mem_props.memory_heaps[i]
                    .flags
                    .contains(vk::MemoryHeapFlags::DEVICE_LOCAL)
                {
                    device_local_heaps.push(i);
                } else {
                    host_heaps.push(i);
                }
            }

            Ok(Self {
                _entry: entry,
                instance,
                physical,
                device,
                gpu_name,
                driver_info,
                memory_budget_supported,
                shader_object_supported,
                exec_props_ext,
                create_shaders_ext,
                destroy_shader_ext,
                device_local_heaps,
                host_heaps,
            })
        }
    }

    pub fn sample_memory_budget(&self) -> HeapBudgetSample {
        if !self.memory_budget_supported {
            return HeapBudgetSample {
                vram_used_bytes: 0,
                vram_budget_bytes: 0,
                host_used_bytes: 0,
                host_budget_bytes: 0,
            };
        }
        unsafe {
            let mut budget = vk::PhysicalDeviceMemoryBudgetPropertiesEXT::default();
            let mut mem2 = vk::PhysicalDeviceMemoryProperties2::default().push_next(&mut budget);
            self.instance
                .get_physical_device_memory_properties2(self.physical, &mut mem2);
            let mut vram_used = 0u64;
            let mut vram_budget = 0u64;
            let mut host_used = 0u64;
            let mut host_budget = 0u64;
            for &i in &self.device_local_heaps {
                vram_used = vram_used.saturating_add(budget.heap_usage[i]);
                vram_budget = vram_budget.saturating_add(budget.heap_budget[i]);
            }
            for &i in &self.host_heaps {
                host_used = host_used.saturating_add(budget.heap_usage[i]);
                host_budget = host_budget.saturating_add(budget.heap_budget[i]);
            }
            HeapBudgetSample {
                vram_used_bytes: vram_used,
                vram_budget_bytes: vram_budget,
                host_used_bytes: host_used,
                host_budget_bytes: host_budget,
            }
        }
    }

    pub fn inspect_spirv_bytes(
        &self,
        bytes: &[u8],
        path: Option<String>,
        opts: &StatsOptions,
    ) -> Result<ShaderStatsReport> {
        let exec_ext = self
            .exec_props_ext
            .as_ref()
            .context("VK_KHR_pipeline_executable_properties not enabled")?;
        let words = census::bytes_to_words(bytes)?;
        let hash = blake3::hash(bytes).to_hex().to_string();
        let meta =
            census::analyze_words(&words, census::sha256_hex(bytes), bytes.len(), path.clone())?;

        let (stage_name, stage_flag, entry_name) = resolve_stage_and_entry(
            &meta,
            opts.stage_override.as_deref(),
            opts.entry_override.as_deref(),
        )?;

        let (set_layouts, layout) = self.build_layout(&meta)?;
        let module = unsafe {
            self.device
                .create_shader_module(&vk::ShaderModuleCreateInfo::default().code(&words), None)
                .context("vkCreateShaderModule")?
        };

        let flags = vk::PipelineCreateFlags::CAPTURE_STATISTICS_KHR
            | vk::PipelineCreateFlags::CAPTURE_INTERNAL_REPRESENTATIONS_KHR;
        let t0 = Instant::now();
        let pipeline_res = self.compile_pipeline(module, layout, stage_flag, &entry_name, flags);
        let compile_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let pipeline = match pipeline_res {
            Ok(p) => p,
            Err(e) => {
                unsafe {
                    self.device.destroy_shader_module(module, None);
                    self.device.destroy_pipeline_layout(layout, None);
                    for l in set_layouts {
                        self.device.destroy_descriptor_set_layout(l, None);
                    }
                }
                return Err(e);
            }
        };

        let executables = self.query_executables(exec_ext, pipeline, &hash, opts)?;

        unsafe {
            self.device.destroy_pipeline(pipeline, None);
            self.device.destroy_shader_module(module, None);
            self.device.destroy_pipeline_layout(layout, None);
            for l in set_layouts {
                self.device.destroy_descriptor_set_layout(l, None);
            }
        }

        Ok(ShaderStatsReport {
            gpu_name: self.gpu_name.clone(),
            driver_info: self.driver_info.clone(),
            path,
            blake3: hash,
            size_bytes: bytes.len(),
            stage: stage_name,
            entry: entry_name,
            compile_ms,
            executables,
        })
    }

    pub fn scan_vram(&self, files: &[PathBuf], opts: &VramScanOptions) -> Result<VramScanReport> {
        let mode = if opts.use_shader_object {
            ensure!(
                self.shader_object_supported && self.create_shaders_ext.is_some(),
                "VK_EXT_shader_object is not supported on {}",
                self.gpu_name
            );
            "shader_object_ext"
        } else {
            "pipeline"
        };

        let baseline = self.sample_memory_budget();
        let mut entries = Vec::with_capacity(files.len());
        let mut live_pipelines: Vec<(
            vk::Pipeline,
            vk::PipelineLayout,
            Vec<vk::DescriptorSetLayout>,
        )> = Vec::new();
        let mut live_shaders: Vec<(vk::ShaderEXT, Vec<vk::DescriptorSetLayout>)> = Vec::new();
        let mut compiled_ok = 0usize;
        let mut failed = 0usize;
        let mut total_compile_ms = 0.0f64;

        for file in files {
            let path_str = file.display().to_string();
            let bytes = match fs::read(file) {
                Ok(b) => b,
                Err(e) => {
                    failed += 1;
                    entries.push(VramScanEntry {
                        path: path_str,
                        blake3: String::new(),
                        size_bytes: 0,
                        stage: "unknown".into(),
                        entry: String::new(),
                        mode: mode.into(),
                        ok: false,
                        error: Some(format!("read failed: {e}")),
                        compile_ms: 0.0,
                        vram_delta_bytes: 0,
                        host_heap_delta_bytes: 0,
                        vram_after_bytes: 0,
                        host_heap_after_bytes: 0,
                    });
                    continue;
                }
            };
            let hash = blake3::hash(&bytes).to_hex().to_string();
            let is_spirv = bytes.len() >= 20
                && (u32::from_le_bytes(bytes[0..4].try_into().unwrap()) == census::SPIRV_MAGIC
                    || u32::from_be_bytes(bytes[0..4].try_into().unwrap()) == census::SPIRV_MAGIC);

            let before = self.sample_memory_budget();
            let t0 = Instant::now();

            let outcome: Result<(String, String)> = if is_spirv {
                let words = census::bytes_to_words(&bytes)?;
                let meta = census::analyze_words(
                    &words,
                    census::sha256_hex(&bytes),
                    bytes.len(),
                    Some(path_str.clone()),
                )?;
                let (stage_name, stage_flag, entry_name) =
                    resolve_stage_and_entry(&meta, None, None)?;
                let (set_layouts, layout) = self.build_layout(&meta)?;

                if opts.use_shader_object {
                    let c_entry = CString::new(entry_name.as_str())?;
                    let push = [vk::PushConstantRange::default()
                        .stage_flags(vk::ShaderStageFlags::ALL)
                        .offset(0)
                        .size(128)];
                    let ci = vk::ShaderCreateInfoEXT::default()
                        .stage(stage_flag)
                        .code_type(vk::ShaderCodeTypeEXT::SPIRV)
                        .code(&bytes)
                        .name(&c_entry)
                        .set_layouts(&set_layouts)
                        .push_constant_ranges(&push);
                    let mut sh = vk::ShaderEXT::null();
                    let r = unsafe {
                        (self.create_shaders_ext.unwrap())(
                            self.device.handle(),
                            1,
                            &ci,
                            std::ptr::null(),
                            &mut sh,
                        )
                    };
                    unsafe {
                        self.device.destroy_pipeline_layout(layout, None);
                    }
                    if r != vk::Result::SUCCESS || sh == vk::ShaderEXT::null() {
                        unsafe {
                            for l in set_layouts {
                                self.device.destroy_descriptor_set_layout(l, None);
                            }
                        }
                        Err(anyhow::anyhow!("vkCreateShadersEXT returned {r:?}"))
                    } else {
                        if opts.keep_live {
                            live_shaders.push((sh, set_layouts));
                        } else {
                            unsafe {
                                (self.destroy_shader_ext.unwrap())(
                                    self.device.handle(),
                                    sh,
                                    std::ptr::null(),
                                );
                                for l in set_layouts {
                                    self.device.destroy_descriptor_set_layout(l, None);
                                }
                            }
                        }
                        Ok((stage_name, entry_name))
                    }
                } else {
                    let module = unsafe {
                        self.device.create_shader_module(
                            &vk::ShaderModuleCreateInfo::default().code(&words),
                            None,
                        )?
                    };
                    let p_res = self.compile_pipeline(
                        module,
                        layout,
                        stage_flag,
                        &entry_name,
                        vk::PipelineCreateFlags::empty(),
                    );
                    unsafe {
                        self.device.destroy_shader_module(module, None);
                    }
                    match p_res {
                        Ok(pipe) => {
                            if opts.keep_live {
                                live_pipelines.push((pipe, layout, set_layouts));
                            } else {
                                unsafe {
                                    self.device.destroy_pipeline(pipe, None);
                                    self.device.destroy_pipeline_layout(layout, None);
                                    for l in set_layouts {
                                        self.device.destroy_descriptor_set_layout(l, None);
                                    }
                                }
                            }
                            Ok((stage_name, entry_name))
                        }
                        Err(e) => {
                            unsafe {
                                self.device.destroy_pipeline_layout(layout, None);
                                for l in set_layouts {
                                    self.device.destroy_descriptor_set_layout(l, None);
                                }
                            }
                            Err(e)
                        }
                    }
                }
            } else if opts.use_shader_object {
                // Allow scanning vendor shader-object binaries (VK_SHADER_CODE_TYPE_BINARY_EXT).
                let ci = vk::ShaderCreateInfoEXT::default()
                    .stage(vk::ShaderStageFlags::COMPUTE)
                    .code_type(vk::ShaderCodeTypeEXT::BINARY)
                    .code(&bytes)
                    .name(c"main");
                let mut sh = vk::ShaderEXT::null();
                let r = unsafe {
                    (self.create_shaders_ext.unwrap())(
                        self.device.handle(),
                        1,
                        &ci,
                        std::ptr::null(),
                        &mut sh,
                    )
                };
                if r != vk::Result::SUCCESS || sh == vk::ShaderEXT::null() {
                    Err(anyhow::anyhow!(
                        "BINARY_EXT vkCreateShadersEXT returned {r:?}"
                    ))
                } else {
                    if opts.keep_live {
                        live_shaders.push((sh, Vec::new()));
                    } else {
                        unsafe {
                            (self.destroy_shader_ext.unwrap())(
                                self.device.handle(),
                                sh,
                                std::ptr::null(),
                            );
                        }
                    }
                    Ok(("binary_ext".into(), "main".into()))
                }
            } else {
                Err(anyhow::anyhow!(
                    "not a SPIR-V file (pass --shader-object for BINARY_EXT)"
                ))
            };

            let compile_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let after = self.sample_memory_budget();
            let vram_delta = after.vram_used_bytes as i64 - before.vram_used_bytes as i64;
            let host_delta = after.host_used_bytes as i64 - before.host_used_bytes as i64;
            total_compile_ms += compile_ms;

            match outcome {
                Ok((stage, entry)) => {
                    compiled_ok += 1;
                    entries.push(VramScanEntry {
                        path: path_str,
                        blake3: hash,
                        size_bytes: bytes.len(),
                        stage,
                        entry,
                        mode: mode.into(),
                        ok: true,
                        error: None,
                        compile_ms,
                        vram_delta_bytes: vram_delta,
                        host_heap_delta_bytes: host_delta,
                        vram_after_bytes: after.vram_used_bytes,
                        host_heap_after_bytes: after.host_used_bytes,
                    });
                }
                Err(e) => {
                    failed += 1;
                    entries.push(VramScanEntry {
                        path: path_str,
                        blake3: hash,
                        size_bytes: bytes.len(),
                        stage: "unknown".into(),
                        entry: String::new(),
                        mode: mode.into(),
                        ok: false,
                        error: Some(format!("{e:#}")),
                        compile_ms,
                        vram_delta_bytes: vram_delta,
                        host_heap_delta_bytes: host_delta,
                        vram_after_bytes: after.vram_used_bytes,
                        host_heap_after_bytes: after.host_used_bytes,
                    });
                }
            }
        }

        let final_sample = self.sample_memory_budget();
        for (pipe, layout, sets) in live_pipelines {
            unsafe {
                self.device.destroy_pipeline(pipe, None);
                self.device.destroy_pipeline_layout(layout, None);
                for l in sets {
                    self.device.destroy_descriptor_set_layout(l, None);
                }
            }
        }
        for (sh, sets) in live_shaders {
            unsafe {
                (self.destroy_shader_ext.unwrap())(self.device.handle(), sh, std::ptr::null());
                for l in sets {
                    self.device.destroy_descriptor_set_layout(l, None);
                }
            }
        }

        Ok(VramScanReport {
            gpu_name: self.gpu_name.clone(),
            driver_info: self.driver_info.clone(),
            memory_budget_supported: self.memory_budget_supported,
            mode: mode.into(),
            keep_live: opts.keep_live,
            total_files: files.len(),
            compiled_ok,
            failed,
            total_compile_ms,
            total_vram_delta_bytes: final_sample.vram_used_bytes as i64
                - baseline.vram_used_bytes as i64,
            total_host_delta_bytes: final_sample.host_used_bytes as i64
                - baseline.host_used_bytes as i64,
            baseline,
            final_sample,
            entries,
        })
    }

    fn build_layout(
        &self,
        meta: &SpirvCensus,
    ) -> Result<(Vec<vk::DescriptorSetLayout>, vk::PipelineLayout)> {
        let mut by_set: BTreeMap<u32, Vec<vk::DescriptorSetLayoutBinding<'static>>> =
            BTreeMap::new();
        for b in &meta.descriptor_bindings {
            let ty = match b.kind.as_str() {
                "sampler" => vk::DescriptorType::SAMPLER,
                "combined_image_sampler" => vk::DescriptorType::COMBINED_IMAGE_SAMPLER,
                "sampled_or_storage_image" => vk::DescriptorType::SAMPLED_IMAGE,
                "uniform_buffer" => vk::DescriptorType::UNIFORM_BUFFER,
                _ => vk::DescriptorType::STORAGE_BUFFER,
            };
            by_set.entry(b.set).or_default().push(
                vk::DescriptorSetLayoutBinding::default()
                    .binding(b.binding)
                    .descriptor_type(ty)
                    .descriptor_count(1)
                    .stage_flags(vk::ShaderStageFlags::ALL),
            );
        }
        let max_set = by_set.keys().next_back().copied();
        let mut set_layouts = Vec::new();
        if let Some(max_s) = max_set {
            for s in 0..=max_s {
                let bindings = by_set.get(&s).map(Vec::as_slice).unwrap_or(&[]);
                let dsl = unsafe {
                    self.device
                        .create_descriptor_set_layout(
                            &vk::DescriptorSetLayoutCreateInfo::default().bindings(bindings),
                            None,
                        )
                        .context("vkCreateDescriptorSetLayout")?
                };
                set_layouts.push(dsl);
            }
        }
        let push = [vk::PushConstantRange::default()
            .stage_flags(vk::ShaderStageFlags::ALL)
            .offset(0)
            .size(128)];
        let layout = unsafe {
            self.device
                .create_pipeline_layout(
                    &vk::PipelineLayoutCreateInfo::default()
                        .set_layouts(&set_layouts)
                        .push_constant_ranges(&push),
                    None,
                )
                .context("vkCreatePipelineLayout")?
        };
        Ok((set_layouts, layout))
    }

    fn compile_pipeline(
        &self,
        module: vk::ShaderModule,
        layout: vk::PipelineLayout,
        stage: vk::ShaderStageFlags,
        entry: &str,
        flags: vk::PipelineCreateFlags,
    ) -> Result<vk::Pipeline> {
        let c_entry = CString::new(entry)?;
        let stage_ci = vk::PipelineShaderStageCreateInfo::default()
            .stage(stage)
            .module(module)
            .name(&c_entry);

        if stage == vk::ShaderStageFlags::COMPUTE {
            let ci = [vk::ComputePipelineCreateInfo::default()
                .flags(flags)
                .stage(stage_ci)
                .layout(layout)];
            let pipes = unsafe {
                self.device
                    .create_compute_pipelines(vk::PipelineCache::null(), &ci, None)
                    .map_err(|(_, e)| anyhow::anyhow!("vkCreateComputePipelines failed: {e:?}"))?
            };
            return Ok(pipes[0]);
        }

        // Graphics / Mesh pipeline using Vulkan 1.3 dynamic rendering.
        let stages = [stage_ci];
        let vi = vk::PipelineVertexInputStateCreateInfo::default();
        let ia = vk::PipelineInputAssemblyStateCreateInfo::default()
            .topology(vk::PrimitiveTopology::TRIANGLE_LIST);
        let vp = vk::PipelineViewportStateCreateInfo::default()
            .viewport_count(1)
            .scissor_count(1);
        let rs = vk::PipelineRasterizationStateCreateInfo::default()
            .polygon_mode(vk::PolygonMode::FILL)
            .line_width(1.0);
        let ms = vk::PipelineMultisampleStateCreateInfo::default()
            .rasterization_samples(vk::SampleCountFlags::TYPE_1);
        let ds = vk::PipelineDepthStencilStateCreateInfo::default();
        let att = [vk::PipelineColorBlendAttachmentState::default()
            .color_write_mask(vk::ColorComponentFlags::RGBA)];
        let cb = vk::PipelineColorBlendStateCreateInfo::default().attachments(&att);
        let dyn_states = [vk::DynamicState::VIEWPORT, vk::DynamicState::SCISSOR];
        let dyn_ci = vk::PipelineDynamicStateCreateInfo::default().dynamic_states(&dyn_states);
        let color_fmt = [vk::Format::R8G8B8A8_UNORM];
        let mut rendering =
            vk::PipelineRenderingCreateInfo::default().color_attachment_formats(&color_fmt);

        let is_mesh =
            stage == vk::ShaderStageFlags::MESH_EXT || stage == vk::ShaderStageFlags::TASK_EXT;
        let mut gci = vk::GraphicsPipelineCreateInfo::default()
            .flags(flags)
            .stages(&stages)
            .viewport_state(&vp)
            .rasterization_state(&rs)
            .multisample_state(&ms)
            .depth_stencil_state(&ds)
            .color_blend_state(&cb)
            .dynamic_state(&dyn_ci)
            .layout(layout)
            .push_next(&mut rendering);
        if !is_mesh {
            gci = gci.vertex_input_state(&vi).input_assembly_state(&ia);
        }

        let pipes = unsafe {
            self.device
                .create_graphics_pipelines(vk::PipelineCache::null(), &[gci], None)
                .map_err(|(_, e)| anyhow::anyhow!("vkCreateGraphicsPipelines failed: {e:?}"))?
        };
        Ok(pipes[0])
    }

    fn query_executables(
        &self,
        ext: &ash::khr::pipeline_executable_properties::Device,
        pipeline: vk::Pipeline,
        hash: &str,
        opts: &StatsOptions,
    ) -> Result<Vec<ExecutableInfo>> {
        let p_info = vk::PipelineInfoKHR::default().pipeline(pipeline);
        let props = unsafe {
            ext.get_pipeline_executable_properties(&p_info)
                .context("vkGetPipelineExecutablePropertiesKHR")?
        };
        let mut out = Vec::with_capacity(props.len());
        for (idx, p) in props.iter().enumerate() {
            let name = cstr_arr(&p.name);
            let description = cstr_arr(&p.description);
            let stages = stage_flags_names(p.stages);

            let exec_info = vk::PipelineExecutableInfoKHR::default()
                .pipeline(pipeline)
                .executable_index(idx as u32);
            let raw_stats = unsafe {
                ext.get_pipeline_executable_statistics(&exec_info)
                    .unwrap_or_default()
            };

            let mut highlights = HighlightStats::default();
            let mut statistics = Vec::with_capacity(raw_stats.len());
            for s in &raw_stats {
                let sname = cstr_arr(&s.name);
                let sdesc = cstr_arr(&s.description);
                let (fmt, val, as_u64) = match s.format {
                    vk::PipelineExecutableStatisticFormatKHR::BOOL32 => {
                        let v = unsafe { s.value.b32 } != 0;
                        ("bool", serde_json::json!(v), Some(u64::from(v)))
                    }
                    vk::PipelineExecutableStatisticFormatKHR::INT64 => {
                        let v = unsafe { s.value.i64 };
                        ("i64", serde_json::json!(v), u64::try_from(v).ok())
                    }
                    vk::PipelineExecutableStatisticFormatKHR::UINT64 => {
                        let v = unsafe { s.value.u64 };
                        ("u64", serde_json::json!(v), Some(v))
                    }
                    vk::PipelineExecutableStatisticFormatKHR::FLOAT64 => {
                        let v = unsafe { s.value.f64 };
                        ("f64", serde_json::json!(v), Some(v as u64))
                    }
                    _ => ("unknown", serde_json::Value::Null, None),
                };
                if let Some(n) = as_u64 {
                    let lower = sname.to_ascii_lowercase();
                    if lower.contains("register") {
                        highlights.registers = Some(n);
                    } else if lower.contains("stack") {
                        highlights.stack_bytes = Some(n);
                    } else if lower.contains("lmem")
                        || lower.contains("local memory")
                        || lower.contains("spill")
                    {
                        highlights.lmem_bytes = Some(highlights.lmem_bytes.unwrap_or(0).max(n));
                    } else if lower.contains("smem") || lower.contains("shared memory") {
                        highlights.smem_bytes = Some(n);
                    } else if lower.contains("instruction") {
                        highlights.instruction_count = Some(n);
                    }
                }
                statistics.push(ExecutableStat {
                    name: sname,
                    description: sdesc,
                    format: fmt.into(),
                    value: val,
                });
            }

            let mut raw_irs = unsafe {
                ext.get_pipeline_executable_internal_representations(&exec_info)
                    .unwrap_or_default()
            };
            let mut ir_buffers: Vec<Vec<u8>> =
                raw_irs.iter().map(|ir| vec![0u8; ir.data_size]).collect();
            for (ir, buf) in raw_irs.iter_mut().zip(ir_buffers.iter_mut()) {
                if !buf.is_empty() {
                    ir.p_data = buf.as_mut_ptr().cast();
                }
            }
            if !raw_irs.is_empty() {
                let mut count = raw_irs.len() as u32;
                let _ = unsafe {
                    (ext.fp()
                        .get_pipeline_executable_internal_representations_khr)(
                        self.device.handle(),
                        &exec_info,
                        &mut count,
                        raw_irs.as_mut_ptr(),
                    )
                };
            }
            let mut internal_representations = Vec::with_capacity(raw_irs.len());
            for (ir_idx, (ir, data)) in raw_irs.into_iter().zip(ir_buffers).enumerate() {
                let ir_name = cstr_arr(&ir.name);
                let ir_desc = cstr_arr(&ir.description);
                let is_text = ir.is_text != 0;
                let text_full = if is_text {
                    let trimmed = data
                        .iter()
                        .copied()
                        .take_while(|&b| b != 0)
                        .collect::<Vec<_>>();
                    Some(String::from_utf8_lossy(&trimmed).into_owned())
                } else {
                    None
                };

                if let Some(dir) = &opts.out_sass_dir {
                    let _ = fs::create_dir_all(dir);
                    let ext_name = if is_text { "sass.txt" } else { "ir.bin" };
                    let file = dir.join(format!(
                        "{}_e{}_ir{}.{}",
                        &hash[..12],
                        idx,
                        ir_idx,
                        ext_name
                    ));
                    if let Some(t) = &text_full {
                        let _ = fs::write(&file, t.as_bytes());
                    } else {
                        let _ = fs::write(&file, &data);
                    }
                }

                let sass_audit = opts.sass_audit.as_ref().and_then(|ao| {
                    let listing = sass::parse_sass(text_full.as_deref()?);
                    (listing.instruction_count() > 0).then(|| {
                        sass::audit_listing(&listing, &format!("exec#{idx} IR '{ir_name}'"), ao)
                    })
                });
                internal_representations.push(InternalRep {
                    name: ir_name,
                    description: ir_desc,
                    is_text,
                    byte_size: data.len(),
                    text: if opts.include_sass_text {
                        text_full
                    } else {
                        None
                    },
                    sass_audit,
                });
            }

            out.push(ExecutableInfo {
                name,
                description,
                stages,
                subgroup_size: p.subgroup_size,
                highlights,
                statistics,
                internal_representations,
            });
        }
        Ok(out)
    }
}

/// `audit`: `--audit` was requested, so say when the driver returned no SASS text.
pub fn format_stats_text(r: &ShaderStatsReport, show_sass: bool, audit: bool) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let label = r.path.as_deref().unwrap_or("<memory>");
    let _ = writeln!(
        out,
        "SPV STATS | {} ({}) | {} | stage={} entry={} | size={}B | compile={:.2}ms",
        r.gpu_name, r.driver_info, label, r.stage, r.entry, r.size_bytes, r.compile_ms
    );
    for (i, ex) in r.executables.iter().enumerate() {
        let h = &ex.highlights;
        let _ = writeln!(
            out,
            "  exec#{i} [{}] '{}' (subgroup={}) regs={:?} stack={:?} lmem={:?} smem={:?} insts={:?}",
            ex.stages.join("|"),
            ex.name,
            ex.subgroup_size,
            h.registers,
            h.stack_bytes,
            h.lmem_bytes,
            h.smem_bytes,
            h.instruction_count
        );
        for st in &ex.statistics {
            let _ = writeln!(out, "    {}: {}", st.name, st.value);
        }
        for ir in &ex.internal_representations {
            let _ = writeln!(
                out,
                "    IR '{}' ({} bytes, text={})",
                ir.name, ir.byte_size, ir.is_text
            );
            if show_sass && let Some(txt) = &ir.text {
                let _ = writeln!(out, "{txt}");
            }
            if let Some(a) = &ir.sass_audit {
                out.push_str(&sass::format_audit_text(a));
            }
        }
        if audit
            && ex
                .internal_representations
                .iter()
                .all(|ir| ir.sass_audit.is_none())
        {
            let _ = writeln!(
                out,
                "    SASS audit: the driver returned no SASS text for this executable; audit a cuobjdump/nvdisasm listing with `occam spv sass-audit`"
            );
        }
    }
    out
}

pub fn format_vram_scan_text(r: &VramScanReport, top: usize) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "SPV VRAM-SCAN | {} ({}) | mode={} keep_live={} | files={} ok={} fail={} | total_compile={:.1}ms",
        r.gpu_name,
        r.driver_info,
        r.mode,
        r.keep_live,
        r.total_files,
        r.compiled_ok,
        r.failed,
        r.total_compile_ms
    );
    let _ = writeln!(
        out,
        "  budget_ext={} | total_vram_delta={:+.2} MiB | total_host_delta={:+.2} MiB",
        r.memory_budget_supported,
        r.total_vram_delta_bytes as f64 / (1024.0 * 1024.0),
        r.total_host_delta_bytes as f64 / (1024.0 * 1024.0)
    );
    let mut by_vram = r.entries.clone();
    by_vram.sort_by(|a, b| {
        b.vram_delta_bytes
            .cmp(&a.vram_delta_bytes)
            .then_with(|| b.compile_ms.total_cmp(&a.compile_ms))
    });
    let _ = writeln!(out, "  TOP {} BY VRAM DELTA:", top.min(by_vram.len()));
    for e in by_vram.iter().take(top) {
        let status = if e.ok { "OK" } else { "FAIL" };
        let _ = writeln!(
            out,
            "    [{}] vram={:+.2}MiB host={:+.2}MiB compile={:.2}ms size={}B {} ({})",
            status,
            e.vram_delta_bytes as f64 / (1024.0 * 1024.0),
            e.host_heap_delta_bytes as f64 / (1024.0 * 1024.0),
            e.compile_ms,
            e.size_bytes,
            e.stage,
            e.path
        );
    }
    out
}

pub fn collect_shader_files(inputs: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for p in inputs {
        if p.is_file() {
            out.push(p.clone());
        } else if p.is_dir() {
            collect_dir(p, &mut out)?;
        } else {
            bail!("path does not exist: {}", p.display());
        }
    }
    out.sort();
    Ok(out)
}

fn collect_dir(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let p = entry?.path();
        if p.is_dir() {
            collect_dir(&p, out)?;
        } else if p.is_file() {
            let ext = p
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if matches!(ext.as_str(), "spv" | "spirv" | "bin" | "vkbin") {
                out.push(p);
            }
        }
    }
    Ok(())
}

fn resolve_stage_and_entry(
    meta: &SpirvCensus,
    stage_override: Option<&str>,
    entry_override: Option<&str>,
) -> Result<(String, vk::ShaderStageFlags, String)> {
    let ep = meta.entry_points.first();
    let stage_str = stage_override
        .filter(|s| *s != "auto")
        .map(str::to_owned)
        .or_else(|| ep.map(|e| e.stage.clone()))
        .unwrap_or_else(|| "compute".into());
    let entry = entry_override
        .map(str::to_owned)
        .or_else(|| ep.map(|e| e.name.clone()))
        .unwrap_or_else(|| "main".into());
    let flag = match stage_str.as_str() {
        "compute" | "cs" => vk::ShaderStageFlags::COMPUTE,
        "vertex" | "vs" => vk::ShaderStageFlags::VERTEX,
        "fragment" | "ps" | "fs" => vk::ShaderStageFlags::FRAGMENT,
        "geometry" | "gs" => vk::ShaderStageFlags::GEOMETRY,
        "tess_control" | "tcs" => vk::ShaderStageFlags::TESSELLATION_CONTROL,
        "tess_eval" | "tes" => vk::ShaderStageFlags::TESSELLATION_EVALUATION,
        "task_ext" | "task" | "ts" => vk::ShaderStageFlags::TASK_EXT,
        "mesh_ext" | "mesh" | "ms" => vk::ShaderStageFlags::MESH_EXT,
        other => bail!("unsupported shader stage '{other}'"),
    };
    Ok((stage_str, flag, entry))
}

fn cstr_arr(arr: &[c_char]) -> String {
    let bytes: Vec<u8> = arr
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn stage_flags_names(flags: vk::ShaderStageFlags) -> Vec<String> {
    let table = [
        (vk::ShaderStageFlags::VERTEX, "VERTEX"),
        (vk::ShaderStageFlags::TESSELLATION_CONTROL, "TESS_CONTROL"),
        (vk::ShaderStageFlags::TESSELLATION_EVALUATION, "TESS_EVAL"),
        (vk::ShaderStageFlags::GEOMETRY, "GEOMETRY"),
        (vk::ShaderStageFlags::FRAGMENT, "FRAGMENT"),
        (vk::ShaderStageFlags::COMPUTE, "COMPUTE"),
        (vk::ShaderStageFlags::TASK_EXT, "TASK_EXT"),
        (vk::ShaderStageFlags::MESH_EXT, "MESH_EXT"),
    ];
    let mut out = Vec::new();
    for (bit, name) in table {
        if flags.contains(bit) {
            out.push(name.to_string());
        }
    }
    if out.is_empty() {
        out.push(format!("0x{:x}", flags.as_raw()));
    }
    out
}
