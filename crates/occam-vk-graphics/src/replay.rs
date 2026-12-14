//! Rebuild a recorded dynamic-rendering scope, then compare its native image checkpoint.
//! Only commands whose dependencies are reconstructed are accepted.
use crate::readback::{ImageSlice, Readback};
use anyhow::{bail, ensure, Context, Result};
use ash::vk::{self, Handle};
use serde_json::Value;
use occam_vk_store::Store;
use std::{collections::HashMap, ffi::CString, path::Path};

fn u(v: &Value, k: &str) -> Result<u64> {
    v[k].as_u64()
        .with_context(|| format!("missing unsigned field {k}"))
}
fn n(v: &Value, k: &str) -> Result<u32> {
    Ok(u(v, k)?.try_into()?)
}
fn i(v: &Value, k: &str) -> Result<i32> {
    Ok(v[k]
        .as_i64()
        .with_context(|| format!("missing integer {k}"))?
        .try_into()?)
}
fn f(v: &Value, k: &str) -> Result<f32> {
    Ok(v[k]
        .as_f64()
        .with_context(|| format!("missing float {k}"))? as f32)
}
fn a<'a>(v: &'a Value, k: &str) -> Result<&'a Vec<Value>> {
    v[k].as_array()
        .with_context(|| format!("missing array {k}"))
}
fn s<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str().with_context(|| format!("missing string {k}"))
}
fn numbers(v: &Value) -> Result<Vec<u32>> {
    v.as_array()
        .context("expected array")?
        .iter()
        .map(|x| Ok(x.as_u64().context("expected u32")?.try_into()?))
        .collect()
}
fn floats(v: &Value) -> Result<Vec<f32>> {
    v.as_array()
        .context("expected float array")?
        .iter()
        .map(|x| Ok(x.as_f64().context("expected float")? as f32))
        .collect()
}
fn rect(v: &Value) -> Result<vk::Rect2D> {
    let a = v.as_array().context("rect")?;
    ensure!(a.len() == 4, "rect length");
    Ok(vk::Rect2D {
        offset: vk::Offset2D {
            x: a[0].as_i64().context("rect x")?.try_into()?,
            y: a[1].as_i64().context("rect y")?.try_into()?,
        },
        extent: vk::Extent2D {
            width: a[2].as_u64().context("rect width")?.try_into()?,
            height: a[3].as_u64().context("rect height")?.try_into()?,
        },
    })
}
fn viewport(v: &Value) -> Result<vk::Viewport> {
    let x = floats(v)?;
    ensure!(x.len() == 6, "viewport length");
    Ok(vk::Viewport {
        x: x[0],
        y: x[1],
        width: x[2],
        height: x[3],
        min_depth: x[4],
        max_depth: x[5],
    })
}
fn event(store: &Store, kind: &str, object: u64, before: i64) -> Result<(i64, Value)> {
    let (id,text):(i64,String)=store.db.query_row("SELECT id,payload FROM events WHERE kind=?1 AND object=?2 AND id<?3 ORDER BY id DESC LIMIT 1",rusqlite::params![kind,object as i64,before],|r|Ok((r.get(0)?,r.get(1)?)))
        .with_context(||format!("missing {kind} for object {object:#x}"))?;
    let gaps: i64 = store.db.query_row(
        "SELECT count(*) FROM events WHERE kind='gap' AND object=?1 AND id<?2",
        rusqlite::params![object as i64, before],
        |r| r.get(0),
    )?;
    ensure!(gaps == 0, "object {object:#x} has capture gaps");
    let destroy = match kind {
        "vkCreateDevice" => "vkDestroyDevice",
        "vkCreateGraphicsPipelines" => "vkDestroyPipeline",
        "vkCreateShadersEXT" => "vkDestroyShaderEXT",
        "vkCreateImage" => "vkDestroyImage",
        "vkCreateImageView" => "vkDestroyImageView",
        "vkCreateShaderModule" => "vkDestroyShaderModule",
        "vkCreatePipelineLayout" => "vkDestroyPipelineLayout",
        _ => bail!("unknown object lifetime kind {kind}"),
    };
    let destroyed: i64 = store.db.query_row(
        "SELECT count(*) FROM events WHERE kind=?1 AND object=?2 AND id>?3 AND id<?4",
        rusqlite::params![destroy, object as i64, id, before],
        |r| r.get(0),
    )?;
    ensure!(
        destroyed == 0,
        "{kind} object {object:#x} destroyed before use"
    );
    Ok((id, serde_json::from_str(&text)?))
}

pub struct Gpu {
    validation: Option<crate::validation::Validation>,
    states: HashMap<u64, ReplayState>,
    pub properties: vk::PhysicalDeviceProperties,
    _entry: ash::Entry,
    instance: ash::Instance,
    pub device: ash::Device,
    pub queue: vk::Queue,
    pub pool: vk::CommandPool,
    pub props: vk::PhysicalDeviceMemoryProperties,
    objects: ash::ext::shader_object::Device,
    images: Vec<(vk::Image, vk::DeviceMemory)>,
    views: Vec<vk::ImageView>,
    layouts: HashMap<(u64, i64), vk::PipelineLayout>,
    pipelines: HashMap<(u64, i64), vk::Pipeline>,
    shaders: Vec<vk::ShaderEXT>,
    modules: Vec<vk::ShaderModule>,
}
impl Gpu {
    pub fn check_validation(&self) -> Result<()> {
        if let Some(v) = &self.validation {
            v.check()?;
        }
        Ok(())
    }
    /// Check that the capture enabled every feature required by this deliberately
    /// limited backend. Extra capture features are not enabled on the replay device;
    /// command/pipeline/SPIR-V guards reject operations which would depend on them.
    pub fn validate_capture_device(&self, v: &Value) -> Result<()> {
        ensure!(
            n(v, "vendor_id")? == self.properties.vendor_id
                && n(v, "device_id")? == self.properties.device_id
                && n(v, "driver_version")? == self.properties.driver_version
                && n(v, "api_version")? == self.properties.api_version,
            "capture/replay device or driver identity differs"
        );
        let features = &v["enabled_features"];
        ensure!(
            features["chain_truncated_or_cycle"] == false,
            "incomplete capture device feature chain"
        );
        ensure!(
            features["core"]["shader_int64"] == true,
            "capture shaderInt64 feature evidence missing"
        );
        ensure!(
            a(features, "extensions")?
                .iter()
                .any(|v| v == "VK_EXT_shader_object"),
            "capture shader object extension missing"
        );
        for field in [
            "buffer_device_address",
            "dynamic_rendering",
            "shader_object",
        ] {
            ensure!(
                a(features, "structs")?
                    .iter()
                    .any(|s| s["features"][field] == true),
                "capture feature {field} not enabled"
            );
        }
        // These two optional source features do not change the supported direct
        // draw operations. Their commands/layouts are still subject to normal gates.
        for ty in numbers(&features["unsupported_feature_structs"])? {
            ensure!(
                [1000527000, 1000572000].contains(&ty),
                "unknown capture device feature structure {ty}"
            );
        }
        Ok(())
    }
    /// # Safety
    /// Loads the system Vulkan loader and calls into it; the returned replay owns every object it creates.
    pub unsafe fn new() -> Result<Self> {
        let entry = ash::Entry::load()?;
        let validate = std::env::var_os("OCCAM_VALIDATE").is_some_and(|v| v == "1");
        let layers = if validate {
            vec![c"VK_LAYER_KHRONOS_validation".as_ptr()]
        } else {
            Vec::new()
        };
        let extensions = if validate {
            vec![ash::ext::debug_utils::NAME.as_ptr()]
        } else {
            Vec::new()
        };
        let instance = entry.create_instance(
            &vk::InstanceCreateInfo::default()
                .enabled_layer_names(&layers)
                .enabled_extension_names(&extensions)
                .application_info(&vk::ApplicationInfo::default().api_version(vk::API_VERSION_1_3)),
            None,
        )?;
        let validation = if validate {
            match crate::validation::Validation::new(&entry, &instance) {
                Ok(v) => Some(v),
                Err(e) => {
                    instance.destroy_instance(None);
                    return Err(e);
                }
            }
        } else {
            None
        };
        let setup = (|| -> Result<_> {
            let physical = instance
                .enumerate_physical_devices()?
                .into_iter()
                .find(|p| {
                    instance.get_physical_device_properties(*p).device_type
                        == vk::PhysicalDeviceType::DISCRETE_GPU
                })
                .context("no discrete Vulkan GPU")?;
            let family = instance
                .get_physical_device_queue_family_properties(physical)
                .iter()
                .position(|p| p.queue_flags.contains(vk::QueueFlags::GRAPHICS))
                .context("no graphics queue")? as u32;
            let mut shader = vk::PhysicalDeviceShaderObjectFeaturesEXT::default();
            let mut f13 = vk::PhysicalDeviceVulkan13Features::default();
            instance.get_physical_device_features2(
                physical,
                &mut vk::PhysicalDeviceFeatures2::default()
                    .push_next(&mut shader)
                    .push_next(&mut f13),
            );
            ensure!(
                shader.shader_object != 0 && f13.dynamic_rendering != 0,
                "GPU lacks shader objects/dynamic rendering"
            );
            let mut shader =
                vk::PhysicalDeviceShaderObjectFeaturesEXT::default().shader_object(true);
            let mut f13 = vk::PhysicalDeviceVulkan13Features::default().dynamic_rendering(true);
            let priorities = [1.0];
            let queues = [vk::DeviceQueueCreateInfo::default()
                .queue_family_index(family)
                .queue_priorities(&priorities)];
            let extensions = [ash::ext::shader_object::NAME.as_ptr()];
            let mut f12 = vk::PhysicalDeviceVulkan12Features::default().buffer_device_address(true);
            let supported = instance.get_physical_device_features(physical);
            ensure!(supported.shader_int64 != 0, "shaderInt64 unsupported");
            let features = vk::PhysicalDeviceFeatures::default().shader_int64(true);
            let device = instance.create_device(
                physical,
                &vk::DeviceCreateInfo::default()
                    .queue_create_infos(&queues)
                    .enabled_extension_names(&extensions)
                    .enabled_features(&features)
                    .push_next(&mut shader)
                    .push_next(&mut f13)
                    .push_next(&mut f12),
                None,
            )?;
            Ok((physical, family, device))
        })();
        let (physical, family, device) = match setup {
            Ok(v) => v,
            Err(e) => {
                drop(validation);
                instance.destroy_instance(None);
                return Err(e);
            }
        };
        let pool = match device.create_command_pool(
            &vk::CommandPoolCreateInfo::default().queue_family_index(family),
            None,
        ) {
            Ok(p) => p,
            Err(e) => {
                device.destroy_device(None);
                drop(validation);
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
        Ok(Self {
            validation,
            states: HashMap::new(),
            properties,
            queue: device.get_device_queue(family, 0),
            props: instance.get_physical_device_memory_properties(physical),
            objects: ash::ext::shader_object::Device::new(&instance, &device),
            _entry: entry,
            instance,
            device,
            pool,
            images: Vec::new(),
            views: Vec::new(),
            layouts: HashMap::new(),
            pipelines: HashMap::new(),
            shaders: Vec::new(),
            modules: Vec::new(),
        })
    }
    /// # Safety
    /// The replay's device must still be alive.
    pub unsafe fn image(
        &mut self,
        format: vk::Format,
        extent: vk::Extent3D,
        aspect: vk::ImageAspectFlags,
    ) -> Result<(vk::Image, vk::ImageView)> {
        let usage = if aspect == vk::ImageAspectFlags::COLOR {
            vk::ImageUsageFlags::COLOR_ATTACHMENT
        } else {
            vk::ImageUsageFlags::DEPTH_STENCIL_ATTACHMENT
        };
        let image = self.device.create_image(
            &vk::ImageCreateInfo::default()
                .image_type(vk::ImageType::TYPE_2D)
                .flags(vk::ImageCreateFlags::MUTABLE_FORMAT)
                .format(format)
                .extent(extent)
                .mip_levels(1)
                .array_layers(1)
                .samples(vk::SampleCountFlags::TYPE_1)
                .tiling(vk::ImageTiling::OPTIMAL)
                .usage(
                    usage | vk::ImageUsageFlags::TRANSFER_SRC | vk::ImageUsageFlags::TRANSFER_DST,
                ),
            None,
        )?;
        let req = self.device.get_image_memory_requirements(image);
        let ty = match (0..self.props.memory_type_count).find(|i| {
            req.memory_type_bits & (1 << i) != 0
                && self.props.memory_types[*i as usize]
                    .property_flags
                    .contains(vk::MemoryPropertyFlags::DEVICE_LOCAL)
        }) {
            Some(i) => i,
            None => {
                self.device.destroy_image(image, None);
                bail!("no image memory type")
            }
        };
        let mem = match self.device.allocate_memory(
            &vk::MemoryAllocateInfo::default()
                .allocation_size(req.size)
                .memory_type_index(ty),
            None,
        ) {
            Ok(m) => m,
            Err(e) => {
                self.device.destroy_image(image, None);
                return Err(e.into());
            }
        };
        self.images.push((image, mem));
        self.device.bind_image_memory(image, mem, 0)?;
        let view = self.device.create_image_view(
            &vk::ImageViewCreateInfo::default()
                .image(image)
                .view_type(vk::ImageViewType::TYPE_2D)
                .format(format)
                .subresource_range(
                    vk::ImageSubresourceRange::default()
                        .aspect_mask(aspect)
                        .level_count(1)
                        .layer_count(1),
                ),
            None,
        )?;
        self.views.push(view);
        Ok((image, view))
    }
    unsafe fn layout(&mut self, store: &Store, id: u64, before: i64) -> Result<vk::PipelineLayout> {
        let (created, v) = event(store, "vkCreatePipelineLayout", id, before)?;
        if let Some(v) = self.layouts.get(&(id, created)) {
            return Ok(*v);
        }
        ensure!(
            a(&v, "set_layouts")?.is_empty(),
            "descriptor layouts require resource dependency reconstruction"
        );
        let ranges = a(&v, "push_ranges")?
            .iter()
            .map(|r| {
                Ok(vk::PushConstantRange {
                    stage_flags: vk::ShaderStageFlags::from_raw(n(r, "stages")?),
                    offset: n(r, "offset")?,
                    size: n(r, "size")?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let layout = self.device.create_pipeline_layout(
            &vk::PipelineLayoutCreateInfo::default().push_constant_ranges(&ranges),
            None,
        )?;
        self.layouts.insert((id, created), layout);
        Ok(layout)
    }
    unsafe fn module(&mut self, store: &Store, id: u64, before: i64) -> Result<vk::ShaderModule> {
        let (_, v) = event(store, "vkCreateShaderModule", id, before)?;
        let bytes = store.get_blob(s(&v, "spirv")?)?;
        ensure!(bytes.len() % 4 == 0, "SPIR-V alignment");
        let words: Vec<_> = bytes
            .as_chunks::<4>().0.iter()
            .map(|x| u32::from_le_bytes(*x))
            .collect();
        validate_spirv(&words)?;
        let module = self
            .device
            .create_shader_module(&vk::ShaderModuleCreateInfo::default().code(&words), None)?;
        self.modules.push(module);
        Ok(module)
    }
}
impl Drop for Gpu {
    fn drop(&mut self) {
        unsafe {
            let _ = self.device.device_wait_idle();
            for p in self.pipelines.values() {
                self.device.destroy_pipeline(*p, None)
            }
            for s in &self.shaders {
                self.objects.destroy_shader(*s, None)
            }
            for m in &self.modules {
                self.device.destroy_shader_module(*m, None)
            }
            for l in self.layouts.values() {
                self.device.destroy_pipeline_layout(*l, None)
            }
            for v in &self.views {
                self.device.destroy_image_view(*v, None)
            }
            for (im, mem) in &self.images {
                self.device.destroy_image(*im, None);
                self.device.free_memory(*mem, None)
            }
            self.device.destroy_command_pool(self.pool, None);
            self.device.destroy_device(None);
            drop(self.validation.take());
            self.instance.destroy_instance(None);
        }
    }
}

pub fn replay(path: &Path, id: i64) -> Result<()> {
    let store = Store::read(path)?;
    let (kind, object, text): (String, i64, String) = store.db.query_row(
        "SELECT kind,object,payload FROM events WHERE id=?1",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    ensure!(
        kind == "graphicsCheckpoint",
        "event {id} is not a graphics checkpoint"
    );
    let mut checkpoint: Value = serde_json::from_str(&text)?;
    store.require_observed_calls(u(&checkpoint, "sequence")?)?;
    ensure!(
        u(&checkpoint, "submit")? > 0,
        "missing graphics submission identity"
    );
    checkpoint["_event_id"] = serde_json::json!(id);
    checkpoint["_command"] = serde_json::json!(object);
    let duplicates:i64=store.db.query_row("SELECT count(*) FROM (SELECT json_extract(payload,'$.sequence') AS seq FROM events WHERE json_extract(payload,'$.sequence') IS NOT NULL GROUP BY seq HAVING count(*)>1)",[],|r|r.get(0))?;
    ensure!(
        duplicates == 0,
        "multiple capture sessions or duplicate journal sequences"
    );
    let degraded: i64 = store.db.query_row(
        "SELECT count(*) FROM events WHERE id<=?1 AND json_extract(payload,'$.journal_degraded')=1",
        [id],
        |r| r.get(0),
    )?;
    ensure!(degraded == 0, "capture journal degraded");
    let scope = u(&checkpoint, "scope")?;
    let (begin_id,begin_text):(i64,String)=store.db.query_row("SELECT id,payload FROM events WHERE kind='vkCmdBeginRendering' AND object=?1 AND json_extract(payload,'$.scope')=?2 AND id<?3 ORDER BY id DESC LIMIT 1",rusqlite::params![object,scope as i64,id],|r|Ok((r.get(0)?,r.get(1)?)))?;
    let (end_id,):(i64,)=store.db.query_row("SELECT id FROM events WHERE kind='vkCmdEndRendering' AND object=?1 AND json_extract(payload,'$.scope')=?2 AND id>?3 AND id<?4 ORDER BY id LIMIT 1",rusqlite::params![object,scope as i64,begin_id,id],|r|Ok((r.get(0)?,)))?;
    let begin: Value = serde_json::from_str(&begin_text)?;
    ensure!(begin["pnext"] == false, "rendering pNext coverage missing");
    let submit_text:String=store.db.query_row("SELECT payload FROM events WHERE kind IN ('vkQueueSubmit','vkQueueSubmit2','vkQueueSubmit2KHR') AND json_extract(payload,'$.sequence')=?1",[u(&checkpoint,"submit")? as i64],|r|r.get(0)).context("checkpoint submission missing")?;
    let submit: Value = serde_json::from_str(&submit_text)?;
    ensure!(
        i(&submit, "result")? == 0 && submit["executed"] == true,
        "checkpoint submission unsuccessful"
    );
    let refs = a(&submit, "batches")?
        .iter()
        .flat_map(|b| b["commands"].as_array().into_iter().flatten())
        .collect::<Vec<_>>();
    let matching = refs
        .iter()
        .filter(|r| {
            r["command_buffer"].as_u64() == Some(object as u64)
                && r["generation"] == begin["generation"]
        })
        .collect::<Vec<_>>();
    ensure!(
        matching.len() == 1
            && matching[0]["events"].as_array().is_some_and(|events| events
                .iter()
                .any(|s| s.as_u64() == begin["sequence"].as_u64())),
        "checkpoint submission does not execute this render recording"
    );
    ensure!(
        n(&begin, "flags")? == 0 && n(&begin, "layers")? == 1 && n(&begin, "view_mask")? == 0,
        "unsupported rendering flags/layers/multiview"
    );
    ensure!(
        n(&checkpoint, "mip")? == 0 && n(&checkpoint, "layer")? == 0,
        "non-base image checkpoint unsupported"
    );
    let mut statement = store.db.prepare(
        "SELECT id,kind,payload FROM events WHERE object=?1 AND id>?2 AND id<?3 ORDER BY id",
    )?;
    let commands = statement
        .query_map(rusqlite::params![object, begin_id, end_id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let start:i64=store.db.query_row("SELECT id FROM events WHERE kind='vkBeginCommandBuffer' AND object=?1 AND id<?2 ORDER BY id DESC LIMIT 1",rusqlite::params![object,begin_id],|r|r.get(0))?;
    let mut statement=store.db.prepare("SELECT id,kind,payload FROM events WHERE object=?1 AND id>?2 AND id<?3 AND (kind LIKE 'vkCmd%' OR kind='gap') ORDER BY id")?;
    let prefix = statement
        .query_map(rusqlite::params![object, start, begin_id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    unsafe {
        let actual = replay_scope(
            &store,
            &checkpoint,
            begin_id,
            &begin,
            &prefix,
            &commands,
            false,
        )?;
        let control = replay_scope(
            &store,
            &checkpoint,
            begin_id,
            &begin,
            &prefix,
            &commands,
            true,
        )?;
        let discriminating = actual.iter().zip(&control).filter(|(a, b)| a != b).count();
        ensure!(
            discriminating > 0,
            "non-discriminating graphics checkpoint: omitting every draw produces identical bytes"
        );
        println!(
            "graphics checkpoint discriminating_bytes={discriminating} validation={}",
            if std::env::var_os("OCCAM_VALIDATE").is_some_and(|v| v == "1") {
                "on"
            } else {
                "off"
            }
        );
        Ok(())
    }
}

unsafe fn replay_scope(
    store: &Store,
    checkpoint: &Value,
    begin_id: i64,
    begin: &Value,
    prefix: &[(i64, String, String)],
    commands: &[(i64, String, String)],
    omit_draws: bool,
) -> Result<Vec<u8>> {
    let mut gpu = Gpu::new()?;
    let cmd = gpu.device.allocate_command_buffers(
        &vk::CommandBufferAllocateInfo::default()
            .command_pool(gpu.pool)
            .level(vk::CommandBufferLevel::PRIMARY)
            .command_buffer_count(1),
    )?[0];
    gpu.device
        .begin_command_buffer(cmd, &vk::CommandBufferBeginInfo::default())?;
    for (id, kind, text) in prefix {
        if matches!(
            kind.as_str(),
            "vkCmdPipelineBarrier" | "vkCmdPipelineBarrier2" | "vkCmdPipelineBarrier2KHR"
        ) {
            continue;
        }
        ensure!(
            kind.starts_with("vkCmdSet")
                || matches!(
                    kind.as_str(),
                    "vkCmdBindPipeline" | "vkCmdBindShadersEXT" | "vkCmdPushConstants"
                ),
            "unsupported pre-render command {kind}"
        );
        replay_command(
            &mut gpu,
            store,
            cmd,
            *id,
            kind,
            &serde_json::from_str(text)?,
        )?;
    }
    let mut colors = Vec::new();
    let mut depth = None;
    let mut target = None;
    let mut uploads = Vec::new();
    ensure!(
        begin["stencil"].is_null(),
        "stencil attachment replay not implemented"
    );
    for (record, aspect) in a(begin, "colors")?
        .iter()
        .map(|v| (v, vk::ImageAspectFlags::COLOR))
        .chain(
            (!begin["depth"].is_null()).then_some((&begin["depth"], vk::ImageAspectFlags::DEPTH)),
        )
    {
        let load = vk::AttachmentLoadOp::from_raw(i(record, "load_op")?);
        ensure!(
            load == vk::AttachmentLoadOp::CLEAR || load == vk::AttachmentLoadOp::LOAD,
            "DONT_CARE needs defined-region analysis"
        );
        ensure!(
            n(record, "store_op")? == vk::AttachmentStoreOp::STORE.as_raw() as u32,
            "checkpoint after non-STORE attachment is undefined"
        );
        ensure!(
            n(record, "resolve_mode")? == 0 && u(record, "resolve_view")? == 0,
            "resolve attachments unsupported"
        );
        ensure!(record["pnext"] == false, "attachment extension gap");
        let (_, view) = event(store, "vkCreateImageView", u(record, "view")?, begin_id)?;
        let image_id = u(&view, "image")?;
        let (_, image) = event(store, "vkCreateImage", image_id, begin_id)?;
        let (_, capture_device) = event(store, "vkCreateDevice", u(&image, "device")?, begin_id)?;
        gpu.validate_capture_device(&capture_device)?;
        ensure!(
            n(&image, "samples")? == 1
                && n(&image, "mip_levels")? == 1
                && n(&image, "array_layers")? == 1
                && n(&image, "flags")? & !vk::ImageCreateFlags::MUTABLE_FORMAT.as_raw() == 0,
            "unsupported image sample/mip/layer/flags"
        );
        ensure!(
            n(&view["range"], "base_mip")? == 0
                && n(&view["range"], "base_layer")? == 0
                && n(&view["range"], "levels")? == 1
                && n(&view["range"], "layers")? == 1,
            "unsupported view range"
        );
        let size = numbers(&image["extent"])?;
        ensure!(size.len() == 3 && size[2] == 1, "image extent");
        let extent = vk::Extent3D {
            width: size[0],
            height: size[1],
            depth: 1,
        };
        let format = vk::Format::from_raw(i(&image, "format")?);
        ensure!(
            i(&view, "format")? == format.as_raw(),
            "image reinterpretation unsupported"
        );
        let (im, iv) = gpu.image(format, extent, aspect)?;
        let layout = vk::ImageLayout::from_raw(i(record, "layout")?);
        let barrier = vk::ImageMemoryBarrier::default()
            .old_layout(vk::ImageLayout::UNDEFINED)
            .new_layout(layout)
            .dst_access_mask(vk::AccessFlags::MEMORY_READ | vk::AccessFlags::MEMORY_WRITE)
            .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
            .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
            .image(im)
            .subresource_range(
                vk::ImageSubresourceRange::default()
                    .aspect_mask(aspect)
                    .level_count(1)
                    .layer_count(1),
            );
        if load == vk::AttachmentLoadOp::LOAD {
            let mut stmt=store.db.prepare("SELECT payload FROM events WHERE kind='graphicsInput' AND json_extract(payload,'$.scope')=?1 AND json_extract(payload,'$.image')=?2 AND object=?3 AND id>?4 AND id<?5 AND json_extract(payload,'$.submit')=?6")?;
            let rows = stmt
                .query_map(
                    rusqlite::params![
                        u(begin, "scope")? as i64,
                        image_id as i64,
                        checkpoint["_command"]
                            .as_i64()
                            .context("checkpoint command")?,
                        begin_id,
                        checkpoint["_event_id"]
                            .as_i64()
                            .context("checkpoint event")?,
                        u(checkpoint, "submit")? as i64
                    ],
                    |r| r.get::<_, String>(0),
                )?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            ensure!(
                rows.len() == 1,
                "LOAD attachment lacks one unambiguous submission input"
            );
            let text = &rows[0];
            let input: Value = serde_json::from_str(text)?;
            ensure!(
                i(&input, "format")? == format.as_raw()
                    && n(&input, "aspect")? == aspect.as_raw()
                    && numbers(&input["extent"])? == size,
                "LOAD image metadata mismatch"
            );
            let image = ImageSlice {
                image: im,
                format,
                aspect,
                extent,
                mip: 0,
                layer: 0,
                layout,
            };
            let upload = Readback::new(&gpu.device, &gpu.props, image)?;
            upload.record_upload(
                cmd,
                image,
                vk::ImageLayout::UNDEFINED,
                &store.get_blob(s(&input, "bytes")?)?,
            )?;
            uploads.push(upload);
        } else {
            let area = rect(&begin["area"])?;
            ensure!(
                area.offset == vk::Offset2D { x: 0, y: 0 }
                    && area.extent.width == extent.width
                    && area.extent.height == extent.height,
                "partial CLEAR leaves uncaptured image pixels"
            );
            gpu.device.cmd_pipeline_barrier(
                cmd,
                vk::PipelineStageFlags::TOP_OF_PIPE,
                vk::PipelineStageFlags::ALL_COMMANDS,
                vk::DependencyFlags::empty(),
                &[],
                &[],
                &[barrier],
            );
        }
        let bits = numbers(&record["clear_bits"])?;
        ensure!(bits.len() == 4, "clear value length");
        let attachment = vk::RenderingAttachmentInfo::default()
            .image_view(iv)
            .image_layout(layout)
            .load_op(load)
            .store_op(vk::AttachmentStoreOp::STORE)
            .clear_value(vk::ClearValue {
                color: vk::ClearColorValue {
                    uint32: bits.try_into().unwrap(),
                },
            });
        if aspect == vk::ImageAspectFlags::COLOR {
            colors.push(attachment)
        } else {
            depth = Some(attachment)
        }
        if image_id == u(checkpoint, "image")? {
            ensure!(target.is_none(), "ambiguous checkpoint attachment");
            target = Some(ImageSlice {
                image: im,
                format,
                aspect,
                extent,
                mip: 0,
                layer: 0,
                layout,
            });
        }
    }
    let target = target.context("checkpoint attachment missing")?;
    ensure!(
        i(checkpoint, "format")? == target.format.as_raw()
            && n(checkpoint, "aspect")? == target.aspect.as_raw(),
        "checkpoint metadata mismatch"
    );
    let rb = Readback::new(&gpu.device, &gpu.props, target)?;
    let mut rendering = vk::RenderingInfo::default()
        .render_area(rect(&begin["area"])?)
        .layer_count(1)
        .color_attachments(&colors);
    if let Some(ref d) = depth {
        rendering = rendering.depth_attachment(d)
    }
    gpu.device.cmd_begin_rendering(cmd, &rendering);
    let mut draws = 0;
    for (id, kind, text) in commands {
        let v: Value = serde_json::from_str(text)?;
        if kind.starts_with("vkCmdDraw") {
            draws += 1;
            if omit_draws {
                continue;
            }
        }
        replay_command(&mut gpu, store, cmd, *id, kind, &v)
            .with_context(|| format!("replay event {id} {kind}"))?;
    }
    ensure!(draws > 0, "scope contains no recorded draws");
    gpu.device.cmd_end_rendering(cmd);
    rb.record(cmd, target)?;
    gpu.device.end_command_buffer(cmd)?;
    let cmds = [cmd];
    gpu.device.queue_submit(
        gpu.queue,
        &[vk::SubmitInfo::default().command_buffers(&cmds)],
        vk::Fence::null(),
    )?;
    gpu.device.queue_wait_idle(gpu.queue)?;
    gpu.check_validation()?;
    let actual = rb.bytes_after_completion()?;
    let expected = store.get_blob(s(checkpoint, "bytes")?)?;
    ensure!(
        actual.len() == expected.len(),
        "checkpoint length mismatch {} != {}",
        actual.len(),
        expected.len()
    );
    if !omit_draws
        && let Some((offset, (got, want))) = actual
            .iter()
            .zip(&expected)
            .enumerate()
            .find(|(_, (a, b))| a != b)
        {
            bail!(
                "graphics checkpoint differs at byte {offset}: got {got:02x}, expected {want:02x}"
            )
        }
    Ok(actual)
}

include!("replay_pipeline.rs");
include!("replay_commands.rs");
// Last: it ends with the tests.
include!("replay_state.rs");
