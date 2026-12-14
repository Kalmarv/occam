use super::*;
use ash::{Entry, vk};
use std::ffi::CString;

struct Gpu {
    _entry: Entry,
    instance: ash::Instance,
    device: ash::Device,
    memory: vk::PhysicalDeviceMemoryProperties,
    queue: vk::Queue,
    pool: vk::CommandPool,
    db: ash::ext::descriptor_buffer::Device,
    props: vk::PhysicalDeviceDescriptorBufferPropertiesEXT<'static>,
    buffers: Vec<(vk::Buffer, vk::DeviceMemory)>,
    images: Vec<(vk::Image, vk::DeviceMemory, vk::ImageView)>,
    samplers: Vec<vk::Sampler>,
    sets: Vec<vk::DescriptorSetLayout>,
    pipeline_layout: vk::PipelineLayout,
    pipeline: vk::Pipeline,
    module: vk::ShaderModule,
    writer_module: vk::ShaderModule,
    writer_layout: vk::PipelineLayout,
    writer_pipeline: vk::Pipeline,
}
impl Drop for Gpu {
    fn drop(&mut self) {
        unsafe {
            let _ = self.device.device_wait_idle();
            self.device.destroy_pipeline(self.pipeline, None);
            self.device
                .destroy_pipeline_layout(self.pipeline_layout, None);
            self.device.destroy_shader_module(self.module, None);
            self.device.destroy_pipeline(self.writer_pipeline, None);
            self.device
                .destroy_pipeline_layout(self.writer_layout, None);
            self.device.destroy_shader_module(self.writer_module, None);
            for x in self.sets.drain(..) {
                self.device.destroy_descriptor_set_layout(x, None);
            }
            for x in self.samplers.drain(..) {
                self.device.destroy_sampler(x, None);
            }
            for (i, m, v) in self.images.drain(..) {
                self.device.destroy_image_view(v, None);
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
        let entry = Entry::load()?;
        let instance = entry.create_instance(
            &vk::InstanceCreateInfo::default()
                .application_info(&vk::ApplicationInfo::default().api_version(vk::API_VERSION_1_3)),
            None,
        )?;
        let selected = instance
            .enumerate_physical_devices()?
            .into_iter()
            .find_map(|p| {
                let ext = instance.enumerate_device_extension_properties(p).ok()?;
                if !ext.iter().any(|e| {
                    std::ffi::CStr::from_ptr(e.extension_name.as_ptr())
                        == ash::ext::descriptor_buffer::NAME
                }) {
                    return None;
                }
                instance
                    .get_physical_device_queue_family_properties(p)
                    .iter()
                    .position(|q| q.queue_flags.contains(vk::QueueFlags::COMPUTE))
                    .map(|q| (p, q as u32))
            });
        let (physical, family) = match selected {
            Some(x) => x,
            None => {
                instance.destroy_instance(None);
                anyhow::bail!("no descriptor-buffer compute device");
            }
        };
        let mut props = vk::PhysicalDeviceDescriptorBufferPropertiesEXT::default();
        instance.get_physical_device_properties2(
            physical,
            &mut vk::PhysicalDeviceProperties2::default().push_next(&mut props),
        );
        let mut f12 = vk::PhysicalDeviceVulkan12Features::default().buffer_device_address(true);
        let mut f13 = vk::PhysicalDeviceVulkan13Features::default().synchronization2(true);
        let mut fdb =
            vk::PhysicalDeviceDescriptorBufferFeaturesEXT::default().descriptor_buffer(true);
        let q = [vk::DeviceQueueCreateInfo::default()
            .queue_family_index(family)
            .queue_priorities(&[1.0])];
        let ext = [ash::ext::descriptor_buffer::NAME.as_ptr()];
        let device = match instance.create_device(
            physical,
            &vk::DeviceCreateInfo::default()
                .queue_create_infos(&q)
                .enabled_extension_names(&ext)
                .enabled_features(&vk::PhysicalDeviceFeatures::default().shader_int64(true))
                .push_next(&mut f12)
                .push_next(&mut f13)
                .push_next(&mut fdb),
            None,
        ) {
            Ok(d) => d,
            Err(e) => {
                instance.destroy_instance(None);
                return Err(e.into());
            }
        };
        let db = ash::ext::descriptor_buffer::Device::new(&instance, &device);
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
        let mut gpu = Self {
            _entry: entry,
            instance,
            device,
            memory,
            queue,
            pool: vk::CommandPool::null(),
            db,
            props,
            buffers: vec![],
            images: vec![],
            samplers: vec![],
            sets: vec![],
            pipeline_layout: vk::PipelineLayout::null(),
            pipeline: vk::Pipeline::null(),
            module: vk::ShaderModule::null(),
            writer_module: vk::ShaderModule::null(),
            writer_layout: vk::PipelineLayout::null(),
            writer_pipeline: vk::Pipeline::null(),
        };
        gpu.pool = gpu.device.create_command_pool(
            &vk::CommandPoolCreateInfo::default().queue_family_index(family),
            None,
        )?;
        Ok(gpu)
    }
    fn memory_type(&self, bits: u32, flags: vk::MemoryPropertyFlags) -> Result<u32> {
        (0..self.memory.memory_type_count)
            .find(|i| {
                bits & (1 << i) != 0
                    && self.memory.memory_types[*i as usize]
                        .property_flags
                        .contains(flags)
            })
            .context("no compatible memory type")
    }
    unsafe fn buffer(
        &mut self,
        bytes: &[u8],
        usage: vk::BufferUsageFlags,
    ) -> Result<(vk::Buffer, vk::DeviceMemory, u64)> {
        let b = self.device.create_buffer(
            &vk::BufferCreateInfo::default()
                .size(bytes.len() as u64)
                .usage(
                    usage
                        | vk::BufferUsageFlags::SHADER_DEVICE_ADDRESS
                        | vk::BufferUsageFlags::TRANSFER_SRC
                        | vk::BufferUsageFlags::TRANSFER_DST,
                ),
            None,
        )?;
        self.buffers.push((b, vk::DeviceMemory::null()));
        let req = self.device.get_buffer_memory_requirements(b);
        let ty = self.memory_type(
            req.memory_type_bits,
            vk::MemoryPropertyFlags::HOST_VISIBLE | vk::MemoryPropertyFlags::HOST_COHERENT,
        )?;
        let mut flags =
            vk::MemoryAllocateFlagsInfo::default().flags(vk::MemoryAllocateFlags::DEVICE_ADDRESS);
        let mem = self.device.allocate_memory(
            &vk::MemoryAllocateInfo::default()
                .allocation_size(req.size)
                .memory_type_index(ty)
                .push_next(&mut flags),
            None,
        )?;
        self.buffers.last_mut().unwrap().1 = mem;
        self.device.bind_buffer_memory(b, mem, 0)?;
        self.write(mem, bytes)?;
        let addr = self
            .device
            .get_buffer_device_address(&vk::BufferDeviceAddressInfo::default().buffer(b));
        Ok((b, mem, addr))
    }
    unsafe fn write(&self, mem: vk::DeviceMemory, bytes: &[u8]) -> Result<()> {
        let ptr = self
            .device
            .map_memory(mem, 0, vk::WHOLE_SIZE, vk::MemoryMapFlags::empty())?;
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr.cast(), bytes.len());
        self.device.unmap_memory(mem);
        Ok(())
    }
    unsafe fn read(&self, mem: vk::DeviceMemory, len: usize) -> Result<Vec<u8>> {
        let ptr = self
            .device
            .map_memory(mem, 0, vk::WHOLE_SIZE, vk::MemoryMapFlags::empty())?;
        let bytes = std::slice::from_raw_parts(ptr.cast(), len).to_vec();
        self.device.unmap_memory(mem);
        Ok(bytes)
    }
    unsafe fn submit(&self, record: impl FnOnce(vk::CommandBuffer)) -> Result<()> {
        let cmd = self.device.allocate_command_buffers(
            &vk::CommandBufferAllocateInfo::default()
                .command_pool(self.pool)
                .command_buffer_count(1),
        )?[0];
        self.device
            .begin_command_buffer(cmd, &vk::CommandBufferBeginInfo::default())?;
        record(cmd);
        self.device.end_command_buffer(cmd)?;
        let cmds = [cmd];
        self.device.queue_submit(
            self.queue,
            &[vk::SubmitInfo::default().command_buffers(&cmds)],
            vk::Fence::null(),
        )?;
        self.device.queue_wait_idle(self.queue)?;
        self.device.free_command_buffers(self.pool, &cmds);
        Ok(())
    }
    unsafe fn image(&mut self, info: &Image, bytes: &[u8]) -> Result<vk::ImageView> {
        let extent = vk::Extent3D {
            width: info.extent[0],
            height: info.extent[1],
            depth: info.extent[2],
        };
        let format = vk::Format::from_raw(info.format);
        let image = self.device.create_image(
            &vk::ImageCreateInfo::default()
                .image_type(vk::ImageType::TYPE_2D)
                .format(format)
                .extent(extent)
                .mip_levels(1)
                .array_layers(1)
                .samples(vk::SampleCountFlags::TYPE_1)
                .tiling(vk::ImageTiling::OPTIMAL)
                .usage(vk::ImageUsageFlags::TRANSFER_DST | vk::ImageUsageFlags::SAMPLED),
            None,
        )?;
        self.images
            .push((image, vk::DeviceMemory::null(), vk::ImageView::null()));
        let req = self.device.get_image_memory_requirements(image);
        let mem = self.device.allocate_memory(
            &vk::MemoryAllocateInfo::default()
                .allocation_size(req.size)
                .memory_type_index(
                    self.memory_type(req.memory_type_bits, vk::MemoryPropertyFlags::empty())?,
                ),
            None,
        )?;
        self.images.last_mut().unwrap().1 = mem;
        self.device.bind_image_memory(image, mem, 0)?;
        let range = vk::ImageSubresourceRange::default()
            .aspect_mask(vk::ImageAspectFlags::COLOR)
            .level_count(1)
            .layer_count(1);
        let view = self.device.create_image_view(
            &vk::ImageViewCreateInfo::default()
                .image(image)
                .view_type(vk::ImageViewType::TYPE_2D)
                .format(format)
                .subresource_range(range),
            None,
        )?;
        self.images.last_mut().unwrap().2 = view;
        let (staging, _, _) = self.buffer(bytes, vk::BufferUsageFlags::TRANSFER_SRC)?;
        self.submit(|cmd| {
            let barrier = vk::ImageMemoryBarrier::default()
                .image(image)
                .subresource_range(range)
                .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
                .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
                .old_layout(vk::ImageLayout::UNDEFINED)
                .new_layout(vk::ImageLayout::TRANSFER_DST_OPTIMAL)
                .dst_access_mask(vk::AccessFlags::TRANSFER_WRITE);
            self.device.cmd_pipeline_barrier(
                cmd,
                vk::PipelineStageFlags::TOP_OF_PIPE,
                vk::PipelineStageFlags::TRANSFER,
                vk::DependencyFlags::empty(),
                &[],
                &[],
                &[barrier],
            );
            self.device.cmd_copy_buffer_to_image(
                cmd,
                staging,
                image,
                vk::ImageLayout::TRANSFER_DST_OPTIMAL,
                &[vk::BufferImageCopy::default()
                    .image_subresource(
                        vk::ImageSubresourceLayers::default()
                            .aspect_mask(vk::ImageAspectFlags::COLOR)
                            .layer_count(1),
                    )
                    .image_extent(extent)],
            );
            let barrier = barrier
                .old_layout(vk::ImageLayout::TRANSFER_DST_OPTIMAL)
                .new_layout(vk::ImageLayout::SHADER_READ_ONLY_OPTIMAL)
                .src_access_mask(vk::AccessFlags::TRANSFER_WRITE)
                .dst_access_mask(vk::AccessFlags::SHADER_READ);
            self.device.cmd_pipeline_barrier(
                cmd,
                vk::PipelineStageFlags::TRANSFER,
                vk::PipelineStageFlags::COMPUTE_SHADER,
                vk::DependencyFlags::empty(),
                &[],
                &[],
                &[barrier],
            );
        })?;
        Ok(view)
    }
}

pub(super) fn verify(store: &Store, c: &Capture) -> Result<()> {
    unsafe {
        let mut gpu = Gpu::new()?;
        let mut buffers = vec![];
        for b in &c.buffers {
            buffers.push(gpu.buffer(
                &store.get_blob(&b.before)?,
                vk::BufferUsageFlags::STORAGE_BUFFER,
            )?);
        }
        let mut views = vec![];
        for i in &c.images {
            views.push(gpu.image(i, &store.get_blob(&i.bytes)?)?);
        }
        for s in &c.samplers {
            let sampler = gpu.device.create_sampler(
                &vk::SamplerCreateInfo::default()
                    .mag_filter(vk::Filter::from_raw(s.mag))
                    .min_filter(vk::Filter::from_raw(s.min))
                    .mipmap_mode(vk::SamplerMipmapMode::from_raw(s.mipmap))
                    .address_mode_u(vk::SamplerAddressMode::from_raw(s.address[0]))
                    .address_mode_v(vk::SamplerAddressMode::from_raw(s.address[1]))
                    .address_mode_w(vk::SamplerAddressMode::from_raw(s.address[2]))
                    .min_lod(s.min_lod)
                    .max_lod(s.max_lod),
                None,
            )?;
            gpu.samplers.push(sampler);
        }
        let max_set = c.descriptors.iter().map(|d| d.set).max().unwrap();
        ensure!(max_set < 32, "too many descriptor sets");
        let mut desc_buffers = vec![];
        let mut regenerated = vec![(0u64, Vec::<u8>::new()); c.descriptors.len()];
        for set in 0..=max_set {
            let descriptors: Vec<_> = c
                .descriptors
                .iter()
                .enumerate()
                .filter(|(_, d)| d.set == set)
                .collect();
            let bindings: Vec<_> = descriptors
                .iter()
                .map(|(_, d)| {
                    vk::DescriptorSetLayoutBinding::default()
                        .binding(d.binding)
                        .descriptor_count(1)
                        .descriptor_type(ty(&d.resource))
                        .stage_flags(vk::ShaderStageFlags::COMPUTE)
                })
                .collect();
            let layout = gpu.device.create_descriptor_set_layout(
                &vk::DescriptorSetLayoutCreateInfo::default()
                    .flags(vk::DescriptorSetLayoutCreateFlags::DESCRIPTOR_BUFFER_EXT)
                    .bindings(&bindings),
                None,
            )?;
            gpu.sets.push(layout);
            let size = gpu.db.get_descriptor_set_layout_size(layout).max(1) as usize;
            let mut bytes = vec![0; size];
            let mut usage = vk::BufferUsageFlags::empty();
            for (index, d) in descriptors {
                let offset = gpu
                    .db
                    .get_descriptor_set_layout_binding_offset(layout, d.binding)
                    as usize;
                let image;
                let address;
                let sampler;
                let (data, size) = match d.resource {
                    Resource::SampledImage { image: idx, layout } => {
                        usage |= vk::BufferUsageFlags::RESOURCE_DESCRIPTOR_BUFFER_EXT;
                        image = vk::DescriptorImageInfo::default()
                            .image_view(views[idx])
                            .image_layout(vk::ImageLayout::from_raw(layout));
                        (
                            vk::DescriptorDataEXT {
                                p_sampled_image: &image,
                            },
                            gpu.props.sampled_image_descriptor_size,
                        )
                    }
                    Resource::StorageBuffer {
                        buffer,
                        offset,
                        range,
                    } => {
                        usage |= vk::BufferUsageFlags::RESOURCE_DESCRIPTOR_BUFFER_EXT;
                        address = vk::DescriptorAddressInfoEXT::default()
                            .address(buffers[buffer].2 + offset)
                            .range(range)
                            .format(vk::Format::UNDEFINED);
                        (
                            vk::DescriptorDataEXT {
                                p_storage_buffer: &address,
                            },
                            gpu.props.storage_buffer_descriptor_size,
                        )
                    }
                    Resource::Sampler { sampler: idx } => {
                        usage |= vk::BufferUsageFlags::SAMPLER_DESCRIPTOR_BUFFER_EXT;
                        sampler = gpu.samplers[idx];
                        (
                            vk::DescriptorDataEXT {
                                p_sampler: &sampler,
                            },
                            gpu.props.sampler_descriptor_size,
                        )
                    }
                };
                ensure!(
                    offset + size <= bytes.len(),
                    "driver descriptor exceeds layout"
                );
                gpu.db.get_descriptor(
                    &vk::DescriptorGetInfoEXT::default()
                        .ty(ty(&d.resource))
                        .data(data),
                    &mut bytes[offset..offset + size],
                );
                regenerated[index] = (offset as u64, bytes[offset..offset + size].to_vec());
                if c.writer.is_some() && d.gpu_written {
                    bytes[offset..offset + size].fill(0xff);
                }
            }
            if usage.is_empty() {
                usage = vk::BufferUsageFlags::RESOURCE_DESCRIPTOR_BUFFER_EXT;
            }
            let (buffer, _, addr) =
                gpu.buffer(&vec![0; size], usage | vk::BufferUsageFlags::STORAGE_BUFFER)?;
            // Upload freshly generated descriptors on GPU. Captured raw tokens never enter this path.
            let (staging, _, _) = gpu.buffer(&bytes, vk::BufferUsageFlags::TRANSFER_SRC)?;
            gpu.submit(|cmd| {
                gpu.device.cmd_copy_buffer(
                    cmd,
                    staging,
                    buffer,
                    &[vk::BufferCopy::default().size(size as u64)],
                )
            })?;
            desc_buffers.push(
                vk::DescriptorBufferBindingInfoEXT::default()
                    .address(addr)
                    .usage(usage),
            );
        }
        let shader = store.get_blob(&c.shader)?;
        let words: Vec<u32> = shader
            .as_chunks::<4>()
            .0
            .iter()
            .map(|b| u32::from_le_bytes(*b))
            .collect();
        gpu.module = gpu
            .device
            .create_shader_module(&vk::ShaderModuleCreateInfo::default().code(&words), None)?;
        gpu.pipeline_layout = gpu.device.create_pipeline_layout(
            &vk::PipelineLayoutCreateInfo::default().set_layouts(&gpu.sets),
            None,
        )?;
        let name = CString::new(c.entry.as_str())?;
        gpu.pipeline = gpu
            .device
            .create_compute_pipelines(
                vk::PipelineCache::null(),
                &[vk::ComputePipelineCreateInfo::default()
                    .flags(vk::PipelineCreateFlags::DESCRIPTOR_BUFFER_EXT)
                    .layout(gpu.pipeline_layout)
                    .stage(
                        vk::PipelineShaderStageCreateInfo::default()
                            .stage(vk::ShaderStageFlags::COMPUTE)
                            .module(gpu.module)
                            .name(&name),
                    )],
                None,
            )
            .map_err(|(_, e)| anyhow::anyhow!("create descriptor consumer pipeline: {e:?}"))?[0];
        let mut writer_push = vec![];
        if let Some(w) = &c.writer {
            let mut input = store.get_blob(&w.inputs)?;
            for p in &w.patches {
                let (offset, bytes) = &regenerated[p.descriptor];
                ensure!(
                    bytes.len() == store.get_blob(&c.descriptors[p.descriptor].raw)?.len(),
                    "writer ABI descriptor size differs on fresh device"
                );
                input[p.data_offset..p.data_offset + bytes.len()].copy_from_slice(bytes);
                input[p.destination_offset..p.destination_offset + 4]
                    .copy_from_slice(&u32::try_from(*offset)?.to_le_bytes());
            }
            let (_, _, input_address) = gpu.buffer(&input, vk::BufferUsageFlags::STORAGE_BUFFER)?;
            let set = c.descriptors[w.patches[0].descriptor].set;
            writer_push = store.get_blob(&w.push)?;
            writer_push[w.input_address_push_offset..w.input_address_push_offset + 8]
                .copy_from_slice(&input_address.to_le_bytes());
            writer_push[w.output_address_push_offset..w.output_address_push_offset + 8]
                .copy_from_slice(&desc_buffers[set as usize].address.to_le_bytes());
            let shader = store.get_blob(&w.shader)?;
            let words: Vec<u32> = shader
                .as_chunks::<4>()
                .0
                .iter()
                .map(|b| u32::from_le_bytes(*b))
                .collect();
            gpu.writer_module = gpu
                .device
                .create_shader_module(&vk::ShaderModuleCreateInfo::default().code(&words), None)?;
            gpu.writer_layout = gpu.device.create_pipeline_layout(
                &vk::PipelineLayoutCreateInfo::default().push_constant_ranges(&[
                    vk::PushConstantRange::default()
                        .stage_flags(vk::ShaderStageFlags::COMPUTE)
                        .size(writer_push.len() as u32),
                ]),
                None,
            )?;
            let name = CString::new(w.entry.as_str())?;
            gpu.writer_pipeline = gpu
                .device
                .create_compute_pipelines(
                    vk::PipelineCache::null(),
                    &[vk::ComputePipelineCreateInfo::default()
                        .layout(gpu.writer_layout)
                        .stage(
                            vk::PipelineShaderStageCreateInfo::default()
                                .stage(vk::ShaderStageFlags::COMPUTE)
                                .module(gpu.writer_module)
                                .name(&name),
                        )],
                    None,
                )
                .map_err(|(_, e)| anyhow::anyhow!("create descriptor writer: {e:?}"))?[0];
        }
        gpu.submit(|cmd| {
            let mb = vk::MemoryBarrier2::default()
                .src_stage_mask(
                    vk::PipelineStageFlags2::ALL_COMMANDS | vk::PipelineStageFlags2::HOST,
                )
                .src_access_mask(vk::AccessFlags2::MEMORY_WRITE | vk::AccessFlags2::HOST_WRITE)
                .dst_stage_mask(vk::PipelineStageFlags2::COMPUTE_SHADER)
                .dst_access_mask(
                    vk::AccessFlags2::DESCRIPTOR_BUFFER_READ_EXT
                        | vk::AccessFlags2::SHADER_READ
                        | vk::AccessFlags2::SHADER_WRITE,
                );
            gpu.device
                .cmd_pipeline_barrier2(cmd, &vk::DependencyInfo::default().memory_barriers(&[mb]));
            if let Some(w) = &c.writer {
                gpu.device.cmd_bind_pipeline(
                    cmd,
                    vk::PipelineBindPoint::COMPUTE,
                    gpu.writer_pipeline,
                );
                gpu.device.cmd_push_constants(
                    cmd,
                    gpu.writer_layout,
                    vk::ShaderStageFlags::COMPUTE,
                    0,
                    &writer_push,
                );
                gpu.device
                    .cmd_dispatch(cmd, w.groups[0], w.groups[1], w.groups[2]);
                let mb = vk::MemoryBarrier2::default()
                    .src_stage_mask(vk::PipelineStageFlags2::COMPUTE_SHADER)
                    .src_access_mask(vk::AccessFlags2::SHADER_WRITE)
                    .dst_stage_mask(vk::PipelineStageFlags2::COMPUTE_SHADER)
                    .dst_access_mask(vk::AccessFlags2::DESCRIPTOR_BUFFER_READ_EXT);
                gpu.device.cmd_pipeline_barrier2(
                    cmd,
                    &vk::DependencyInfo::default().memory_barriers(&[mb]),
                );
            }
            gpu.db.cmd_bind_descriptor_buffers(cmd, &desc_buffers);
            let indices: Vec<u32> = (0..desc_buffers.len() as u32).collect();
            gpu.db.cmd_set_descriptor_buffer_offsets(
                cmd,
                vk::PipelineBindPoint::COMPUTE,
                gpu.pipeline_layout,
                0,
                &indices,
                &vec![0; indices.len()],
            );
            gpu.device
                .cmd_bind_pipeline(cmd, vk::PipelineBindPoint::COMPUTE, gpu.pipeline);
            gpu.device
                .cmd_dispatch(cmd, c.groups[0], c.groups[1], c.groups[2]);
            let mb = vk::MemoryBarrier2::default()
                .src_stage_mask(vk::PipelineStageFlags2::COMPUTE_SHADER)
                .src_access_mask(vk::AccessFlags2::SHADER_WRITE)
                .dst_stage_mask(vk::PipelineStageFlags2::HOST)
                .dst_access_mask(vk::AccessFlags2::HOST_READ);
            gpu.device
                .cmd_pipeline_barrier2(cmd, &vk::DependencyInfo::default().memory_barriers(&[mb]));
        })?;
        for (idx, b) in c.buffers.iter().enumerate() {
            if let Some(hash) = &b.after {
                let expected = store.get_blob(hash)?;
                let got = gpu.read(buffers[idx].1, expected.len())?;
                if let Some(at) = got.iter().zip(&expected).position(|(a, b)| a != b) {
                    anyhow::bail!(
                        "GPU checkpoint mismatch: buffer {} byte {} expected {:02x} got {:02x}",
                        b.object,
                        at,
                        expected[at],
                        got[at]
                    );
                }
            }
        }
        Ok(())
    }
}
fn ty(resource: &Resource) -> vk::DescriptorType {
    match resource {
        Resource::SampledImage { .. } => vk::DescriptorType::SAMPLED_IMAGE,
        Resource::StorageBuffer { .. } => vk::DescriptorType::STORAGE_BUFFER,
        Resource::Sampler { .. } => vk::DescriptorType::SAMPLER,
    }
}
