use anyhow::{bail, ensure, Context, Result};
use ash::vk;

/// One tightly packed mip/layer. The caller owns image lifetime and synchronization.
#[derive(Clone, Copy, Debug)]
pub struct ImageSlice {
    pub image: vk::Image,
    pub format: vk::Format,
    pub aspect: vk::ImageAspectFlags,
    pub extent: vk::Extent3D,
    pub mip: u32,
    pub layer: u32,
    pub layout: vk::ImageLayout,
}

impl ImageSlice {
    pub fn byte_len(&self) -> Result<usize> {
        ensure!(
            self.extent.width > 0 && self.extent.height > 0 && self.extent.depth == 1,
            "readback requires a nonempty 2D image slice"
        );
        let bpp: usize = match (self.format, self.aspect) {
            (vk::Format::R8_UNORM, vk::ImageAspectFlags::COLOR) => 1,
            (vk::Format::R8G8_UNORM, vk::ImageAspectFlags::COLOR) => 2,
            (
                vk::Format::R8G8B8A8_UNORM
                | vk::Format::R8G8B8A8_SRGB
                | vk::Format::B8G8R8A8_UNORM
                | vk::Format::B8G8R8A8_SRGB
                | vk::Format::R32_SFLOAT
                | vk::Format::A2B10G10R10_UNORM_PACK32,
                vk::ImageAspectFlags::COLOR,
            ) => 4,
            (vk::Format::R16G16B16A16_SFLOAT, vk::ImageAspectFlags::COLOR) => 8,
            (vk::Format::R32G32B32A32_SFLOAT, vk::ImageAspectFlags::COLOR) => 16,
            (vk::Format::D32_SFLOAT, vk::ImageAspectFlags::DEPTH) => 4,
            (vk::Format::D16_UNORM, vk::ImageAspectFlags::DEPTH) => 2,
            _ => bail!(
                "unsupported image readback format/aspect {:?}/{:?}",
                self.format,
                self.aspect
            ),
        };
        (self.extent.width as usize)
            .checked_mul(self.extent.height as usize)
            .and_then(|n| n.checked_mul(bpp))
            .context("image readback size overflow")
    }
}

/// Dedicated coherent staging allocation. Drop only after the recorded copy completes.
pub struct Readback {
    device: ash::Device,
    buffer: vk::Buffer,
    memory: vk::DeviceMemory,
    len: usize,
}

impl Readback {
    /// # Safety
    /// Device and memory properties must refer to the same live physical device.
    pub unsafe fn new(
        device: &ash::Device,
        props: &vk::PhysicalDeviceMemoryProperties,
        image: ImageSlice,
    ) -> Result<Self> {
        let len = image.byte_len()?;
        let buffer = device.create_buffer(
            &vk::BufferCreateInfo::default()
                .size(len as u64)
                .usage(vk::BufferUsageFlags::TRANSFER_DST | vk::BufferUsageFlags::TRANSFER_SRC)
                .sharing_mode(vk::SharingMode::EXCLUSIVE),
            None,
        )?;
        let requirements = device.get_buffer_memory_requirements(buffer);
        let flags = vk::MemoryPropertyFlags::HOST_VISIBLE | vk::MemoryPropertyFlags::HOST_COHERENT;
        let Some(index) = (0..props.memory_type_count).find(|i| {
            requirements.memory_type_bits & (1 << i) != 0
                && props.memory_types[*i as usize]
                    .property_flags
                    .contains(flags)
        }) else {
            device.destroy_buffer(buffer, None);
            bail!("no host-visible coherent staging memory type");
        };
        let memory = match device.allocate_memory(
            &vk::MemoryAllocateInfo::default()
                .allocation_size(requirements.size)
                .memory_type_index(index),
            None,
        ) {
            Ok(m) => m,
            Err(e) => {
                device.destroy_buffer(buffer, None);
                return Err(e.into());
            }
        };
        if let Err(e) = device.bind_buffer_memory(buffer, memory, 0) {
            device.destroy_buffer(buffer, None);
            device.free_memory(memory, None);
            return Err(e.into());
        }
        Ok(Self {
            device: device.clone(),
            buffer,
            memory,
            len,
        })
    }

    /// Record copy and restore the source layout. Never waits or submits internally.
    /// # Safety
    /// Outside a rendering scope, on a command buffer owning the source image; image
    /// must be single-sampled, TRANSFER_SRC capable, and in `image.layout`. Synchronize
    /// other queues before executing this copy. Keep this allocation alive until complete.
    pub unsafe fn record(&self, command: vk::CommandBuffer, image: ImageSlice) -> Result<()> {
        ensure!(
            image.byte_len()? == self.len,
            "readback allocation size mismatch"
        );
        ensure!(
            image.layout != vk::ImageLayout::UNDEFINED
                && image.layout != vk::ImageLayout::PREINITIALIZED,
            "cannot capture undefined image contents"
        );
        let range = vk::ImageSubresourceRange::default()
            .aspect_mask(image.aspect)
            .base_mip_level(image.mip)
            .level_count(1)
            .base_array_layer(image.layer)
            .layer_count(1);
        let before = vk::ImageMemoryBarrier::default()
            .src_access_mask(vk::AccessFlags::MEMORY_WRITE | vk::AccessFlags::MEMORY_READ)
            .dst_access_mask(vk::AccessFlags::TRANSFER_READ)
            .old_layout(image.layout)
            .new_layout(vk::ImageLayout::TRANSFER_SRC_OPTIMAL)
            .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
            .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
            .image(image.image)
            .subresource_range(range);
        self.device.cmd_pipeline_barrier(
            command,
            vk::PipelineStageFlags::ALL_COMMANDS,
            vk::PipelineStageFlags::TRANSFER,
            vk::DependencyFlags::empty(),
            &[],
            &[],
            &[before],
        );
        let copy = vk::BufferImageCopy::default()
            .image_subresource(
                vk::ImageSubresourceLayers::default()
                    .aspect_mask(image.aspect)
                    .mip_level(image.mip)
                    .base_array_layer(image.layer)
                    .layer_count(1),
            )
            .image_extent(image.extent);
        self.device.cmd_copy_image_to_buffer(
            command,
            image.image,
            vk::ImageLayout::TRANSFER_SRC_OPTIMAL,
            self.buffer,
            &[copy],
        );
        let restore = vk::ImageMemoryBarrier::default()
            .src_access_mask(vk::AccessFlags::TRANSFER_READ)
            .dst_access_mask(vk::AccessFlags::MEMORY_READ | vk::AccessFlags::MEMORY_WRITE)
            .old_layout(vk::ImageLayout::TRANSFER_SRC_OPTIMAL)
            .new_layout(image.layout)
            .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
            .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
            .image(image.image)
            .subresource_range(range);
        let host = vk::BufferMemoryBarrier::default()
            .src_access_mask(vk::AccessFlags::TRANSFER_WRITE)
            .dst_access_mask(vk::AccessFlags::HOST_READ)
            .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
            .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
            .buffer(self.buffer)
            .offset(0)
            .size(self.len as u64);
        self.device.cmd_pipeline_barrier(
            command,
            vk::PipelineStageFlags::TRANSFER,
            vk::PipelineStageFlags::ALL_COMMANDS | vk::PipelineStageFlags::HOST,
            vk::DependencyFlags::empty(),
            &[],
            &[host],
            &[restore],
        );
        Ok(())
    }

    /// # Safety
    /// Wait for the fence covering the recorded copy before calling this method.
    pub unsafe fn bytes_after_completion(&self) -> Result<Vec<u8>> {
        let ptr =
            self.device
                .map_memory(self.memory, 0, self.len as u64, vk::MemoryMapFlags::empty())?;
        let bytes = std::slice::from_raw_parts(ptr.cast::<u8>(), self.len).to_vec();
        self.device.unmap_memory(self.memory);
        Ok(bytes)
    }

    /// Upload captured first-use bytes, transitioning from `old_layout` to the
    /// slice's desired layout. This allocation must survive command completion.
    /// # Safety
    /// No previous use of this staging buffer may be in flight. Source image must
    /// have TRANSFER_DST usage and be owned by the recording queue, outside rendering.
    pub unsafe fn record_upload(
        &self,
        command: vk::CommandBuffer,
        image: ImageSlice,
        old_layout: vk::ImageLayout,
        bytes: &[u8],
    ) -> Result<()> {
        ensure!(
            image.byte_len()? == self.len && bytes.len() == self.len,
            "upload size mismatch"
        );
        let ptr =
            self.device
                .map_memory(self.memory, 0, self.len as u64, vk::MemoryMapFlags::empty())?;
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr.cast::<u8>(), self.len);
        self.device.unmap_memory(self.memory);
        let range = vk::ImageSubresourceRange::default()
            .aspect_mask(image.aspect)
            .base_mip_level(image.mip)
            .level_count(1)
            .base_array_layer(image.layer)
            .layer_count(1);
        let barrier = vk::ImageMemoryBarrier::default()
            .old_layout(old_layout)
            .new_layout(vk::ImageLayout::TRANSFER_DST_OPTIMAL)
            .src_access_mask(if old_layout == vk::ImageLayout::UNDEFINED {
                vk::AccessFlags::empty()
            } else {
                vk::AccessFlags::MEMORY_READ | vk::AccessFlags::MEMORY_WRITE
            })
            .dst_access_mask(vk::AccessFlags::TRANSFER_WRITE)
            .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
            .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
            .image(image.image)
            .subresource_range(range);
        self.device.cmd_pipeline_barrier(
            command,
            vk::PipelineStageFlags::ALL_COMMANDS,
            vk::PipelineStageFlags::TRANSFER,
            vk::DependencyFlags::empty(),
            &[],
            &[],
            &[barrier],
        );
        let copy = vk::BufferImageCopy::default()
            .image_extent(image.extent)
            .image_subresource(
                vk::ImageSubresourceLayers::default()
                    .aspect_mask(image.aspect)
                    .mip_level(image.mip)
                    .base_array_layer(image.layer)
                    .layer_count(1),
            );
        self.device.cmd_copy_buffer_to_image(
            command,
            self.buffer,
            image.image,
            vk::ImageLayout::TRANSFER_DST_OPTIMAL,
            &[copy],
        );
        let barrier = vk::ImageMemoryBarrier::default()
            .old_layout(vk::ImageLayout::TRANSFER_DST_OPTIMAL)
            .new_layout(image.layout)
            .src_access_mask(vk::AccessFlags::TRANSFER_WRITE)
            .dst_access_mask(vk::AccessFlags::MEMORY_READ | vk::AccessFlags::MEMORY_WRITE)
            .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
            .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
            .image(image.image)
            .subresource_range(range);
        self.device.cmd_pipeline_barrier(
            command,
            vk::PipelineStageFlags::TRANSFER,
            vk::PipelineStageFlags::ALL_COMMANDS,
            vk::DependencyFlags::empty(),
            &[],
            &[],
            &[barrier],
        );
        Ok(())
    }
}

impl Drop for Readback {
    fn drop(&mut self) {
        unsafe {
            self.device.destroy_buffer(self.buffer, None);
            self.device.free_memory(self.memory, None);
        }
    }
}
