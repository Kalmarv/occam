use super::*;
pub(super) unsafe fn timeline_submit<'a>(
    mut next: *const std::ffi::c_void,
) -> Option<&'a vk::TimelineSemaphoreSubmitInfo<'a>> {
    while !next.is_null() {
        let b = &*next.cast::<vk::BaseInStructure<'_>>();
        if b.s_type == vk::StructureType::TIMELINE_SEMAPHORE_SUBMIT_INFO {
            return Some(&*next.cast());
        }
        next = b.p_next.cast();
    }
    None
}
pub(super) unsafe fn dependency(i: &vk::DependencyInfo<'_>) -> Value {
    json!({"dependency_flags":i.dependency_flags.as_raw(),"memory":slice(i.p_memory_barriers,i.memory_barrier_count).iter().map(|b|json!({"src_stage":b.src_stage_mask.as_raw(),"dst_stage":b.dst_stage_mask.as_raw(),"src_access":b.src_access_mask.as_raw(),"dst_access":b.dst_access_mask.as_raw()})).collect::<Vec<_>>(),"buffers":slice(i.p_buffer_memory_barriers,i.buffer_memory_barrier_count).iter().map(|b|json!({"src_stage":b.src_stage_mask.as_raw(),"dst_stage":b.dst_stage_mask.as_raw(),"src_access":b.src_access_mask.as_raw(),"dst_access":b.dst_access_mask.as_raw(),"src_queue":b.src_queue_family_index,"dst_queue":b.dst_queue_family_index,"buffer":b.buffer.as_raw(),"offset":b.offset,"size":b.size})).collect::<Vec<_>>(),"images":slice(i.p_image_memory_barriers,i.image_memory_barrier_count).iter().map(|b|json!({"image":b.image.as_raw(),"old_layout":b.old_layout.as_raw(),"new_layout":b.new_layout.as_raw(),"src_stage":b.src_stage_mask.as_raw(),"dst_stage":b.dst_stage_mask.as_raw(),"src_access":b.src_access_mask.as_raw(),"dst_access":b.dst_access_mask.as_raw(),"src_queue":b.src_queue_family_index,"dst_queue":b.dst_queue_family_index,"range":{"aspect":b.subresource_range.aspect_mask.as_raw(),"base_mip":b.subresource_range.base_mip_level,"mip_count":b.subresource_range.level_count,"base_layer":b.subresource_range.base_array_layer,"layer_count":b.subresource_range.layer_count}})).collect::<Vec<_>>()})
}
pub(super) unsafe fn descriptor_write(w: &vk::WriteDescriptorSet<'_>) -> Value {
    let mut v = json!({"set":w.dst_set.as_raw(),"binding":w.dst_binding,"element":w.dst_array_element,"type":w.descriptor_type.as_raw(),"count":w.descriptor_count});
    match w.descriptor_type {
        vk::DescriptorType::UNIFORM_BUFFER | vk::DescriptorType::STORAGE_BUFFER | vk::DescriptorType::UNIFORM_BUFFER_DYNAMIC | vk::DescriptorType::STORAGE_BUFFER_DYNAMIC => v["buffers"]=json!(slice(w.p_buffer_info,w.descriptor_count).iter().map(|b|json!({"buffer":b.buffer.as_raw(),"offset":b.offset,"range":b.range})).collect::<Vec<_>>()),
        vk::DescriptorType::SAMPLER | vk::DescriptorType::COMBINED_IMAGE_SAMPLER | vk::DescriptorType::SAMPLED_IMAGE | vk::DescriptorType::STORAGE_IMAGE | vk::DescriptorType::INPUT_ATTACHMENT => v["images"]=json!(slice(w.p_image_info,w.descriptor_count).iter().map(|b|json!({"sampler":b.sampler.as_raw(),"view":b.image_view.as_raw(),"layout":b.image_layout.as_raw()})).collect::<Vec<_>>()),
        vk::DescriptorType::UNIFORM_TEXEL_BUFFER | vk::DescriptorType::STORAGE_TEXEL_BUFFER => v["views"]=json!(slice(w.p_texel_buffer_view,w.descriptor_count).iter().map(|b|b.as_raw()).collect::<Vec<_>>()),
        _=>v["gap"]=json!("unsupported descriptor write type/pNext payload"),
    }
    if !w.p_next.is_null() {
        v["gap"] = json!("descriptor write pNext not serialized");
    }
    v
}
pub(super) unsafe fn descriptor_get(i: &vk::DescriptorGetInfoEXT<'_>) -> Value {
    let image = match i.ty {
        vk::DescriptorType::COMBINED_IMAGE_SAMPLER => i.data.p_combined_image_sampler,
        vk::DescriptorType::SAMPLED_IMAGE => i.data.p_sampled_image,
        vk::DescriptorType::STORAGE_IMAGE => i.data.p_storage_image,
        vk::DescriptorType::INPUT_ATTACHMENT => i.data.p_input_attachment_image,
        _ => std::ptr::null(),
    };
    if !image.is_null() {
        let b = &*image;
        return json!({"sampler":b.sampler.as_raw(),"view":b.image_view.as_raw(),"layout":b.image_layout.as_raw()});
    }
    let address = match i.ty {
        vk::DescriptorType::UNIFORM_BUFFER => i.data.p_uniform_buffer,
        vk::DescriptorType::STORAGE_BUFFER => i.data.p_storage_buffer,
        vk::DescriptorType::UNIFORM_TEXEL_BUFFER => i.data.p_uniform_texel_buffer,
        vk::DescriptorType::STORAGE_TEXEL_BUFFER => i.data.p_storage_texel_buffer,
        _ => std::ptr::null(),
    };
    if !address.is_null() {
        let b = &*address;
        return json!({"address":b.address,"range":b.range,"format":b.format.as_raw()});
    }
    match i.ty {
        vk::DescriptorType::SAMPLER if !i.data.p_sampler.is_null() => {
            json!({"sampler":(*i.data.p_sampler).as_raw()})
        }
        vk::DescriptorType::ACCELERATION_STRUCTURE_KHR => {
            json!({"address":i.data.acceleration_structure,"gap":"acceleration structure content not captured"})
        }
        _ => json!({"gap":"unsupported or null descriptor source"}),
    }
}

pub(super) unsafe fn submit_extensions(object: u64, mut next: *const std::ffi::c_void) {
    while !next.is_null() {
        let b = &*next.cast::<vk::BaseInStructure<'_>>();
        if b.s_type != vk::StructureType::TIMELINE_SEMAPHORE_SUBMIT_INFO {
            gap(object, "submit extension not serialized");
        }
        next = b.p_next.cast();
    }
}

pub(super) unsafe fn allocation_extensions(
    object: u64,
    mut next: *const std::ffi::c_void,
) -> Value {
    let mut result = json!({});
    while !next.is_null() {
        let b = &*next.cast::<vk::BaseInStructure<'_>>();
        match b.s_type {
            vk::StructureType::MEMORY_ALLOCATE_FLAGS_INFO => {
                let i = &*next.cast::<vk::MemoryAllocateFlagsInfo<'_>>();
                result["flags"] = json!(i.flags.as_raw());
                result["device_mask"] = json!(i.device_mask);
            }
            vk::StructureType::MEMORY_DEDICATED_ALLOCATE_INFO => {
                let i = &*next.cast::<vk::MemoryDedicatedAllocateInfo<'_>>();
                result["dedicated_buffer"] = json!(i.buffer.as_raw());
                result["dedicated_image"] = json!(i.image.as_raw());
            }
            vk::StructureType::MEMORY_OPAQUE_CAPTURE_ADDRESS_ALLOCATE_INFO => {
                let i = &*next.cast::<vk::MemoryOpaqueCaptureAddressAllocateInfo<'_>>();
                result["opaque_capture_address"] = json!(i.opaque_capture_address);
            }
            vk::StructureType::MEMORY_PRIORITY_ALLOCATE_INFO_EXT => {
                let i = &*next.cast::<vk::MemoryPriorityAllocateInfoEXT<'_>>();
                result["priority"] = json!(i.priority);
            }
            vk::StructureType::IMPORT_MEMORY_HOST_POINTER_INFO_EXT => {
                let i = &*next.cast::<vk::ImportMemoryHostPointerInfoEXT<'_>>();
                result["imported_host"] = json!({"handle_type":i.handle_type.as_raw(),"host_pointer":i.p_host_pointer as usize as u64,"content_source":"execution-time GPU snapshots required; host pointer is provenance only"});
            }
            vk::StructureType::EXPORT_MEMORY_ALLOCATE_INFO => {
                let i = &*next.cast::<vk::ExportMemoryAllocateInfo<'_>>();
                result["export_handle_types"] = json!(i.handle_types.as_raw());
            }
            _ => {
                pnext_gap(object, next);
                break;
            }
        }
        next = b.p_next.cast();
    }
    result
}
pub(super) unsafe fn buffer_extensions(
    object: u64,
    mut next: *const std::ffi::c_void,
    base_usage: u32,
) -> Value {
    let mut result = json!({"usage2":base_usage as u64});
    while !next.is_null() {
        let b = &*next.cast::<vk::BaseInStructure<'_>>();
        match b.s_type {
            vk::StructureType::BUFFER_USAGE_FLAGS_2_CREATE_INFO_KHR => {
                let i = &*next.cast::<vk::BufferUsageFlags2CreateInfoKHR<'_>>();
                result["usage2"] = json!(i.usage.as_raw());
            }
            vk::StructureType::EXTERNAL_MEMORY_BUFFER_CREATE_INFO => {
                let i = &*next.cast::<vk::ExternalMemoryBufferCreateInfo<'_>>();
                result["external_handle_types"] = json!(i.handle_types.as_raw());
            }
            vk::StructureType::BUFFER_OPAQUE_CAPTURE_ADDRESS_CREATE_INFO => {
                let i = &*next.cast::<vk::BufferOpaqueCaptureAddressCreateInfo<'_>>();
                result["opaque_capture_address"] = json!(i.opaque_capture_address);
            }
            _ => {
                pnext_gap(object, next);
                break;
            }
        }
        next = b.p_next.cast();
    }
    result
}
