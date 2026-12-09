#![allow(non_snake_case)]
use super::*;
unsafe extern "system" fn vkCreateBuffer(
    device: vk::Device,
    info: *const vk::BufferCreateInfo<'_>,
    allocator: *const vk::AllocationCallbacks<'_>,
    output: *mut vk::Buffer,
) -> vk::Result {
    let Some(ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkCreateBuffer\0"),
    ) else {
        gap(device.as_raw(), "missing downstream vkCreateBuffer");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkCreateBuffer = std::mem::transmute(proc);

    let original = &*info;
    let mut effective = *original;
    if std::env::var_os("SIGNUM_DESCRIPTOR_MANIFEST").is_some() {
        effective.usage |= vk::BufferUsageFlags::TRANSFER_SRC;
    }
    let result = call(device, &effective, allocator, output);
    if result == vk::Result::SUCCESS {
        let i = &*info;
        let extensions = buffer_extensions((*output).as_raw(), i.p_next, i.usage.as_raw());
        emit(
            "vkCreateBuffer",
            (*output).as_raw(),
            json!({"device":device.as_raw(),"size":i.size,"usage":i.usage.as_raw(),"usage2":extensions["usage2"],"extensions":extensions,"effective_usage":effective.usage.as_raw(),"flags":i.flags.as_raw(),"sharing_mode":i.sharing_mode.as_raw(),"queue_families":slice(i.p_queue_family_indices,i.queue_family_index_count)}),
        );
    }
    result
}
unsafe extern "system" fn vkAllocateMemory(
    device: vk::Device,
    info: *const vk::MemoryAllocateInfo<'_>,
    allocator: *const vk::AllocationCallbacks<'_>,
    output: *mut vk::DeviceMemory,
) -> vk::Result {
    let Some(ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkAllocateMemory\0"),
    ) else {
        gap(device.as_raw(), "missing downstream vkAllocateMemory");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkAllocateMemory = std::mem::transmute(proc);

    let result = call(device, info, allocator, output);
    if result == vk::Result::SUCCESS {
        let i = &*info;
        emit(
            "vkAllocateMemory",
            (*output).as_raw(),
            json!({"device":device.as_raw(),"size":i.allocation_size,"memory_type":i.memory_type_index,"extensions":allocation_extensions((*output).as_raw(),i.p_next)}),
        );
    }
    result
}
unsafe extern "system" fn vkDestroyBuffer(
    device: vk::Device,
    object: vk::Buffer,
    allocator: *const vk::AllocationCallbacks<'_>,
) -> () {
    let Some(ctx) = device_dispatch(device) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkDestroyBuffer\0"),
    ) else {
        gap(device.as_raw(), "missing downstream vkDestroyBuffer");
        return;
    };
    let call: vk::PFN_vkDestroyBuffer = std::mem::transmute(proc);

    let result = call(device, object, allocator);
    emit(
        "vkDestroyBuffer",
        object.as_raw(),
        json!({"device":device.as_raw()}),
    );
    result
}
unsafe extern "system" fn vkDestroyShaderModule(
    device: vk::Device,
    object: vk::ShaderModule,
    allocator: *const vk::AllocationCallbacks<'_>,
) -> () {
    let Some(ctx) = device_dispatch(device) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkDestroyShaderModule\0"),
    ) else {
        gap(device.as_raw(), "missing downstream vkDestroyShaderModule");
        return;
    };
    let call: vk::PFN_vkDestroyShaderModule = std::mem::transmute(proc);

    let result = call(device, object, allocator);
    emit(
        "vkDestroyShaderModule",
        object.as_raw(),
        json!({"device":device.as_raw()}),
    );
    result
}
unsafe extern "system" fn vkDestroyPipeline(
    device: vk::Device,
    object: vk::Pipeline,
    allocator: *const vk::AllocationCallbacks<'_>,
) -> () {
    let Some(ctx) = device_dispatch(device) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkDestroyPipeline\0"),
    ) else {
        gap(device.as_raw(), "missing downstream vkDestroyPipeline");
        return;
    };
    let call: vk::PFN_vkDestroyPipeline = std::mem::transmute(proc);

    let result = call(device, object, allocator);
    emit(
        "vkDestroyPipeline",
        object.as_raw(),
        json!({"device":device.as_raw()}),
    );
    result
}
unsafe extern "system" fn vkDestroyPipelineLayout(
    device: vk::Device,
    object: vk::PipelineLayout,
    allocator: *const vk::AllocationCallbacks<'_>,
) -> () {
    let Some(ctx) = device_dispatch(device) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkDestroyPipelineLayout\0"),
    ) else {
        gap(
            device.as_raw(),
            "missing downstream vkDestroyPipelineLayout",
        );
        return;
    };
    let call: vk::PFN_vkDestroyPipelineLayout = std::mem::transmute(proc);

    let result = call(device, object, allocator);
    emit(
        "vkDestroyPipelineLayout",
        object.as_raw(),
        json!({"device":device.as_raw()}),
    );
    result
}
unsafe extern "system" fn vkDestroyDescriptorSetLayout(
    device: vk::Device,
    object: vk::DescriptorSetLayout,
    allocator: *const vk::AllocationCallbacks<'_>,
) -> () {
    let Some(ctx) = device_dispatch(device) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkDestroyDescriptorSetLayout\0"),
    ) else {
        gap(
            device.as_raw(),
            "missing downstream vkDestroyDescriptorSetLayout",
        );
        return;
    };
    let call: vk::PFN_vkDestroyDescriptorSetLayout = std::mem::transmute(proc);

    let result = call(device, object, allocator);
    emit(
        "vkDestroyDescriptorSetLayout",
        object.as_raw(),
        json!({"device":device.as_raw()}),
    );
    result
}
unsafe extern "system" fn vkDestroyDescriptorPool(
    device: vk::Device,
    object: vk::DescriptorPool,
    allocator: *const vk::AllocationCallbacks<'_>,
) -> () {
    let Some(ctx) = device_dispatch(device) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkDestroyDescriptorPool\0"),
    ) else {
        gap(
            device.as_raw(),
            "missing downstream vkDestroyDescriptorPool",
        );
        return;
    };
    let call: vk::PFN_vkDestroyDescriptorPool = std::mem::transmute(proc);

    let result = call(device, object, allocator);
    emit(
        "vkDestroyDescriptorPool",
        object.as_raw(),
        json!({"device":device.as_raw()}),
    );
    result
}
unsafe extern "system" fn vkFreeMemory(
    device: vk::Device,
    memory: vk::DeviceMemory,
    allocator: *const vk::AllocationCallbacks<'_>,
) -> () {
    let Some(ctx) = device_dispatch(device) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkFreeMemory\0"),
    ) else {
        gap(device.as_raw(), "missing downstream vkFreeMemory");
        return;
    };
    let call: vk::PFN_vkFreeMemory = std::mem::transmute(proc);

    let result = call(device, memory, allocator);
    emit(
        "vkFreeMemory",
        memory.as_raw(),
        json!({"device":device.as_raw()}),
    );
    result
}
unsafe extern "system" fn vkBindBufferMemory(
    device: vk::Device,
    buffer: vk::Buffer,
    memory: vk::DeviceMemory,
    offset: vk::DeviceSize,
) -> vk::Result {
    let Some(ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkBindBufferMemory\0"),
    ) else {
        gap(device.as_raw(), "missing downstream vkBindBufferMemory");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkBindBufferMemory = std::mem::transmute(proc);

    let result = call(device, buffer, memory, offset);
    emit(
        "vkBindBufferMemory",
        buffer.as_raw(),
        json!({"device":device.as_raw(),"memory":memory.as_raw(),"offset":offset,"result":result.as_raw()}),
    );
    result
}
unsafe extern "system" fn vkBindBufferMemory2(
    device: vk::Device,
    count: u32,
    infos: *const vk::BindBufferMemoryInfo<'_>,
) -> vk::Result {
    let Some(ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkBindBufferMemory2\0"),
    ) else {
        gap(device.as_raw(), "missing downstream vkBindBufferMemory2");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkBindBufferMemory2 = std::mem::transmute(proc);

    let result = call(device, count, infos);
    for i in slice(infos, count) {
        emit(
            "vkBindBufferMemory",
            i.buffer.as_raw(),
            json!({"device":device.as_raw(),"memory":i.memory.as_raw(),"offset":i.memory_offset,"result":result.as_raw()}),
        );
        pnext_gap(i.buffer.as_raw(), i.p_next);
    }
    result
}
unsafe extern "system" fn vkBindBufferMemory2KHR(
    device: vk::Device,
    count: u32,
    infos: *const vk::BindBufferMemoryInfo<'_>,
) -> vk::Result {
    let Some(ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkBindBufferMemory2KHR\0"),
    ) else {
        gap(device.as_raw(), "missing downstream vkBindBufferMemory2KHR");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkBindBufferMemory2 = std::mem::transmute(proc);

    let result = call(device, count, infos);
    for i in slice(infos, count) {
        emit(
            "vkBindBufferMemory",
            i.buffer.as_raw(),
            json!({"device":device.as_raw(),"memory":i.memory.as_raw(),"offset":i.memory_offset,"result":result.as_raw()}),
        );
        pnext_gap(i.buffer.as_raw(), i.p_next);
    }
    result
}
unsafe extern "system" fn vkGetBufferDeviceAddress(
    device: vk::Device,
    info: *const vk::BufferDeviceAddressInfo<'_>,
) -> vk::DeviceAddress {
    let Some(ctx) = device_dispatch(device) else {
        return 0;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkGetBufferDeviceAddress\0"),
    ) else {
        gap(
            device.as_raw(),
            "missing downstream vkGetBufferDeviceAddress",
        );
        return 0;
    };
    let call: vk::PFN_vkGetBufferDeviceAddress = std::mem::transmute(proc);

    let result = call(device, info);
    emit(
        "vkGetBufferDeviceAddress",
        device.as_raw(),
        json!({"buffer":(*info).buffer.as_raw(),"address":result}),
    );
    result
}
unsafe extern "system" fn vkGetBufferDeviceAddressKHR(
    device: vk::Device,
    info: *const vk::BufferDeviceAddressInfo<'_>,
) -> vk::DeviceAddress {
    let Some(ctx) = device_dispatch(device) else {
        return 0;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkGetBufferDeviceAddressKHR\0"),
    ) else {
        gap(
            device.as_raw(),
            "missing downstream vkGetBufferDeviceAddressKHR",
        );
        return 0;
    };
    let call: vk::PFN_vkGetBufferDeviceAddress = std::mem::transmute(proc);

    let result = call(device, info);
    emit(
        "vkGetBufferDeviceAddress",
        device.as_raw(),
        json!({"buffer":(*info).buffer.as_raw(),"address":result}),
    );
    result
}
unsafe extern "system" fn vkGetBufferDeviceAddressEXT(
    device: vk::Device,
    info: *const vk::BufferDeviceAddressInfo<'_>,
) -> vk::DeviceAddress {
    let Some(ctx) = device_dispatch(device) else {
        return 0;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkGetBufferDeviceAddressEXT\0"),
    ) else {
        gap(
            device.as_raw(),
            "missing downstream vkGetBufferDeviceAddressEXT",
        );
        return 0;
    };
    let call: vk::PFN_vkGetBufferDeviceAddress = std::mem::transmute(proc);

    let result = call(device, info);
    emit(
        "vkGetBufferDeviceAddress",
        device.as_raw(),
        json!({"buffer":(*info).buffer.as_raw(),"address":result}),
    );
    result
}
unsafe extern "system" fn vkMapMemory(
    device: vk::Device,
    memory: vk::DeviceMemory,
    offset: vk::DeviceSize,
    size: vk::DeviceSize,
    flags: vk::MemoryMapFlags,
    data: *mut *mut std::ffi::c_void,
) -> vk::Result {
    let Some(ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkMapMemory\0"),
    ) else {
        gap(device.as_raw(), "missing downstream vkMapMemory");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkMapMemory = std::mem::transmute(proc);

    let result = call(device, memory, offset, size, flags, data);
    emit(
        "vkMapMemory",
        memory.as_raw(),
        json!({"offset":offset,"size":size,"result":result.as_raw(),"gap":"host writes are not observed by mapping alone"}),
    );
    result
}
unsafe extern "system" fn vkUnmapMemory(device: vk::Device, memory: vk::DeviceMemory) -> () {
    let Some(ctx) = device_dispatch(device) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkUnmapMemory\0"),
    ) else {
        gap(device.as_raw(), "missing downstream vkUnmapMemory");
        return;
    };
    let call: vk::PFN_vkUnmapMemory = std::mem::transmute(proc);

    let result = call(device, memory);
    emit(
        "vkUnmapMemory",
        memory.as_raw(),
        json!({"gap":"host memory bytes not snapshotted"}),
    );
    result
}
unsafe extern "system" fn vkCreateShaderModule(
    device: vk::Device,
    info: *const vk::ShaderModuleCreateInfo<'_>,
    allocator: *const vk::AllocationCallbacks<'_>,
    output: *mut vk::ShaderModule,
) -> vk::Result {
    let Some(ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkCreateShaderModule\0"),
    ) else {
        gap(device.as_raw(), "missing downstream vkCreateShaderModule");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkCreateShaderModule = std::mem::transmute(proc);

    let result = call(device, info, allocator, output);
    if result == vk::Result::SUCCESS {
        let i = &*info;
        emit(
            "vkCreateShaderModule",
            (*output).as_raw(),
            json!({"device":device.as_raw(),"spirv":blob(bytes(i.p_code.cast(),i.code_size)),"code_size":i.code_size,"flags":i.flags.as_raw()}),
        );
        pnext_gap((*output).as_raw(), i.p_next);
    }
    result
}
unsafe extern "system" fn vkCreatePipelineLayout(
    device: vk::Device,
    info: *const vk::PipelineLayoutCreateInfo<'_>,
    allocator: *const vk::AllocationCallbacks<'_>,
    output: *mut vk::PipelineLayout,
) -> vk::Result {
    let Some(ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkCreatePipelineLayout\0"),
    ) else {
        gap(device.as_raw(), "missing downstream vkCreatePipelineLayout");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkCreatePipelineLayout = std::mem::transmute(proc);

    let result = call(device, info, allocator, output);
    if result == vk::Result::SUCCESS {
        let i = &*info;
        emit(
            "vkCreatePipelineLayout",
            (*output).as_raw(),
            json!({"device":device.as_raw(),"flags":i.flags.as_raw(),"set_layouts":slice(i.p_set_layouts,i.set_layout_count).iter().map(|x|x.as_raw()).collect::<Vec<_>>(),"push_ranges":slice(i.p_push_constant_ranges,i.push_constant_range_count).iter().map(|x|json!({"stages":x.stage_flags.as_raw(),"offset":x.offset,"size":x.size})).collect::<Vec<_>>()}),
        );
        pnext_gap((*output).as_raw(), i.p_next);
    }
    result
}
unsafe extern "system" fn vkCreateComputePipelines(
    device: vk::Device,
    cache: vk::PipelineCache,
    count: u32,
    infos: *const vk::ComputePipelineCreateInfo<'_>,
    allocator: *const vk::AllocationCallbacks<'_>,
    output: *mut vk::Pipeline,
) -> vk::Result {
    let Some(ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkCreateComputePipelines\0"),
    ) else {
        gap(
            device.as_raw(),
            "missing downstream vkCreateComputePipelines",
        );
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkCreateComputePipelines = std::mem::transmute(proc);

    let result = call(device, cache, count, infos, allocator, output);
    for (i, p) in slice(infos, count).iter().zip(slice(output, count)) {
        if *p != vk::Pipeline::null() {
            let spec = if i.stage.p_specialization_info.is_null() {
                json!(null)
            } else {
                let s = &*i.stage.p_specialization_info;
                json!({"data":blob(bytes(s.p_data,s.data_size)),"entries":slice(s.p_map_entries,s.map_entry_count).iter().map(|e|json!({"constant_id":e.constant_id,"offset":e.offset,"size":e.size})).collect::<Vec<_>>()})
            };
            emit(
                "vkCreateComputePipelines",
                p.as_raw(),
                json!({"device":device.as_raw(),"shader":i.stage.module.as_raw(),"entry":text(i.stage.p_name),"layout":i.layout.as_raw(),"flags":i.flags.as_raw(),"base_pipeline":i.base_pipeline_handle.as_raw(),"base_index":i.base_pipeline_index,"specialization":spec,"result":result.as_raw()}),
            );
            pnext_gap(p.as_raw(), i.p_next);
            pnext_gap(p.as_raw(), i.stage.p_next);
        }
    }
    result
}
unsafe extern "system" fn vkBeginCommandBuffer(
    cmd: vk::CommandBuffer,
    info: *const vk::CommandBufferBeginInfo<'_>,
) -> vk::Result {
    let Some(ctx) = command_dispatch(cmd) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkBeginCommandBuffer\0"),
    ) else {
        gap(cmd.as_raw(), "missing downstream vkBeginCommandBuffer");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkBeginCommandBuffer = std::mem::transmute(proc);

    let result = call(cmd, info);
    if result == vk::Result::SUCCESS {
        reset_capture(cmd);
        begin_generation(cmd);
    }
    let generation = lock().commands.get(&cmd.as_raw()).map(|c| c.generation);
    emit(
        "vkBeginCommandBuffer",
        cmd.as_raw(),
        json!({"flags":(*info).flags.as_raw(),"result":result.as_raw(),"generation":generation}),
    );
    if !(*info).p_inheritance_info.is_null() {
        gap(cmd.as_raw(), "secondary inheritance state not serialized");
    }
    result
}
unsafe extern "system" fn vkEndCommandBuffer(cmd: vk::CommandBuffer) -> vk::Result {
    let Some(ctx) = command_dispatch(cmd) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkEndCommandBuffer\0"),
    ) else {
        gap(cmd.as_raw(), "missing downstream vkEndCommandBuffer");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkEndCommandBuffer = std::mem::transmute(proc);

    let result = call(cmd);
    if result == vk::Result::SUCCESS {
        if let Some(c) = lock().commands.get_mut(&cmd.as_raw()) {
            c.recording = false;
        }
    }
    emit(
        "vkEndCommandBuffer",
        cmd.as_raw(),
        json!({"result":result.as_raw()}),
    );
    result
}
unsafe extern "system" fn vkResetCommandBuffer(
    cmd: vk::CommandBuffer,
    flags: vk::CommandBufferResetFlags,
) -> vk::Result {
    let Some(ctx) = command_dispatch(cmd) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkResetCommandBuffer\0"),
    ) else {
        gap(cmd.as_raw(), "missing downstream vkResetCommandBuffer");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkResetCommandBuffer = std::mem::transmute(proc);

    let result = call(cmd, flags);
    if result == vk::Result::SUCCESS {
        reset_capture(cmd);
        if let Some(c) = lock().commands.get_mut(&cmd.as_raw()) {
            c.recording = false;
            c.events.clear();
            c.secondary.clear();
        }
    }
    emit(
        "vkResetCommandBuffer",
        cmd.as_raw(),
        json!({"result":result.as_raw()}),
    );
    result
}
unsafe extern "system" fn vkResetCommandPool(
    device: vk::Device,
    pool: vk::CommandPool,
    flags: vk::CommandPoolResetFlags,
) -> vk::Result {
    let Some(ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkResetCommandPool\0"),
    ) else {
        gap(device.as_raw(), "missing downstream vkResetCommandPool");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkResetCommandPool = std::mem::transmute(proc);

    let result = call(device, pool, flags);
    if result == vk::Result::SUCCESS {
        for cmd in crate::pool_commands(device, pool) {
            reset_capture(cmd);
            if let Some(c) = lock().commands.get_mut(&cmd.as_raw()) {
                c.recording = false;
                c.events.clear();
                c.secondary.clear();
            }
        }
    }
    emit(
        "vkResetCommandPool",
        pool.as_raw(),
        json!({"result":result.as_raw()}),
    );
    result
}
unsafe extern "system" fn vkCmdBindPipeline(
    cmd: vk::CommandBuffer,
    bind_point: vk::PipelineBindPoint,
    pipeline: vk::Pipeline,
) -> () {
    let Some(ctx) = command_dispatch(cmd) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkCmdBindPipeline\0"),
    ) else {
        gap(cmd.as_raw(), "missing downstream vkCmdBindPipeline");
        return;
    };
    let call: vk::PFN_vkCmdBindPipeline = std::mem::transmute(proc);

    let result = call(cmd, bind_point, pipeline);
    emit(
        "vkCmdBindPipeline",
        cmd.as_raw(),
        json!({"bind_point":bind_point.as_raw(),"pipeline":pipeline.as_raw()}),
    );
    result
}
unsafe extern "system" fn vkCmdPushConstants(
    cmd: vk::CommandBuffer,
    layout: vk::PipelineLayout,
    stages: vk::ShaderStageFlags,
    offset: u32,
    size: u32,
    values: *const std::ffi::c_void,
) -> () {
    let Some(ctx) = command_dispatch(cmd) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkCmdPushConstants\0"),
    ) else {
        gap(cmd.as_raw(), "missing downstream vkCmdPushConstants");
        return;
    };
    let call: vk::PFN_vkCmdPushConstants = std::mem::transmute(proc);

    let result = call(cmd, layout, stages, offset, size, values);
    emit(
        "vkCmdPushConstants",
        cmd.as_raw(),
        json!({"layout":layout.as_raw(),"stages":stages.as_raw(),"offset":offset,"size":size,"bytes":blob(bytes(values,size as usize))}),
    );
    result
}
unsafe extern "system" fn vkCmdDispatch(cmd: vk::CommandBuffer, x: u32, y: u32, z: u32) -> () {
    let Some(ctx) = command_dispatch(cmd) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkCmdDispatch\0"),
    ) else {
        gap(cmd.as_raw(), "missing downstream vkCmdDispatch");
        return;
    };
    let call: vk::PFN_vkCmdDispatch = std::mem::transmute(proc);
    compute::before_dispatch(cmd, [x, y, z]);
    #[cfg(feature = "descriptor-capture")]
    {
        descriptors::before_dispatch(cmd, [x, y, z]);
    }
    let result = call(cmd, x, y, z);
    emit("vkCmdDispatch", cmd.as_raw(), json!({"groups":[x,y,z]}));
    compute::after_dispatch(cmd);
    #[cfg(feature = "descriptor-capture")]
    {
        descriptors::after_dispatch(cmd);
    }
    result
}
unsafe extern "system" fn vkCmdDispatchIndirect(
    cmd: vk::CommandBuffer,
    buffer: vk::Buffer,
    offset: vk::DeviceSize,
) -> () {
    let Some(ctx) = command_dispatch(cmd) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkCmdDispatchIndirect\0"),
    ) else {
        gap(cmd.as_raw(), "missing downstream vkCmdDispatchIndirect");
        return;
    };
    let call: vk::PFN_vkCmdDispatchIndirect = std::mem::transmute(proc);

    let result = call(cmd, buffer, offset);
    emit(
        "vkCmdDispatchIndirect",
        cmd.as_raw(),
        json!({"buffer":buffer.as_raw(),"offset":offset,"gap":"indirect argument bytes require GPU snapshot"}),
    );
    result
}
unsafe extern "system" fn vkCmdDispatchBase(
    cmd: vk::CommandBuffer,
    bx: u32,
    by: u32,
    bz: u32,
    x: u32,
    y: u32,
    z: u32,
) -> () {
    let Some(ctx) = command_dispatch(cmd) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkCmdDispatchBase\0"),
    ) else {
        gap(cmd.as_raw(), "missing downstream vkCmdDispatchBase");
        return;
    };
    let call: vk::PFN_vkCmdDispatchBase = std::mem::transmute(proc);

    let result = call(cmd, bx, by, bz, x, y, z);
    emit(
        "vkCmdDispatchBase",
        cmd.as_raw(),
        json!({"base":[bx,by,bz],"groups":[x,y,z],"gap":"base dispatch snapshots not captured"}),
    );
    result
}
unsafe extern "system" fn vkCmdDispatchBaseKHR(
    cmd: vk::CommandBuffer,
    bx: u32,
    by: u32,
    bz: u32,
    x: u32,
    y: u32,
    z: u32,
) -> () {
    let Some(ctx) = command_dispatch(cmd) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkCmdDispatchBaseKHR\0"),
    ) else {
        gap(cmd.as_raw(), "missing downstream vkCmdDispatchBaseKHR");
        return;
    };
    let call: vk::PFN_vkCmdDispatchBase = std::mem::transmute(proc);

    let result = call(cmd, bx, by, bz, x, y, z);
    emit(
        "vkCmdDispatchBase",
        cmd.as_raw(),
        json!({"base":[bx,by,bz],"groups":[x,y,z],"gap":"base dispatch snapshots not captured"}),
    );
    result
}
unsafe extern "system" fn vkCmdExecuteCommands(
    cmd: vk::CommandBuffer,
    count: u32,
    buffers: *const vk::CommandBuffer,
) -> () {
    let Some(ctx) = command_dispatch(cmd) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkCmdExecuteCommands\0"),
    ) else {
        gap(cmd.as_raw(), "missing downstream vkCmdExecuteCommands");
        return;
    };
    let call: vk::PFN_vkCmdExecuteCommands = std::mem::transmute(proc);

    let result = call(cmd, count, buffers);
    emit(
        "vkCmdExecuteCommands",
        cmd.as_raw(),
        json!({"secondary":execution_refs(slice(buffers,count))}),
    );
    result
}
unsafe extern "system" fn vkCmdCopyBuffer(
    cmd: vk::CommandBuffer,
    src: vk::Buffer,
    dst: vk::Buffer,
    count: u32,
    regions: *const vk::BufferCopy,
) -> () {
    let Some(ctx) = command_dispatch(cmd) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkCmdCopyBuffer\0"),
    ) else {
        gap(cmd.as_raw(), "missing downstream vkCmdCopyBuffer");
        return;
    };
    let call: vk::PFN_vkCmdCopyBuffer = std::mem::transmute(proc);

    let result = call(cmd, src, dst, count, regions);
    emit(
        "vkCmdCopyBuffer",
        cmd.as_raw(),
        json!({"src":src.as_raw(),"dst":dst.as_raw(),"regions":slice(regions,count).iter().map(|r|json!({"src_offset":r.src_offset,"dst_offset":r.dst_offset,"size":r.size})).collect::<Vec<_>>()}),
    );
    result
}
unsafe extern "system" fn vkCmdCopyBuffer2(
    cmd: vk::CommandBuffer,
    info: *const vk::CopyBufferInfo2<'_>,
) -> () {
    let Some(ctx) = command_dispatch(cmd) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkCmdCopyBuffer2\0"),
    ) else {
        gap(cmd.as_raw(), "missing downstream vkCmdCopyBuffer2");
        return;
    };
    let call: vk::PFN_vkCmdCopyBuffer2 = std::mem::transmute(proc);

    let result = call(cmd, info);
    let i = &*info;
    emit(
        "vkCmdCopyBuffer2",
        cmd.as_raw(),
        json!({"src":i.src_buffer.as_raw(),"dst":i.dst_buffer.as_raw(),"regions":slice(i.p_regions,i.region_count).iter().map(|r|json!({"src_offset":r.src_offset,"dst_offset":r.dst_offset,"size":r.size})).collect::<Vec<_>>()}),
    );
    result
}
unsafe extern "system" fn vkCmdCopyBuffer2KHR(
    cmd: vk::CommandBuffer,
    info: *const vk::CopyBufferInfo2<'_>,
) -> () {
    let Some(ctx) = command_dispatch(cmd) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkCmdCopyBuffer2KHR\0"),
    ) else {
        gap(cmd.as_raw(), "missing downstream vkCmdCopyBuffer2KHR");
        return;
    };
    let call: vk::PFN_vkCmdCopyBuffer2 = std::mem::transmute(proc);

    let result = call(cmd, info);
    let i = &*info;
    emit(
        "vkCmdCopyBuffer2",
        cmd.as_raw(),
        json!({"src":i.src_buffer.as_raw(),"dst":i.dst_buffer.as_raw(),"regions":slice(i.p_regions,i.region_count).iter().map(|r|json!({"src_offset":r.src_offset,"dst_offset":r.dst_offset,"size":r.size})).collect::<Vec<_>>()}),
    );
    result
}
unsafe extern "system" fn vkCmdFillBuffer(
    cmd: vk::CommandBuffer,
    dst: vk::Buffer,
    offset: vk::DeviceSize,
    size: vk::DeviceSize,
    data: u32,
) -> () {
    let Some(ctx) = command_dispatch(cmd) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkCmdFillBuffer\0"),
    ) else {
        gap(cmd.as_raw(), "missing downstream vkCmdFillBuffer");
        return;
    };
    let call: vk::PFN_vkCmdFillBuffer = std::mem::transmute(proc);

    let result = call(cmd, dst, offset, size, data);
    emit(
        "vkCmdFillBuffer",
        cmd.as_raw(),
        json!({"dst":dst.as_raw(),"offset":offset,"size":size,"data":data}),
    );
    result
}
unsafe extern "system" fn vkCmdUpdateBuffer(
    cmd: vk::CommandBuffer,
    dst: vk::Buffer,
    offset: vk::DeviceSize,
    size: vk::DeviceSize,
    data: *const std::ffi::c_void,
) -> () {
    let Some(ctx) = command_dispatch(cmd) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkCmdUpdateBuffer\0"),
    ) else {
        gap(cmd.as_raw(), "missing downstream vkCmdUpdateBuffer");
        return;
    };
    let call: vk::PFN_vkCmdUpdateBuffer = std::mem::transmute(proc);

    let result = call(cmd, dst, offset, size, data);
    emit(
        "vkCmdUpdateBuffer",
        cmd.as_raw(),
        json!({"dst":dst.as_raw(),"offset":offset,"size":size,"bytes":blob(bytes(data,size as usize))}),
    );
    result
}
unsafe extern "system" fn vkCmdPipelineBarrier(
    cmd: vk::CommandBuffer,
    src_stage: vk::PipelineStageFlags,
    dst_stage: vk::PipelineStageFlags,
    flags: vk::DependencyFlags,
    memory_count: u32,
    memory_barriers: *const vk::MemoryBarrier<'_>,
    buffer_count: u32,
    buffer_barriers: *const vk::BufferMemoryBarrier<'_>,
    image_count: u32,
    image_barriers: *const vk::ImageMemoryBarrier<'_>,
) -> () {
    let Some(ctx) = command_dispatch(cmd) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkCmdPipelineBarrier\0"),
    ) else {
        gap(cmd.as_raw(), "missing downstream vkCmdPipelineBarrier");
        return;
    };
    let call: vk::PFN_vkCmdPipelineBarrier = std::mem::transmute(proc);
    for b in slice(image_barriers, image_count) {
        if b.new_layout == vk::ImageLayout::PRESENT_SRC_KHR {
            present::before_present_transition(cmd, b.image, b.old_layout);
        }
    }
    let result = call(
        cmd,
        src_stage,
        dst_stage,
        flags,
        memory_count,
        memory_barriers,
        buffer_count,
        buffer_barriers,
        image_count,
        image_barriers,
    );
    let buffers=slice(buffer_barriers,buffer_count).iter().map(|b|json!({"src_access":b.src_access_mask.as_raw(),"dst_access":b.dst_access_mask.as_raw(),"src_queue":b.src_queue_family_index,"dst_queue":b.dst_queue_family_index,"buffer":b.buffer.as_raw(),"offset":b.offset,"size":b.size})).collect::<Vec<_>>();
    let images=slice(image_barriers,image_count).iter().map(|b|json!({"image":b.image.as_raw(),"old_layout":b.old_layout.as_raw(),"new_layout":b.new_layout.as_raw(),"src_access":b.src_access_mask.as_raw(),"dst_access":b.dst_access_mask.as_raw(),"src_queue":b.src_queue_family_index,"dst_queue":b.dst_queue_family_index,"range":{"aspect":b.subresource_range.aspect_mask.as_raw(),"base_mip":b.subresource_range.base_mip_level,"mip_count":b.subresource_range.level_count,"base_layer":b.subresource_range.base_array_layer,"layer_count":b.subresource_range.layer_count}})).collect::<Vec<_>>();
    emit(
        "vkCmdPipelineBarrier",
        cmd.as_raw(),
        json!({"src_stage":src_stage.as_raw(),"dst_stage":dst_stage.as_raw(),"dependency_flags":flags.as_raw(),"memory":slice(memory_barriers,memory_count).iter().map(|b|json!({"src_access":b.src_access_mask.as_raw(),"dst_access":b.dst_access_mask.as_raw()})).collect::<Vec<_>>(),"buffers":buffers,"images":images}),
    );
    result
}
unsafe extern "system" fn vkCmdPipelineBarrier2(
    cmd: vk::CommandBuffer,
    info: *const vk::DependencyInfo<'_>,
) -> () {
    let Some(ctx) = command_dispatch(cmd) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkCmdPipelineBarrier2\0"),
    ) else {
        gap(cmd.as_raw(), "missing downstream vkCmdPipelineBarrier2");
        return;
    };
    let call: vk::PFN_vkCmdPipelineBarrier2 = std::mem::transmute(proc);
    for b in slice(
        (*info).p_image_memory_barriers,
        (*info).image_memory_barrier_count,
    ) {
        if b.new_layout == vk::ImageLayout::PRESENT_SRC_KHR {
            present::before_present_transition(cmd, b.image, b.old_layout);
        }
    }
    let result = call(cmd, info);
    emit("vkCmdPipelineBarrier2", cmd.as_raw(), dependency(&*info));
    result
}
unsafe extern "system" fn vkCmdPipelineBarrier2KHR(
    cmd: vk::CommandBuffer,
    info: *const vk::DependencyInfo<'_>,
) -> () {
    let Some(ctx) = command_dispatch(cmd) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkCmdPipelineBarrier2KHR\0"),
    ) else {
        gap(cmd.as_raw(), "missing downstream vkCmdPipelineBarrier2KHR");
        return;
    };
    let call: vk::PFN_vkCmdPipelineBarrier2 = std::mem::transmute(proc);
    for b in slice(
        (*info).p_image_memory_barriers,
        (*info).image_memory_barrier_count,
    ) {
        if b.new_layout == vk::ImageLayout::PRESENT_SRC_KHR {
            present::before_present_transition(cmd, b.image, b.old_layout);
        }
    }
    let result = call(cmd, info);
    emit("vkCmdPipelineBarrier2", cmd.as_raw(), dependency(&*info));
    result
}
unsafe extern "system" fn vkQueueSubmit(
    queue: vk::Queue,
    count: u32,
    infos: *const vk::SubmitInfo<'_>,
    fence: vk::Fence,
) -> vk::Result {
    let Some(ctx) = queue_dispatch(queue) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkQueueSubmit\0"),
    ) else {
        gap(queue.as_raw(), "missing downstream vkQueueSubmit");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkQueueSubmit = std::mem::transmute(proc);

    let pending_commands = slice(infos, count)
        .iter()
        .flat_map(|i| submit_commands(i))
        .collect::<Vec<_>>();
    let pending_commands = expanded_commands(&pending_commands);
    crate::completion::before_submit(queue, &pending_commands);
    for i in slice(infos, count) {
        submit_extensions(queue.as_raw(), i.p_next);
    }
    let result = call(queue, count, infos, fence);
    let all_commands = slice(infos, count)
        .iter()
        .flat_map(|i| {
            slice(i.p_command_buffers, i.command_buffer_count)
                .iter()
                .copied()
        })
        .collect::<Vec<_>>();
    let batches=slice(infos,count).iter().map(|i|{ let timeline=timeline_submit(i.p_next);json!({"commands":execution_refs(slice(i.p_command_buffers,i.command_buffer_count)),"wait":slice(i.p_wait_semaphores,i.wait_semaphore_count).iter().enumerate().map(|(n,s)|json!({"semaphore":s.as_raw(),"stage_mask":*slice(i.p_wait_dst_stage_mask,i.wait_semaphore_count).get(n).map(|s|s.as_raw()).as_ref().unwrap_or(&0),"value":timeline.and_then(|t|slice(t.p_wait_semaphore_values,t.wait_semaphore_value_count).get(n).copied()).unwrap_or(0)})).collect::<Vec<_>>(),"signal":slice(i.p_signal_semaphores,i.signal_semaphore_count).iter().enumerate().map(|(n,s)|json!({"semaphore":s.as_raw(),"value":timeline.and_then(|t|slice(t.p_signal_semaphore_values,t.signal_semaphore_value_count).get(n).copied()).unwrap_or(0)})).collect::<Vec<_>>()})}).collect::<Vec<_>>();
    emit(
        "vkQueueSubmit",
        queue.as_raw(),
        json!({"device":ctx.table.handle().as_raw(),"result":result.as_raw(),"fence":fence.as_raw(),"batches":batches,"executed":result==vk::Result::SUCCESS,"completion":"not implied by submit success"}),
    );
    if result == vk::Result::SUCCESS {
        let all_commands = expanded_commands(&all_commands);
        compute::submitted(queue, &all_commands);
        present::submitted(queue, &all_commands);
        #[cfg(feature = "descriptor-capture")]
        {
            descriptors::submitted(queue, &all_commands);
        }
        graphics::submitted(queue, &all_commands);
        crate::completion::submitted(queue, &all_commands);
    } else {
        crate::completion::submission_failed(queue, &pending_commands);
    }
    result
}
unsafe extern "system" fn vkQueueSubmit2(
    queue: vk::Queue,
    count: u32,
    infos: *const vk::SubmitInfo2<'_>,
    fence: vk::Fence,
) -> vk::Result {
    let Some(ctx) = queue_dispatch(queue) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkQueueSubmit2\0"),
    ) else {
        gap(queue.as_raw(), "missing downstream vkQueueSubmit2");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkQueueSubmit2 = std::mem::transmute(proc);

    let pending_commands = slice(infos, count)
        .iter()
        .flat_map(|i| submit_commands(i))
        .collect::<Vec<_>>();
    let pending_commands = expanded_commands(&pending_commands);
    crate::completion::before_submit(queue, &pending_commands);
    for i in slice(infos, count) {
        pnext_gap(queue.as_raw(), i.p_next);
        if !i.flags.is_empty() {
            gap(queue.as_raw(), "submit2 flags not supported by replay");
        }
        for c in slice(i.p_command_buffer_infos, i.command_buffer_info_count) {
            pnext_gap(queue.as_raw(), c.p_next);
            if c.device_mask != 0 && c.device_mask != 1 {
                gap(queue.as_raw(), "device group submission not supported");
            }
        }
        for sem in slice(i.p_wait_semaphore_infos, i.wait_semaphore_info_count)
            .iter()
            .chain(slice(
                i.p_signal_semaphore_infos,
                i.signal_semaphore_info_count,
            ))
        {
            pnext_gap(queue.as_raw(), sem.p_next);
            if sem.device_index != 0 {
                gap(queue.as_raw(), "device group semaphore not supported");
            }
        }
    }
    let result = call(queue, count, infos, fence);
    let all_commands = slice(infos, count)
        .iter()
        .flat_map(|i| {
            slice(i.p_command_buffer_infos, i.command_buffer_info_count)
                .iter()
                .map(|c| c.command_buffer)
        })
        .collect::<Vec<_>>();
    let batches=slice(infos,count).iter().map(|i|json!({"flags":i.flags.as_raw(),"commands":execution_refs(&slice(i.p_command_buffer_infos,i.command_buffer_info_count).iter().map(|c|c.command_buffer).collect::<Vec<_>>()),"wait":slice(i.p_wait_semaphore_infos,i.wait_semaphore_info_count).iter().map(|s|json!({"semaphore":s.semaphore.as_raw(),"stage_mask":s.stage_mask.as_raw(),"value":s.value,"device_index":s.device_index})).collect::<Vec<_>>(),"signal":slice(i.p_signal_semaphore_infos,i.signal_semaphore_info_count).iter().map(|s|json!({"semaphore":s.semaphore.as_raw(),"stage_mask":s.stage_mask.as_raw(),"value":s.value,"device_index":s.device_index})).collect::<Vec<_>>()})).collect::<Vec<_>>();
    emit(
        "vkQueueSubmit2",
        queue.as_raw(),
        json!({"device":ctx.table.handle().as_raw(),"result":result.as_raw(),"fence":fence.as_raw(),"batches":batches,"executed":result==vk::Result::SUCCESS,"completion":"not implied by submit success"}),
    );
    if result == vk::Result::SUCCESS {
        let all_commands = expanded_commands(&all_commands);
        compute::submitted(queue, &all_commands);
        present::submitted(queue, &all_commands);
        #[cfg(feature = "descriptor-capture")]
        {
            descriptors::submitted(queue, &all_commands);
        }
        graphics::submitted(queue, &all_commands);
        crate::completion::submitted(queue, &all_commands);
    } else {
        crate::completion::submission_failed(queue, &pending_commands);
    }
    result
}
unsafe extern "system" fn vkQueueSubmit2KHR(
    queue: vk::Queue,
    count: u32,
    infos: *const vk::SubmitInfo2<'_>,
    fence: vk::Fence,
) -> vk::Result {
    let Some(ctx) = queue_dispatch(queue) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkQueueSubmit2KHR\0"),
    ) else {
        gap(queue.as_raw(), "missing downstream vkQueueSubmit2KHR");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkQueueSubmit2 = std::mem::transmute(proc);

    let pending_commands = slice(infos, count)
        .iter()
        .flat_map(|i| submit_commands(i))
        .collect::<Vec<_>>();
    let pending_commands = expanded_commands(&pending_commands);
    crate::completion::before_submit(queue, &pending_commands);
    for i in slice(infos, count) {
        pnext_gap(queue.as_raw(), i.p_next);
        if !i.flags.is_empty() {
            gap(queue.as_raw(), "submit2 flags not supported by replay");
        }
        for c in slice(i.p_command_buffer_infos, i.command_buffer_info_count) {
            pnext_gap(queue.as_raw(), c.p_next);
            if c.device_mask != 0 && c.device_mask != 1 {
                gap(queue.as_raw(), "device group submission not supported");
            }
        }
        for sem in slice(i.p_wait_semaphore_infos, i.wait_semaphore_info_count)
            .iter()
            .chain(slice(
                i.p_signal_semaphore_infos,
                i.signal_semaphore_info_count,
            ))
        {
            pnext_gap(queue.as_raw(), sem.p_next);
            if sem.device_index != 0 {
                gap(queue.as_raw(), "device group semaphore not supported");
            }
        }
    }
    let result = call(queue, count, infos, fence);
    let all_commands = slice(infos, count)
        .iter()
        .flat_map(|i| {
            slice(i.p_command_buffer_infos, i.command_buffer_info_count)
                .iter()
                .map(|c| c.command_buffer)
        })
        .collect::<Vec<_>>();
    let batches=slice(infos,count).iter().map(|i|json!({"flags":i.flags.as_raw(),"commands":execution_refs(&slice(i.p_command_buffer_infos,i.command_buffer_info_count).iter().map(|c|c.command_buffer).collect::<Vec<_>>()),"wait":slice(i.p_wait_semaphore_infos,i.wait_semaphore_info_count).iter().map(|s|json!({"semaphore":s.semaphore.as_raw(),"stage_mask":s.stage_mask.as_raw(),"value":s.value,"device_index":s.device_index})).collect::<Vec<_>>(),"signal":slice(i.p_signal_semaphore_infos,i.signal_semaphore_info_count).iter().map(|s|json!({"semaphore":s.semaphore.as_raw(),"stage_mask":s.stage_mask.as_raw(),"value":s.value,"device_index":s.device_index})).collect::<Vec<_>>()})).collect::<Vec<_>>();
    emit(
        "vkQueueSubmit2",
        queue.as_raw(),
        json!({"device":ctx.table.handle().as_raw(),"result":result.as_raw(),"fence":fence.as_raw(),"batches":batches,"executed":result==vk::Result::SUCCESS,"completion":"not implied by submit success"}),
    );
    if result == vk::Result::SUCCESS {
        let all_commands = expanded_commands(&all_commands);
        compute::submitted(queue, &all_commands);
        present::submitted(queue, &all_commands);
        #[cfg(feature = "descriptor-capture")]
        {
            descriptors::submitted(queue, &all_commands);
        }
        graphics::submitted(queue, &all_commands);
        crate::completion::submitted(queue, &all_commands);
    } else {
        crate::completion::submission_failed(queue, &pending_commands);
    }
    result
}
unsafe extern "system" fn vkQueueBindSparse(
    queue: vk::Queue,
    count: u32,
    infos: *const vk::BindSparseInfo<'_>,
    fence: vk::Fence,
) -> vk::Result {
    let Some(ctx) = queue_dispatch(queue) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkQueueBindSparse\0"),
    ) else {
        gap(queue.as_raw(), "missing downstream vkQueueBindSparse");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkQueueBindSparse = std::mem::transmute(proc);

    let result = call(queue, count, infos, fence);
    emit(
        "vkQueueBindSparse",
        queue.as_raw(),
        json!({"device":ctx.table.handle().as_raw(),"result":result.as_raw(),"fence":fence.as_raw(),"batches":slice(infos,count).iter().map(|i|json!({"timeline":timeline_submit(i.p_next).map(|t|json!({"wait_values":slice(t.p_wait_semaphore_values,t.wait_semaphore_value_count),"signal_values":slice(t.p_signal_semaphore_values,t.signal_semaphore_value_count)})),"wait":slice(i.p_wait_semaphores,i.wait_semaphore_count).iter().map(|s|s.as_raw()).collect::<Vec<_>>(),"signal":slice(i.p_signal_semaphores,i.signal_semaphore_count).iter().map(|s|s.as_raw()).collect::<Vec<_>>(),"buffers":slice(i.p_buffer_binds,i.buffer_bind_count).iter().map(|b|json!({"buffer":b.buffer.as_raw(),"binds":slice(b.p_binds,b.bind_count).iter().map(|x|json!({"offset":x.resource_offset,"size":x.size,"memory":x.memory.as_raw(),"memory_offset":x.memory_offset,"flags":x.flags.as_raw()})).collect::<Vec<_>>()})).collect::<Vec<_>>(),"opaque_images":slice(i.p_image_opaque_binds,i.image_opaque_bind_count).iter().map(|b|json!({"image":b.image.as_raw(),"binds":slice(b.p_binds,b.bind_count).iter().map(|x|json!({"offset":x.resource_offset,"size":x.size,"memory":x.memory.as_raw(),"memory_offset":x.memory_offset,"flags":x.flags.as_raw()})).collect::<Vec<_>>()})).collect::<Vec<_>>(),"images":slice(i.p_image_binds,i.image_bind_count).iter().map(|b|json!({"image":b.image.as_raw(),"binds":slice(b.p_binds,b.bind_count).iter().map(|x|json!({"aspect":x.subresource.aspect_mask.as_raw(),"mip":x.subresource.mip_level,"layer":x.subresource.array_layer,"offset":[x.offset.x,x.offset.y,x.offset.z],"extent":[x.extent.width,x.extent.height,x.extent.depth],"memory":x.memory.as_raw(),"memory_offset":x.memory_offset,"flags":x.flags.as_raw()})).collect::<Vec<_>>()})).collect::<Vec<_>>()})).collect::<Vec<_>>()}),
    );
    for i in slice(infos, count) {
        submit_extensions(queue.as_raw(), i.p_next);
    }
    result
}
unsafe extern "system" fn vkQueuePresentKHR(
    queue: vk::Queue,
    info: *const vk::PresentInfoKHR<'_>,
) -> vk::Result {
    let Some(ctx) = queue_dispatch(queue) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkQueuePresentKHR\0"),
    ) else {
        gap(queue.as_raw(), "missing downstream vkQueuePresentKHR");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkQueuePresentKHR = std::mem::transmute(proc);

    let result = call(queue, info);
    let i = &*info;
    emit(
        "vkQueuePresentKHR",
        queue.as_raw(),
        json!({"result":result.as_raw(),"swapchains":slice(i.p_swapchains,i.swapchain_count).iter().map(|x|x.as_raw()).collect::<Vec<_>>(),"image_indices":slice(i.p_image_indices,i.swapchain_count),"wait_semaphores":slice(i.p_wait_semaphores,i.wait_semaphore_count).iter().map(|x|x.as_raw()).collect::<Vec<_>>(),"results":slice(i.p_results,i.swapchain_count).iter().map(|x|x.as_raw()).collect::<Vec<_>>()}),
    );
    present::presented(queue, i, result);
    pnext_gap(queue.as_raw(), i.p_next);
    result
}
unsafe extern "system" fn vkQueueWaitIdle(queue: vk::Queue) -> vk::Result {
    let Some(ctx) = queue_dispatch(queue) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkQueueWaitIdle\0"),
    ) else {
        gap(queue.as_raw(), "missing downstream vkQueueWaitIdle");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkQueueWaitIdle = std::mem::transmute(proc);

    let result = call(queue);
    crate::completion::poll(ctx.table.handle());
    emit(
        "vkQueueWaitIdle",
        queue.as_raw(),
        json!({"result":result.as_raw()}),
    );
    result
}
unsafe extern "system" fn vkDeviceWaitIdle(device: vk::Device) -> vk::Result {
    let Some(ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkDeviceWaitIdle\0"),
    ) else {
        gap(device.as_raw(), "missing downstream vkDeviceWaitIdle");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkDeviceWaitIdle = std::mem::transmute(proc);

    let result = call(device);
    crate::completion::poll(device);
    emit(
        "vkDeviceWaitIdle",
        device.as_raw(),
        json!({"result":result.as_raw()}),
    );
    result
}
unsafe extern "system" fn vkCreateDescriptorSetLayout(
    device: vk::Device,
    info: *const vk::DescriptorSetLayoutCreateInfo<'_>,
    allocator: *const vk::AllocationCallbacks<'_>,
    output: *mut vk::DescriptorSetLayout,
) -> vk::Result {
    let Some(ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkCreateDescriptorSetLayout\0"),
    ) else {
        gap(
            device.as_raw(),
            "missing downstream vkCreateDescriptorSetLayout",
        );
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkCreateDescriptorSetLayout = std::mem::transmute(proc);

    let result = call(device, info, allocator, output);
    if result == vk::Result::SUCCESS {
        let i = &*info;
        emit(
            "vkCreateDescriptorSetLayout",
            (*output).as_raw(),
            json!({"device":device.as_raw(),"flags":i.flags.as_raw(),"bindings":slice(i.p_bindings,i.binding_count).iter().map(|b|json!({"binding":b.binding,"type":b.descriptor_type.as_raw(),"count":b.descriptor_count,"stages":b.stage_flags.as_raw(),"immutable_samplers":slice(b.p_immutable_samplers,b.descriptor_count).iter().map(|s|s.as_raw()).collect::<Vec<_>>()})).collect::<Vec<_>>()}),
        );
        pnext_gap((*output).as_raw(), i.p_next);
    }
    result
}
unsafe extern "system" fn vkCreateDescriptorPool(
    device: vk::Device,
    info: *const vk::DescriptorPoolCreateInfo<'_>,
    allocator: *const vk::AllocationCallbacks<'_>,
    output: *mut vk::DescriptorPool,
) -> vk::Result {
    let Some(ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkCreateDescriptorPool\0"),
    ) else {
        gap(device.as_raw(), "missing downstream vkCreateDescriptorPool");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkCreateDescriptorPool = std::mem::transmute(proc);

    let result = call(device, info, allocator, output);
    if result == vk::Result::SUCCESS {
        let i = &*info;
        emit(
            "vkCreateDescriptorPool",
            (*output).as_raw(),
            json!({"device":device.as_raw(),"flags":i.flags.as_raw(),"max_sets":i.max_sets,"sizes":slice(i.p_pool_sizes,i.pool_size_count).iter().map(|p|json!({"type":p.ty.as_raw(),"count":p.descriptor_count})).collect::<Vec<_>>()}),
        );
        pnext_gap((*output).as_raw(), i.p_next);
    }
    result
}
unsafe extern "system" fn vkAllocateDescriptorSets(
    device: vk::Device,
    info: *const vk::DescriptorSetAllocateInfo<'_>,
    output: *mut vk::DescriptorSet,
) -> vk::Result {
    let Some(ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkAllocateDescriptorSets\0"),
    ) else {
        gap(
            device.as_raw(),
            "missing downstream vkAllocateDescriptorSets",
        );
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkAllocateDescriptorSets = std::mem::transmute(proc);

    let result = call(device, info, output);
    if result == vk::Result::SUCCESS {
        let i = &*info;
        for (set, layout) in slice(output, i.descriptor_set_count)
            .iter()
            .zip(slice(i.p_set_layouts, i.descriptor_set_count))
        {
            emit(
                "vkAllocateDescriptorSets",
                set.as_raw(),
                json!({"device":device.as_raw(),"pool":i.descriptor_pool.as_raw(),"layout":layout.as_raw()}),
            );
        }
        pnext_gap(device.as_raw(), i.p_next);
    }
    result
}
unsafe extern "system" fn vkFreeDescriptorSets(
    device: vk::Device,
    pool: vk::DescriptorPool,
    count: u32,
    sets: *const vk::DescriptorSet,
) -> vk::Result {
    let Some(ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkFreeDescriptorSets\0"),
    ) else {
        gap(device.as_raw(), "missing downstream vkFreeDescriptorSets");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkFreeDescriptorSets = std::mem::transmute(proc);

    let result = call(device, pool, count, sets);
    emit(
        "vkFreeDescriptorSets",
        pool.as_raw(),
        json!({"sets":slice(sets,count).iter().map(|s|s.as_raw()).collect::<Vec<_>>(),"result":result.as_raw()}),
    );
    result
}
unsafe extern "system" fn vkResetDescriptorPool(
    device: vk::Device,
    pool: vk::DescriptorPool,
    flags: vk::DescriptorPoolResetFlags,
) -> vk::Result {
    let Some(ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkResetDescriptorPool\0"),
    ) else {
        gap(device.as_raw(), "missing downstream vkResetDescriptorPool");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkResetDescriptorPool = std::mem::transmute(proc);

    let result = call(device, pool, flags);
    emit(
        "vkResetDescriptorPool",
        pool.as_raw(),
        json!({"result":result.as_raw()}),
    );
    result
}
unsafe extern "system" fn vkUpdateDescriptorSets(
    device: vk::Device,
    write_count: u32,
    writes: *const vk::WriteDescriptorSet<'_>,
    copy_count: u32,
    copies: *const vk::CopyDescriptorSet<'_>,
) -> () {
    let Some(ctx) = device_dispatch(device) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkUpdateDescriptorSets\0"),
    ) else {
        gap(device.as_raw(), "missing downstream vkUpdateDescriptorSets");
        return;
    };
    let call: vk::PFN_vkUpdateDescriptorSets = std::mem::transmute(proc);

    let result = call(device, write_count, writes, copy_count, copies);
    emit(
        "vkUpdateDescriptorSets",
        device.as_raw(),
        json!({"writes":slice(writes,write_count).iter().map(|w|descriptor_write(w)).collect::<Vec<_>>(),"copies":slice(copies,copy_count).iter().map(|c|json!({"src_set":c.src_set.as_raw(),"src_binding":c.src_binding,"src_element":c.src_array_element,"dst_set":c.dst_set.as_raw(),"dst_binding":c.dst_binding,"dst_element":c.dst_array_element,"count":c.descriptor_count})).collect::<Vec<_>>()}),
    );
    result
}
unsafe extern "system" fn vkCmdBindDescriptorSets(
    cmd: vk::CommandBuffer,
    bind_point: vk::PipelineBindPoint,
    layout: vk::PipelineLayout,
    first_set: u32,
    count: u32,
    sets: *const vk::DescriptorSet,
    offset_count: u32,
    offsets: *const u32,
) -> () {
    let Some(ctx) = command_dispatch(cmd) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkCmdBindDescriptorSets\0"),
    ) else {
        gap(cmd.as_raw(), "missing downstream vkCmdBindDescriptorSets");
        return;
    };
    let call: vk::PFN_vkCmdBindDescriptorSets = std::mem::transmute(proc);

    let result = call(
        cmd,
        bind_point,
        layout,
        first_set,
        count,
        sets,
        offset_count,
        offsets,
    );
    emit(
        "vkCmdBindDescriptorSets",
        cmd.as_raw(),
        json!({"bind_point":bind_point.as_raw(),"layout":layout.as_raw(),"first_set":first_set,"sets":slice(sets,count).iter().map(|s|s.as_raw()).collect::<Vec<_>>(),"dynamic_offsets":slice(offsets,offset_count)}),
    );
    result
}
unsafe extern "system" fn vkCmdPushDescriptorSetKHR(
    cmd: vk::CommandBuffer,
    bind_point: vk::PipelineBindPoint,
    layout: vk::PipelineLayout,
    set: u32,
    count: u32,
    writes: *const vk::WriteDescriptorSet<'_>,
) -> () {
    let Some(ctx) = command_dispatch(cmd) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkCmdPushDescriptorSetKHR\0"),
    ) else {
        gap(cmd.as_raw(), "missing downstream vkCmdPushDescriptorSetKHR");
        return;
    };
    let call: vk::PFN_vkCmdPushDescriptorSetKHR = std::mem::transmute(proc);

    let result = call(cmd, bind_point, layout, set, count, writes);
    emit(
        "vkCmdPushDescriptorSetKHR",
        cmd.as_raw(),
        json!({"bind_point":bind_point.as_raw(),"layout":layout.as_raw(),"set":set,"writes":slice(writes,count).iter().map(|w|descriptor_write(w)).collect::<Vec<_>>()}),
    );
    result
}
unsafe extern "system" fn vkGetDescriptorEXT(
    device: vk::Device,
    info: *const vk::DescriptorGetInfoEXT<'_>,
    size: usize,
    output: *mut std::ffi::c_void,
) -> () {
    let Some(ctx) = device_dispatch(device) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkGetDescriptorEXT\0"),
    ) else {
        gap(device.as_raw(), "missing downstream vkGetDescriptorEXT");
        return;
    };
    let call: vk::PFN_vkGetDescriptorEXT = std::mem::transmute(proc);

    let result = call(device, info, size, output);
    emit(
        "vkGetDescriptorEXT",
        device.as_raw(),
        json!({"type":(*info).ty.as_raw(),"size":size,"bytes":blob(bytes(output,size)),"source":descriptor_get(&*info)}),
    );
    pnext_gap(device.as_raw(), (*info).p_next);
    result
}
unsafe extern "system" fn vkGetDescriptorSetLayoutSizeEXT(
    device: vk::Device,
    layout: vk::DescriptorSetLayout,
    size: *mut vk::DeviceSize,
) -> () {
    let Some(ctx) = device_dispatch(device) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkGetDescriptorSetLayoutSizeEXT\0"),
    ) else {
        gap(
            device.as_raw(),
            "missing downstream vkGetDescriptorSetLayoutSizeEXT",
        );
        return;
    };
    let call: vk::PFN_vkGetDescriptorSetLayoutSizeEXT = std::mem::transmute(proc);

    let result = call(device, layout, size);
    emit(
        "vkGetDescriptorSetLayoutSizeEXT",
        layout.as_raw(),
        json!({"size":*size}),
    );
    result
}
unsafe extern "system" fn vkGetDescriptorSetLayoutBindingOffsetEXT(
    device: vk::Device,
    layout: vk::DescriptorSetLayout,
    binding: u32,
    offset: *mut vk::DeviceSize,
) -> () {
    let Some(ctx) = device_dispatch(device) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkGetDescriptorSetLayoutBindingOffsetEXT\0"),
    ) else {
        gap(
            device.as_raw(),
            "missing downstream vkGetDescriptorSetLayoutBindingOffsetEXT",
        );
        return;
    };
    let call: vk::PFN_vkGetDescriptorSetLayoutBindingOffsetEXT = std::mem::transmute(proc);

    let result = call(device, layout, binding, offset);
    emit(
        "vkGetDescriptorSetLayoutBindingOffsetEXT",
        layout.as_raw(),
        json!({"binding":binding,"offset":*offset}),
    );
    result
}
unsafe extern "system" fn vkCmdBindDescriptorBuffersEXT(
    cmd: vk::CommandBuffer,
    count: u32,
    infos: *const vk::DescriptorBufferBindingInfoEXT<'_>,
) -> () {
    let Some(ctx) = command_dispatch(cmd) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkCmdBindDescriptorBuffersEXT\0"),
    ) else {
        gap(
            cmd.as_raw(),
            "missing downstream vkCmdBindDescriptorBuffersEXT",
        );
        return;
    };
    let call: vk::PFN_vkCmdBindDescriptorBuffersEXT = std::mem::transmute(proc);

    let result = call(cmd, count, infos);
    emit(
        "vkCmdBindDescriptorBuffersEXT",
        cmd.as_raw(),
        json!({"buffers":slice(infos,count).iter().map(|i|json!({"address":i.address,"usage":i.usage.as_raw()})).collect::<Vec<_>>(),"gap":"GPU-written descriptor contents require execution-time snapshot"}),
    );
    result
}
unsafe extern "system" fn vkCmdSetDescriptorBufferOffsetsEXT(
    cmd: vk::CommandBuffer,
    bind_point: vk::PipelineBindPoint,
    layout: vk::PipelineLayout,
    first_set: u32,
    count: u32,
    indices: *const u32,
    offsets: *const vk::DeviceSize,
) -> () {
    let Some(ctx) = command_dispatch(cmd) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkCmdSetDescriptorBufferOffsetsEXT\0"),
    ) else {
        gap(
            cmd.as_raw(),
            "missing downstream vkCmdSetDescriptorBufferOffsetsEXT",
        );
        return;
    };
    let call: vk::PFN_vkCmdSetDescriptorBufferOffsetsEXT = std::mem::transmute(proc);

    let result = call(cmd, bind_point, layout, first_set, count, indices, offsets);
    emit(
        "vkCmdSetDescriptorBufferOffsetsEXT",
        cmd.as_raw(),
        json!({"bind_point":bind_point.as_raw(),"layout":layout.as_raw(),"first_set":first_set,"buffer_indices":slice(indices,count),"offsets":slice(offsets,count)}),
    );
    result
}
unsafe extern "system" fn vkCmdBindDescriptorBufferEmbeddedSamplersEXT(
    cmd: vk::CommandBuffer,
    bind_point: vk::PipelineBindPoint,
    layout: vk::PipelineLayout,
    set: u32,
) -> () {
    let Some(ctx) = command_dispatch(cmd) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkCmdBindDescriptorBufferEmbeddedSamplersEXT\0"),
    ) else {
        gap(
            cmd.as_raw(),
            "missing downstream vkCmdBindDescriptorBufferEmbeddedSamplersEXT",
        );
        return;
    };
    let call: vk::PFN_vkCmdBindDescriptorBufferEmbeddedSamplersEXT = std::mem::transmute(proc);

    let result = call(cmd, bind_point, layout, set);
    emit(
        "vkCmdBindDescriptorBufferEmbeddedSamplersEXT",
        cmd.as_raw(),
        json!({"bind_point":bind_point.as_raw(),"layout":layout.as_raw(),"set":set}),
    );
    result
}
unsafe extern "system" fn vkCreateSampler(
    device: vk::Device,
    info: *const vk::SamplerCreateInfo<'_>,
    allocator: *const vk::AllocationCallbacks<'_>,
    output: *mut vk::Sampler,
) -> vk::Result {
    let Some(ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkCreateSampler\0"),
    ) else {
        gap(device.as_raw(), "missing downstream vkCreateSampler");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkCreateSampler = std::mem::transmute(proc);

    let result = call(device, info, allocator, output);
    if result == vk::Result::SUCCESS {
        let i = &*info;
        emit(
            "vkCreateSampler",
            (*output).as_raw(),
            json!({"device":device.as_raw(),"flags":i.flags.as_raw(),"mag_filter":i.mag_filter.as_raw(),"min_filter":i.min_filter.as_raw(),"mipmap_mode":i.mipmap_mode.as_raw(),"address_mode_u":i.address_mode_u.as_raw(),"address_mode_v":i.address_mode_v.as_raw(),"address_mode_w":i.address_mode_w.as_raw(),"mip_lod_bias":i.mip_lod_bias,"anisotropy_enable":i.anisotropy_enable,"max_anisotropy":i.max_anisotropy,"compare_enable":i.compare_enable,"compare_op":i.compare_op.as_raw(),"min_lod":i.min_lod,"max_lod":i.max_lod,"border_color":i.border_color.as_raw(),"unnormalized_coordinates":i.unnormalized_coordinates,"has_pnext":!i.p_next.is_null()}),
        );
        pnext_gap((*output).as_raw(), i.p_next);
    }
    result
}
unsafe extern "system" fn vkDestroySampler(
    device: vk::Device,
    sampler: vk::Sampler,
    allocator: *const vk::AllocationCallbacks<'_>,
) -> () {
    let Some(ctx) = device_dispatch(device) else {
        return;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkDestroySampler\0"),
    ) else {
        gap(device.as_raw(), "missing downstream vkDestroySampler");
        return;
    };
    let call: vk::PFN_vkDestroySampler = std::mem::transmute(proc);

    let result = call(device, sampler, allocator);
    emit("vkDestroySampler", sampler.as_raw(), json!({}));
    result
}
unsafe extern "system" fn vkFlushMappedMemoryRanges(
    device: vk::Device,
    count: u32,
    ranges: *const vk::MappedMemoryRange<'_>,
) -> vk::Result {
    let Some(ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkFlushMappedMemoryRanges\0"),
    ) else {
        gap(
            device.as_raw(),
            "missing downstream vkFlushMappedMemoryRanges",
        );
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkFlushMappedMemoryRanges = std::mem::transmute(proc);

    let result = call(device, count, ranges);
    emit(
        "vkFlushMappedMemoryRanges",
        device.as_raw(),
        json!({"result":result.as_raw(),"ranges":slice(ranges,count).iter().map(|r|json!({"memory":r.memory.as_raw(),"offset":r.offset,"size":r.size})).collect::<Vec<_>>(),"gap":"host memory content not captured"}),
    );
    result
}
unsafe extern "system" fn vkInvalidateMappedMemoryRanges(
    device: vk::Device,
    count: u32,
    ranges: *const vk::MappedMemoryRange<'_>,
) -> vk::Result {
    let Some(ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkInvalidateMappedMemoryRanges\0"),
    ) else {
        gap(
            device.as_raw(),
            "missing downstream vkInvalidateMappedMemoryRanges",
        );
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkInvalidateMappedMemoryRanges = std::mem::transmute(proc);

    let result = call(device, count, ranges);
    emit(
        "vkInvalidateMappedMemoryRanges",
        device.as_raw(),
        json!({"result":result.as_raw(),"ranges":slice(ranges,count).iter().map(|r|json!({"memory":r.memory.as_raw(),"offset":r.offset,"size":r.size})).collect::<Vec<_>>(),"gap":"host memory content not captured"}),
    );
    result
}
unsafe extern "system" fn vkWaitForFences(
    device: vk::Device,
    count: u32,
    fences: *const vk::Fence,
    wait_all: vk::Bool32,
    timeout: u64,
) -> vk::Result {
    let Some(ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkWaitForFences\0"),
    ) else {
        gap(device.as_raw(), "missing downstream vkWaitForFences");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkWaitForFences = std::mem::transmute(proc);

    let result = call(device, count, fences, wait_all, timeout);
    emit(
        "vkWaitForFences",
        device.as_raw(),
        json!({"fences":slice(fences,count).iter().map(|f|f.as_raw()).collect::<Vec<_>>(),"wait_all":wait_all,"timeout":timeout,"result":result.as_raw()}),
    );
    crate::completion::poll(device);
    result
}
unsafe extern "system" fn vkWaitSemaphores(
    device: vk::Device,
    info: *const vk::SemaphoreWaitInfo<'_>,
    timeout: u64,
) -> vk::Result {
    let Some(ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkWaitSemaphores\0"),
    ) else {
        gap(device.as_raw(), "missing downstream vkWaitSemaphores");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkWaitSemaphores = std::mem::transmute(proc);

    let result = call(device, info, timeout);
    emit(
        "vkWaitSemaphores",
        device.as_raw(),
        json!({"semaphores":slice((*info).p_semaphores,(*info).semaphore_count).iter().map(|s|s.as_raw()).collect::<Vec<_>>(),"values":slice((*info).p_values,(*info).semaphore_count),"timeout":timeout,"result":result.as_raw()}),
    );
    crate::completion::poll(device);
    result
}
unsafe extern "system" fn vkSignalSemaphore(
    device: vk::Device,
    info: *const vk::SemaphoreSignalInfo<'_>,
) -> vk::Result {
    let Some(ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkSignalSemaphore\0"),
    ) else {
        gap(device.as_raw(), "missing downstream vkSignalSemaphore");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkSignalSemaphore = std::mem::transmute(proc);

    let result = call(device, info);
    emit(
        "vkSignalSemaphore",
        device.as_raw(),
        json!({"semaphore":(*info).semaphore.as_raw(),"value":(*info).value,"result":result.as_raw()}),
    );
    crate::completion::poll(device);
    result
}
unsafe extern "system" fn vkWaitSemaphoresKHR(
    device: vk::Device,
    info: *const vk::SemaphoreWaitInfo<'_>,
    timeout: u64,
) -> vk::Result {
    let Some(ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkWaitSemaphoresKHR\0"),
    ) else {
        gap(device.as_raw(), "missing downstream vkWaitSemaphoresKHR");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkWaitSemaphores = std::mem::transmute(proc);

    let result = call(device, info, timeout);
    emit(
        "vkWaitSemaphores",
        device.as_raw(),
        json!({"semaphores":slice((*info).p_semaphores,(*info).semaphore_count).iter().map(|s|s.as_raw()).collect::<Vec<_>>(),"values":slice((*info).p_values,(*info).semaphore_count),"timeout":timeout,"result":result.as_raw()}),
    );
    crate::completion::poll(device);
    result
}
unsafe extern "system" fn vkSignalSemaphoreKHR(
    device: vk::Device,
    info: *const vk::SemaphoreSignalInfo<'_>,
) -> vk::Result {
    let Some(ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(proc) = crate::next_device_proc(
        ctx.table.handle(),
        CStr::from_bytes_with_nul_unchecked(b"vkSignalSemaphoreKHR\0"),
    ) else {
        gap(device.as_raw(), "missing downstream vkSignalSemaphoreKHR");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkSignalSemaphore = std::mem::transmute(proc);

    let result = call(device, info);
    emit(
        "vkSignalSemaphore",
        device.as_raw(),
        json!({"semaphore":(*info).semaphore.as_raw(),"value":(*info).value,"result":result.as_raw()}),
    );
    crate::completion::poll(device);
    result
}

pub(super) fn resolve(name: &CStr) -> vk::PFN_vkVoidFunction {
    match name.to_bytes() {
        b"vkCreateBuffer" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkCreateBuffer, unsafe extern "system" fn()>(
                vkCreateBuffer,
            )
        }),
        b"vkAllocateMemory" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkAllocateMemory, unsafe extern "system" fn()>(
                vkAllocateMemory,
            )
        }),
        b"vkDestroyBuffer" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkDestroyBuffer, unsafe extern "system" fn()>(
                vkDestroyBuffer,
            )
        }),
        b"vkDestroyShaderModule" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkDestroyShaderModule, unsafe extern "system" fn()>(
                vkDestroyShaderModule,
            )
        }),
        b"vkDestroyPipeline" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkDestroyPipeline, unsafe extern "system" fn()>(
                vkDestroyPipeline,
            )
        }),
        b"vkDestroyPipelineLayout" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkDestroyPipelineLayout, unsafe extern "system" fn()>(
                vkDestroyPipelineLayout,
            )
        }),
        b"vkDestroyDescriptorSetLayout" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkDestroyDescriptorSetLayout, unsafe extern "system" fn()>(
                vkDestroyDescriptorSetLayout,
            )
        }),
        b"vkDestroyDescriptorPool" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkDestroyDescriptorPool, unsafe extern "system" fn()>(
                vkDestroyDescriptorPool,
            )
        }),
        b"vkFreeMemory" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkFreeMemory, unsafe extern "system" fn()>(vkFreeMemory)
        }),
        b"vkBindBufferMemory" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkBindBufferMemory, unsafe extern "system" fn()>(
                vkBindBufferMemory,
            )
        }),
        b"vkBindBufferMemory2" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkBindBufferMemory2, unsafe extern "system" fn()>(
                vkBindBufferMemory2,
            )
        }),
        b"vkBindBufferMemory2KHR" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkBindBufferMemory2, unsafe extern "system" fn()>(
                vkBindBufferMemory2KHR,
            )
        }),
        b"vkGetBufferDeviceAddress" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkGetBufferDeviceAddress, unsafe extern "system" fn()>(
                vkGetBufferDeviceAddress,
            )
        }),
        b"vkGetBufferDeviceAddressKHR" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkGetBufferDeviceAddress, unsafe extern "system" fn()>(
                vkGetBufferDeviceAddressKHR,
            )
        }),
        b"vkGetBufferDeviceAddressEXT" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkGetBufferDeviceAddress, unsafe extern "system" fn()>(
                vkGetBufferDeviceAddressEXT,
            )
        }),
        b"vkMapMemory" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkMapMemory, unsafe extern "system" fn()>(vkMapMemory)
        }),
        b"vkUnmapMemory" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkUnmapMemory, unsafe extern "system" fn()>(vkUnmapMemory)
        }),
        b"vkCreateShaderModule" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkCreateShaderModule, unsafe extern "system" fn()>(
                vkCreateShaderModule,
            )
        }),
        b"vkCreatePipelineLayout" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkCreatePipelineLayout, unsafe extern "system" fn()>(
                vkCreatePipelineLayout,
            )
        }),
        b"vkCreateComputePipelines" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkCreateComputePipelines, unsafe extern "system" fn()>(
                vkCreateComputePipelines,
            )
        }),
        b"vkBeginCommandBuffer" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkBeginCommandBuffer, unsafe extern "system" fn()>(
                vkBeginCommandBuffer,
            )
        }),
        b"vkEndCommandBuffer" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkEndCommandBuffer, unsafe extern "system" fn()>(
                vkEndCommandBuffer,
            )
        }),
        b"vkResetCommandBuffer" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkResetCommandBuffer, unsafe extern "system" fn()>(
                vkResetCommandBuffer,
            )
        }),
        b"vkResetCommandPool" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkResetCommandPool, unsafe extern "system" fn()>(
                vkResetCommandPool,
            )
        }),
        b"vkCmdBindPipeline" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkCmdBindPipeline, unsafe extern "system" fn()>(
                vkCmdBindPipeline,
            )
        }),
        b"vkCmdPushConstants" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkCmdPushConstants, unsafe extern "system" fn()>(
                vkCmdPushConstants,
            )
        }),
        b"vkCmdDispatch" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkCmdDispatch, unsafe extern "system" fn()>(vkCmdDispatch)
        }),
        b"vkCmdDispatchIndirect" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkCmdDispatchIndirect, unsafe extern "system" fn()>(
                vkCmdDispatchIndirect,
            )
        }),
        b"vkCmdDispatchBase" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkCmdDispatchBase, unsafe extern "system" fn()>(
                vkCmdDispatchBase,
            )
        }),
        b"vkCmdDispatchBaseKHR" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkCmdDispatchBase, unsafe extern "system" fn()>(
                vkCmdDispatchBaseKHR,
            )
        }),
        b"vkCmdExecuteCommands" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkCmdExecuteCommands, unsafe extern "system" fn()>(
                vkCmdExecuteCommands,
            )
        }),
        b"vkCmdCopyBuffer" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkCmdCopyBuffer, unsafe extern "system" fn()>(
                vkCmdCopyBuffer,
            )
        }),
        b"vkCmdCopyBuffer2" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkCmdCopyBuffer2, unsafe extern "system" fn()>(
                vkCmdCopyBuffer2,
            )
        }),
        b"vkCmdCopyBuffer2KHR" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkCmdCopyBuffer2, unsafe extern "system" fn()>(
                vkCmdCopyBuffer2KHR,
            )
        }),
        b"vkCmdFillBuffer" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkCmdFillBuffer, unsafe extern "system" fn()>(
                vkCmdFillBuffer,
            )
        }),
        b"vkCmdUpdateBuffer" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkCmdUpdateBuffer, unsafe extern "system" fn()>(
                vkCmdUpdateBuffer,
            )
        }),
        b"vkCmdPipelineBarrier" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkCmdPipelineBarrier, unsafe extern "system" fn()>(
                vkCmdPipelineBarrier,
            )
        }),
        b"vkCmdPipelineBarrier2" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkCmdPipelineBarrier2, unsafe extern "system" fn()>(
                vkCmdPipelineBarrier2,
            )
        }),
        b"vkCmdPipelineBarrier2KHR" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkCmdPipelineBarrier2, unsafe extern "system" fn()>(
                vkCmdPipelineBarrier2KHR,
            )
        }),
        b"vkQueueSubmit" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkQueueSubmit, unsafe extern "system" fn()>(vkQueueSubmit)
        }),
        b"vkQueueSubmit2" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkQueueSubmit2, unsafe extern "system" fn()>(
                vkQueueSubmit2,
            )
        }),
        b"vkQueueSubmit2KHR" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkQueueSubmit2, unsafe extern "system" fn()>(
                vkQueueSubmit2KHR,
            )
        }),
        b"vkQueueBindSparse" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkQueueBindSparse, unsafe extern "system" fn()>(
                vkQueueBindSparse,
            )
        }),
        b"vkQueuePresentKHR" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkQueuePresentKHR, unsafe extern "system" fn()>(
                vkQueuePresentKHR,
            )
        }),
        b"vkQueueWaitIdle" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkQueueWaitIdle, unsafe extern "system" fn()>(
                vkQueueWaitIdle,
            )
        }),
        b"vkDeviceWaitIdle" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkDeviceWaitIdle, unsafe extern "system" fn()>(
                vkDeviceWaitIdle,
            )
        }),
        b"vkCreateDescriptorSetLayout" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkCreateDescriptorSetLayout, unsafe extern "system" fn()>(
                vkCreateDescriptorSetLayout,
            )
        }),
        b"vkCreateDescriptorPool" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkCreateDescriptorPool, unsafe extern "system" fn()>(
                vkCreateDescriptorPool,
            )
        }),
        b"vkAllocateDescriptorSets" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkAllocateDescriptorSets, unsafe extern "system" fn()>(
                vkAllocateDescriptorSets,
            )
        }),
        b"vkFreeDescriptorSets" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkFreeDescriptorSets, unsafe extern "system" fn()>(
                vkFreeDescriptorSets,
            )
        }),
        b"vkResetDescriptorPool" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkResetDescriptorPool, unsafe extern "system" fn()>(
                vkResetDescriptorPool,
            )
        }),
        b"vkUpdateDescriptorSets" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkUpdateDescriptorSets, unsafe extern "system" fn()>(
                vkUpdateDescriptorSets,
            )
        }),
        b"vkCmdBindDescriptorSets" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkCmdBindDescriptorSets, unsafe extern "system" fn()>(
                vkCmdBindDescriptorSets,
            )
        }),
        b"vkCmdPushDescriptorSetKHR" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkCmdPushDescriptorSetKHR, unsafe extern "system" fn()>(
                vkCmdPushDescriptorSetKHR,
            )
        }),
        b"vkGetDescriptorEXT" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkGetDescriptorEXT, unsafe extern "system" fn()>(
                vkGetDescriptorEXT,
            )
        }),
        b"vkGetDescriptorSetLayoutSizeEXT" => Some(unsafe {
            std::mem::transmute::<
                vk::PFN_vkGetDescriptorSetLayoutSizeEXT,
                unsafe extern "system" fn(),
            >(vkGetDescriptorSetLayoutSizeEXT)
        }),
        b"vkGetDescriptorSetLayoutBindingOffsetEXT" => Some(unsafe {
            std::mem::transmute::<
                vk::PFN_vkGetDescriptorSetLayoutBindingOffsetEXT,
                unsafe extern "system" fn(),
            >(vkGetDescriptorSetLayoutBindingOffsetEXT)
        }),
        b"vkCmdBindDescriptorBuffersEXT" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkCmdBindDescriptorBuffersEXT, unsafe extern "system" fn()>(
                vkCmdBindDescriptorBuffersEXT,
            )
        }),
        b"vkCmdSetDescriptorBufferOffsetsEXT" => Some(unsafe {
            std::mem::transmute::<
                vk::PFN_vkCmdSetDescriptorBufferOffsetsEXT,
                unsafe extern "system" fn(),
            >(vkCmdSetDescriptorBufferOffsetsEXT)
        }),
        b"vkCmdBindDescriptorBufferEmbeddedSamplersEXT" => Some(unsafe {
            std::mem::transmute::<
                vk::PFN_vkCmdBindDescriptorBufferEmbeddedSamplersEXT,
                unsafe extern "system" fn(),
            >(vkCmdBindDescriptorBufferEmbeddedSamplersEXT)
        }),
        b"vkCreateSampler" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkCreateSampler, unsafe extern "system" fn()>(
                vkCreateSampler,
            )
        }),
        b"vkDestroySampler" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkDestroySampler, unsafe extern "system" fn()>(
                vkDestroySampler,
            )
        }),
        b"vkFlushMappedMemoryRanges" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkFlushMappedMemoryRanges, unsafe extern "system" fn()>(
                vkFlushMappedMemoryRanges,
            )
        }),
        b"vkInvalidateMappedMemoryRanges" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkInvalidateMappedMemoryRanges, unsafe extern "system" fn()>(
                vkInvalidateMappedMemoryRanges,
            )
        }),
        b"vkWaitForFences" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkWaitForFences, unsafe extern "system" fn()>(
                vkWaitForFences,
            )
        }),
        b"vkWaitSemaphores" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkWaitSemaphores, unsafe extern "system" fn()>(
                vkWaitSemaphores,
            )
        }),
        b"vkSignalSemaphore" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkSignalSemaphore, unsafe extern "system" fn()>(
                vkSignalSemaphore,
            )
        }),
        b"vkWaitSemaphoresKHR" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkWaitSemaphores, unsafe extern "system" fn()>(
                vkWaitSemaphoresKHR,
            )
        }),
        b"vkSignalSemaphoreKHR" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkSignalSemaphore, unsafe extern "system" fn()>(
                vkSignalSemaphoreKHR,
            )
        }),
        _ => None,
    }
}
