#![allow(non_snake_case)]
use super::*;
unsafe extern "system" fn vkCreateSemaphore(
    device: vk::Device,
    info: *const vk::SemaphoreCreateInfo<'_>,
    allocator: *const vk::AllocationCallbacks<'_>,
    output: *mut vk::Semaphore,
) -> vk::Result {
    let Some(_ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(p) = crate::next_device_proc(device, c"vkCreateSemaphore") else {
        gap(device.as_raw(), "missing downstream vkCreateSemaphore");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkCreateSemaphore = std::mem::transmute(p);
    let result = call(device, info, allocator, output);
    if result == vk::Result::SUCCESS {
        let i = &*info;
        let mut payload = json!({"flags":i.flags.as_raw(),"type_info":semaphore_type(i.p_next)});
        payload["device"] = json!(device.as_raw());
        emit("vkCreateSemaphore", (*output).as_raw(), payload);
        semaphore_extensions((*output).as_raw(), i.p_next);
    }
    result
}
unsafe extern "system" fn vkDestroySemaphore(
    device: vk::Device,
    object: vk::Semaphore,
    allocator: *const vk::AllocationCallbacks<'_>,
) -> () {
    let Some(_ctx) = device_dispatch(device) else {
        return;
    };
    let Some(p) = crate::next_device_proc(device, c"vkDestroySemaphore") else {
        gap(device.as_raw(), "missing downstream vkDestroySemaphore");
        return;
    };
    let call: vk::PFN_vkDestroySemaphore = std::mem::transmute(p);
    let result = call(device, object, allocator);
    emit(
        "vkDestroySemaphore",
        object.as_raw(),
        json!({"device":device.as_raw()}),
    );
    result
}
unsafe extern "system" fn vkCreateFence(
    device: vk::Device,
    info: *const vk::FenceCreateInfo<'_>,
    allocator: *const vk::AllocationCallbacks<'_>,
    output: *mut vk::Fence,
) -> vk::Result {
    let Some(_ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(p) = crate::next_device_proc(device, c"vkCreateFence") else {
        gap(device.as_raw(), "missing downstream vkCreateFence");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkCreateFence = std::mem::transmute(p);
    let result = call(device, info, allocator, output);
    if result == vk::Result::SUCCESS {
        let i = &*info;
        let mut payload = json!({"flags":i.flags.as_raw(),"signaled":i.flags.contains(vk::FenceCreateFlags::SIGNALED)});
        payload["device"] = json!(device.as_raw());
        emit("vkCreateFence", (*output).as_raw(), payload);
        pnext_gap((*output).as_raw(), i.p_next);
    }
    result
}
unsafe extern "system" fn vkDestroyFence(
    device: vk::Device,
    object: vk::Fence,
    allocator: *const vk::AllocationCallbacks<'_>,
) -> () {
    let Some(_ctx) = device_dispatch(device) else {
        return;
    };
    let Some(p) = crate::next_device_proc(device, c"vkDestroyFence") else {
        gap(device.as_raw(), "missing downstream vkDestroyFence");
        return;
    };
    let call: vk::PFN_vkDestroyFence = std::mem::transmute(p);
    let result = call(device, object, allocator);
    emit(
        "vkDestroyFence",
        object.as_raw(),
        json!({"device":device.as_raw()}),
    );
    result
}
unsafe extern "system" fn vkCreateCommandPool(
    device: vk::Device,
    info: *const vk::CommandPoolCreateInfo<'_>,
    allocator: *const vk::AllocationCallbacks<'_>,
    output: *mut vk::CommandPool,
) -> vk::Result {
    let Some(_ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(p) = crate::next_device_proc(device, c"vkCreateCommandPool") else {
        gap(device.as_raw(), "missing downstream vkCreateCommandPool");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkCreateCommandPool = std::mem::transmute(p);
    let result = call(device, info, allocator, output);
    if result == vk::Result::SUCCESS {
        let i = &*info;
        let mut payload = json!({"flags":i.flags.as_raw(),"queue_family":i.queue_family_index});
        payload["device"] = json!(device.as_raw());
        emit("vkCreateCommandPool", (*output).as_raw(), payload);
        pnext_gap((*output).as_raw(), i.p_next);
    }
    result
}
unsafe extern "system" fn vkCreatePipelineCache(
    device: vk::Device,
    info: *const vk::PipelineCacheCreateInfo<'_>,
    allocator: *const vk::AllocationCallbacks<'_>,
    output: *mut vk::PipelineCache,
) -> vk::Result {
    let Some(_ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(p) = crate::next_device_proc(device, c"vkCreatePipelineCache") else {
        gap(device.as_raw(), "missing downstream vkCreatePipelineCache");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkCreatePipelineCache = std::mem::transmute(p);
    let result = call(device, info, allocator, output);
    if result == vk::Result::SUCCESS {
        let i = &*info;
        let mut payload = json!({"flags":i.flags.as_raw(),"initial_data":blob(bytes(i.p_initial_data,i.initial_data_size))});
        payload["device"] = json!(device.as_raw());
        emit("vkCreatePipelineCache", (*output).as_raw(), payload);
        pnext_gap((*output).as_raw(), i.p_next);
    }
    result
}
unsafe extern "system" fn vkDestroyPipelineCache(
    device: vk::Device,
    object: vk::PipelineCache,
    allocator: *const vk::AllocationCallbacks<'_>,
) -> () {
    let Some(_ctx) = device_dispatch(device) else {
        return;
    };
    let Some(p) = crate::next_device_proc(device, c"vkDestroyPipelineCache") else {
        gap(device.as_raw(), "missing downstream vkDestroyPipelineCache");
        return;
    };
    let call: vk::PFN_vkDestroyPipelineCache = std::mem::transmute(p);
    let result = call(device, object, allocator);
    emit(
        "vkDestroyPipelineCache",
        object.as_raw(),
        json!({"device":device.as_raw()}),
    );
    result
}
unsafe extern "system" fn vkCreateBufferView(
    device: vk::Device,
    info: *const vk::BufferViewCreateInfo<'_>,
    allocator: *const vk::AllocationCallbacks<'_>,
    output: *mut vk::BufferView,
) -> vk::Result {
    let Some(_ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(p) = crate::next_device_proc(device, c"vkCreateBufferView") else {
        gap(device.as_raw(), "missing downstream vkCreateBufferView");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkCreateBufferView = std::mem::transmute(p);
    let result = call(device, info, allocator, output);
    if result == vk::Result::SUCCESS {
        let i = &*info;
        let mut payload = json!({"flags":i.flags.as_raw(),"buffer":i.buffer.as_raw(),"format":i.format.as_raw(),"offset":i.offset,"range":i.range});
        payload["device"] = json!(device.as_raw());
        emit("vkCreateBufferView", (*output).as_raw(), payload);
        pnext_gap((*output).as_raw(), i.p_next);
    }
    result
}
unsafe extern "system" fn vkDestroyBufferView(
    device: vk::Device,
    object: vk::BufferView,
    allocator: *const vk::AllocationCallbacks<'_>,
) -> () {
    let Some(_ctx) = device_dispatch(device) else {
        return;
    };
    let Some(p) = crate::next_device_proc(device, c"vkDestroyBufferView") else {
        gap(device.as_raw(), "missing downstream vkDestroyBufferView");
        return;
    };
    let call: vk::PFN_vkDestroyBufferView = std::mem::transmute(p);
    let result = call(device, object, allocator);
    emit(
        "vkDestroyBufferView",
        object.as_raw(),
        json!({"device":device.as_raw()}),
    );
    result
}
unsafe extern "system" fn vkResetFences(
    device: vk::Device,
    count: u32,
    fences: *const vk::Fence,
) -> vk::Result {
    let Some(_ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(p) = crate::next_device_proc(device, c"vkResetFences") else {
        gap(device.as_raw(), "missing downstream vkResetFences");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkResetFences = std::mem::transmute(p);
    let result = call(device, count, fences);
    emit(
        "vkResetFences",
        device.as_raw(),
        json!({"fences":slice(fences,count).iter().map(|f|f.as_raw()).collect::<Vec<_>>(),"result":result.as_raw()}),
    );
    crate::completion::poll(device);
    result
}
unsafe extern "system" fn vkGetFenceStatus(device: vk::Device, fence: vk::Fence) -> vk::Result {
    let Some(_ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(p) = crate::next_device_proc(device, c"vkGetFenceStatus") else {
        gap(device.as_raw(), "missing downstream vkGetFenceStatus");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkGetFenceStatus = std::mem::transmute(p);
    let result = call(device, fence);
    crate::completion::poll(device);
    result
}
unsafe extern "system" fn vkMergePipelineCaches(
    device: vk::Device,
    dst: vk::PipelineCache,
    count: u32,
    sources: *const vk::PipelineCache,
) -> vk::Result {
    let Some(_ctx) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let Some(p) = crate::next_device_proc(device, c"vkMergePipelineCaches") else {
        gap(device.as_raw(), "missing downstream vkMergePipelineCaches");
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let call: vk::PFN_vkMergePipelineCaches = std::mem::transmute(p);
    let result = call(device, dst, count, sources);
    emit(
        "vkMergePipelineCaches",
        dst.as_raw(),
        json!({"sources":slice(sources,count).iter().map(|x|x.as_raw()).collect::<Vec<_>>(),"result":result.as_raw()}),
    );
    result
}
unsafe fn semaphore_type(mut next: *const std::ffi::c_void) -> Value {
    while !next.is_null() {
        let b = &*next.cast::<vk::BaseInStructure<'_>>();
        if b.s_type == vk::StructureType::SEMAPHORE_TYPE_CREATE_INFO {
            let t = &*next.cast::<vk::SemaphoreTypeCreateInfo<'_>>();
            return json!({"type":t.semaphore_type.as_raw(),"initial_value":t.initial_value});
        }
        next = b.p_next.cast();
    }
    json!({"type":0,"initial_value":0})
}
unsafe fn semaphore_extensions(object: u64, mut next: *const std::ffi::c_void) {
    while !next.is_null() {
        let b = &*next.cast::<vk::BaseInStructure<'_>>();
        if b.s_type != vk::StructureType::SEMAPHORE_TYPE_CREATE_INFO {
            pnext_gap(object, next);
            return;
        }
        next = b.p_next.cast();
    }
}
pub(super) fn resolve(name: &CStr) -> vk::PFN_vkVoidFunction {
    match name.to_bytes() {
        b"vkCreateSemaphore" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkCreateSemaphore, unsafe extern "system" fn()>(
                vkCreateSemaphore,
            )
        }),
        b"vkDestroySemaphore" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkDestroySemaphore, unsafe extern "system" fn()>(
                vkDestroySemaphore,
            )
        }),
        b"vkCreateFence" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkCreateFence, unsafe extern "system" fn()>(vkCreateFence)
        }),
        b"vkDestroyFence" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkDestroyFence, unsafe extern "system" fn()>(
                vkDestroyFence,
            )
        }),
        b"vkCreateCommandPool" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkCreateCommandPool, unsafe extern "system" fn()>(
                vkCreateCommandPool,
            )
        }),
        b"vkCreatePipelineCache" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkCreatePipelineCache, unsafe extern "system" fn()>(
                vkCreatePipelineCache,
            )
        }),
        b"vkDestroyPipelineCache" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkDestroyPipelineCache, unsafe extern "system" fn()>(
                vkDestroyPipelineCache,
            )
        }),
        b"vkCreateBufferView" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkCreateBufferView, unsafe extern "system" fn()>(
                vkCreateBufferView,
            )
        }),
        b"vkDestroyBufferView" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkDestroyBufferView, unsafe extern "system" fn()>(
                vkDestroyBufferView,
            )
        }),
        b"vkResetFences" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkResetFences, unsafe extern "system" fn()>(vkResetFences)
        }),
        b"vkGetFenceStatus" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkGetFenceStatus, unsafe extern "system" fn()>(
                vkGetFenceStatus,
            )
        }),
        b"vkMergePipelineCaches" => Some(unsafe {
            std::mem::transmute::<vk::PFN_vkMergePipelineCaches, unsafe extern "system" fn()>(
                vkMergePipelineCaches,
            )
        }),
        _ => None,
    }
}
