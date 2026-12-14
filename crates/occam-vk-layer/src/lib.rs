#![allow(unsafe_op_in_unsafe_fn)]
//! Vulkan loader/layer ABI and explicit ownership maps. No dispatch-pointer inspection.
use ash::vk::{self, Handle};
use std::{
    collections::HashMap,
    ffi::{CStr, c_char, c_void},
    sync::{Arc, OnceLock, RwLock},
};
pub mod completion;
pub mod fault_guard;
pub mod frame_dump;
#[cfg(feature = "journal")]
mod journal;
mod unsupported;

mod unsupported_events {
    use super::*;
    #[cfg(test)]
    use std::sync::Mutex;
    pub fn host(device: vk::Device, name: &str) {
        #[cfg(feature = "journal")]
        journal::unsupported_host(device, name);
        #[cfg(test)]
        EVENTS
            .lock()
            .unwrap()
            .push((device.as_raw(), name.to_owned()));
        let _ = (device, name);
    }
    pub fn command(cmd: vk::CommandBuffer, name: &str) {
        #[cfg(feature = "journal")]
        journal::unsupported_command(cmd, name);
        #[cfg(test)]
        EVENTS.lock().unwrap().push((cmd.as_raw(), name.to_owned()));
        let _ = (cmd, name);
    }
    pub fn queue(queue: vk::Queue, name: &str) {
        #[cfg(feature = "journal")]
        journal::unsupported_queue(queue, name);
        #[cfg(test)]
        EVENTS
            .lock()
            .unwrap()
            .push((queue.as_raw(), name.to_owned()));
        let _ = (queue, name);
    }
    pub fn proc(name: &CStr) {
        #[cfg(feature = "journal")]
        journal::unsupported_proc(&name.to_string_lossy());
        #[cfg(test)]
        EVENTS
            .lock()
            .unwrap()
            .push((0, name.to_string_lossy().into_owned()));
        let _ = name;
    }
    #[cfg(test)]
    pub static EVENTS: Mutex<Vec<(u64, String)>> = Mutex::new(Vec::new());
}

pub struct DeviceDispatch {
    pub table: ash::Device,
    pub instance: ash::Instance,
    pub physical_device: vk::PhysicalDevice,
    gdpa: vk::PFN_vkGetDeviceProcAddr,
}
struct InstanceDispatch {
    table: ash::Instance,
    gipa: vk::PFN_vkGetInstanceProcAddr,
    gpdpa: Option<vk::PFN_vkGetInstanceProcAddr>,
    can_query_features2: bool,
}
#[derive(Default)]
struct Registry {
    instances: HashMap<u64, Arc<InstanceDispatch>>,
    physical: HashMap<u64, u64>,
    devices: HashMap<u64, Arc<DeviceDispatch>>,
    queues: HashMap<u64, u64>,
    commands: HashMap<u64, (u64, u64)>,
}
fn registry_lock() -> &'static RwLock<Registry> {
    static R: OnceLock<RwLock<Registry>> = OnceLock::new();
    R.get_or_init(Default::default)
}
fn registry_read() -> std::sync::RwLockReadGuard<'static, Registry> {
    registry_lock().read().unwrap_or_else(|p| p.into_inner())
}
fn registry() -> std::sync::RwLockWriteGuard<'static, Registry> {
    registry_lock().write().unwrap_or_else(|p| p.into_inner())
}
pub fn device_dispatch(device: vk::Device) -> Option<Arc<DeviceDispatch>> {
    registry_read().devices.get(&device.as_raw()).cloned()
}
pub fn queue_dispatch(queue: vk::Queue) -> Option<Arc<DeviceDispatch>> {
    let r = registry_read();
    r.devices.get(r.queues.get(&queue.as_raw())?).cloned()
}
pub fn command_dispatch(cmd: vk::CommandBuffer) -> Option<Arc<DeviceDispatch>> {
    let r = registry_read();
    r.devices.get(&r.commands.get(&cmd.as_raw())?.0).cloned()
}
pub fn pool_commands(device: vk::Device, pool: vk::CommandPool) -> Vec<vk::CommandBuffer> {
    registry_read()
        .commands
        .iter()
        .filter(|(_, value)| **value == (device.as_raw(), pool.as_raw()))
        .map(|(handle, _)| vk::CommandBuffer::from_raw(*handle))
        .collect()
}
/// # Safety
/// `device` is a device this layer created and has not destroyed.
pub unsafe fn next_device_proc(device: vk::Device, name: &CStr) -> vk::PFN_vkVoidFunction {
    device_dispatch(device).and_then(|d| (d.gdpa)(device, name.as_ptr()))
}
/// # Safety
/// `instance` is an instance this layer created and has not destroyed.
pub unsafe fn next_instance_proc(instance: vk::Instance, name: &CStr) -> vk::PFN_vkVoidFunction {
    let dispatch = registry_read().instances.get(&instance.as_raw()).cloned()?;
    (dispatch.gipa)(instance, name.as_ptr())
}
// ABI from Khronos Vulkan-Headers vk_layer.h. The link is the first union member.
#[repr(C)]
struct LayerInfo {
    s_type: vk::StructureType,
    next: *const c_void,
    function: u32,
    link: *mut c_void,
}
#[repr(C)]
struct InstanceLink {
    next: *mut InstanceLink,
    gipa: vk::PFN_vkGetInstanceProcAddr,
    gpdpa: Option<vk::PFN_vkGetInstanceProcAddr>,
}
#[repr(C)]
struct DeviceLink {
    next: *mut DeviceLink,
    gipa: vk::PFN_vkGetInstanceProcAddr,
    gdpa: vk::PFN_vkGetDeviceProcAddr,
}
#[repr(C)]
pub struct Negotiate {
    s_type: u32,
    next: *mut c_void,
    version: u32,
    gipa: Option<vk::PFN_vkGetInstanceProcAddr>,
    gdpa: Option<vk::PFN_vkGetDeviceProcAddr>,
    gpdpa: Option<vk::PFN_vkGetInstanceProcAddr>,
}
unsafe fn link_info(mut p: *const c_void, ty: vk::StructureType) -> *mut LayerInfo {
    while !p.is_null() {
        let h = &*(p as *const vk::BaseInStructure);
        if h.s_type == ty {
            let l = p as *mut LayerInfo;
            if (*l).function == 0 {
                return l;
            }
        }
        p = h.p_next.cast();
    }
    std::ptr::null_mut()
}
/// # Safety
/// Called by the Vulkan loader or the layer above, with arguments valid for this command per the Vulkan spec.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkNegotiateLoaderLayerInterfaceVersion(
    p: *mut Negotiate,
) -> vk::Result {
    if p.is_null() || (*p).s_type != 1 || (*p).version < 2 {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    }
    (*p).version = 2;
    (*p).gipa = Some(vkGetInstanceProcAddr);
    (*p).gdpa = Some(vkGetDeviceProcAddr);
    (*p).gpdpa = Some(vk_layerGetPhysicalDeviceProcAddr);
    vk::Result::SUCCESS
}
macro_rules! erased {
    ($f:ident, $ty:ty) => {
        Some(std::mem::transmute::<$ty, unsafe extern "system" fn()>($f))
    };
}
unsafe fn hook(name: &CStr) -> vk::PFN_vkVoidFunction {
    match name.to_bytes() {
        b"vkGetInstanceProcAddr" => erased!(vkGetInstanceProcAddr, vk::PFN_vkGetInstanceProcAddr),
        b"vkGetDeviceProcAddr" => erased!(vkGetDeviceProcAddr, vk::PFN_vkGetDeviceProcAddr),
        b"vkCreateInstance" => erased!(vkCreateInstance, vk::PFN_vkCreateInstance),
        b"vkDestroyInstance" => erased!(vkDestroyInstance, vk::PFN_vkDestroyInstance),
        b"vkEnumeratePhysicalDevices" => erased!(
            vkEnumeratePhysicalDevices,
            vk::PFN_vkEnumeratePhysicalDevices
        ),
        b"vkEnumeratePhysicalDeviceGroups" | b"vkEnumeratePhysicalDeviceGroupsKHR" => erased!(
            vkEnumeratePhysicalDeviceGroups,
            vk::PFN_vkEnumeratePhysicalDeviceGroups
        ),
        b"vkEnumerateDeviceExtensionProperties" if frame_dump::hide_unified_layouts() => erased!(
            vkEnumerateDeviceExtensionProperties,
            vk::PFN_vkEnumerateDeviceExtensionProperties
        ),
        b"vkCreateDevice" => erased!(vkCreateDevice, vk::PFN_vkCreateDevice),
        b"vkDestroyDevice" => erased!(vkDestroyDevice, vk::PFN_vkDestroyDevice),
        b"vkGetDeviceQueue" => erased!(vkGetDeviceQueue, vk::PFN_vkGetDeviceQueue),
        b"vkGetDeviceQueue2" => erased!(vkGetDeviceQueue2, vk::PFN_vkGetDeviceQueue2),
        b"vkAllocateCommandBuffers" => {
            erased!(vkAllocateCommandBuffers, vk::PFN_vkAllocateCommandBuffers)
        }
        b"vkFreeCommandBuffers" => erased!(vkFreeCommandBuffers, vk::PFN_vkFreeCommandBuffers),
        b"vkDestroyCommandPool" => erased!(vkDestroyCommandPool, vk::PFN_vkDestroyCommandPool),
        _ => {
            if fault_guard::exclusive_mode() {
                return fault_guard::resolve(name);
            }
            if frame_dump::exclusive_mode() {
                return frame_dump::resolve(name);
            }
            #[cfg(feature = "journal")]
            if let Some(hook) = journal::resolve(name) {
                return Some(hook);
            }
            unsupported::resolve(name)
        }
    }
}
// A query is not execution. Only a successfully handed-out pointer beyond our
// header coverage invalidates global proof; known commands report on invocation.
unsafe fn intercept(name: &CStr, next: vk::PFN_vkVoidFunction) -> vk::PFN_vkVoidFunction {
    next?;
    if let Some(hook) = hook(name) {
        return Some(hook);
    }
    if fault_guard::exclusive_mode() || frame_dump::exclusive_mode() {
        return next;
    }
    if !unsupported::registry_known(name)
        || unsupported::uncovered_mutator(name)
        || name.to_bytes().starts_with(b"vkCmd")
        || name.to_bytes().starts_with(b"vkQueue")
    {
        unsupported_events::proc(name);
    }
    next
}
/// # Safety
/// Called by the Vulkan loader or the layer above, with arguments valid for this command per the Vulkan spec.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetInstanceProcAddr(
    instance: vk::Instance,
    name: *const c_char,
) -> vk::PFN_vkVoidFunction {
    if name.is_null() {
        return None;
    }
    let n = CStr::from_ptr(name);
    if instance == vk::Instance::null() {
        return match n.to_bytes() {
            b"vkCreateInstance" | b"vkGetInstanceProcAddr" => hook(n),
            _ => None,
        };
    }
    let d = registry().instances.get(&instance.as_raw()).cloned()?;
    let next = (d.gipa)(instance, name);
    intercept(n, next)
}
/// # Safety
/// Called by the Vulkan loader or the layer above, with arguments valid for this command per the Vulkan spec.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetDeviceProcAddr(
    device: vk::Device,
    name: *const c_char,
) -> vk::PFN_vkVoidFunction {
    if name.is_null() {
        return None;
    }
    let d = device_dispatch(device)?;
    let next = (d.gdpa)(device, name);
    intercept(CStr::from_ptr(name), next)
}
/// # Safety
/// Called by the Vulkan loader or the layer above, with arguments valid for this command per the Vulkan spec.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn vk_layerGetPhysicalDeviceProcAddr(
    instance: vk::Instance,
    name: *const c_char,
) -> vk::PFN_vkVoidFunction {
    if name.is_null() {
        return None;
    }
    let d = registry().instances.get(&instance.as_raw()).cloned()?;
    let next = d.gpdpa.and_then(|f| f(instance, name));
    if next.is_some()
        && frame_dump::hide_unified_layouts()
        && CStr::from_ptr(name) == c"vkEnumerateDeviceExtensionProperties"
    {
        return erased!(
            vkEnumerateDeviceExtensionProperties,
            vk::PFN_vkEnumerateDeviceExtensionProperties
        );
    }
    if !fault_guard::exclusive_mode()
        && !frame_dump::exclusive_mode()
        && next.is_some()
        && !unsupported::registry_known(CStr::from_ptr(name))
    {
        unsupported_events::proc(CStr::from_ptr(name));
    }
    next
}
/// # Safety
/// Called by the Vulkan loader or the layer above, with arguments valid for this command per the Vulkan spec.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCreateInstance(
    info: *const vk::InstanceCreateInfo,
    alloc: *const vk::AllocationCallbacks,
    out: *mut vk::Instance,
) -> vk::Result {
    let l = link_info(
        (*info).p_next,
        vk::StructureType::LOADER_INSTANCE_CREATE_INFO,
    );
    if l.is_null() || (*l).link.is_null() {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    }
    let link = &*((*l).link as *const InstanceLink);
    let gipa = link.gipa;
    let gpdpa = link.gpdpa;
    let Some(f) = gipa(vk::Instance::null(), c"vkCreateInstance".as_ptr()) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let create: vk::PFN_vkCreateInstance = std::mem::transmute(f);
    (*l).link = link.next.cast();
    let result = create(info, alloc, out);
    if result == vk::Result::SUCCESS {
        let api_version = if !(*info).p_application_info.is_null() {
            (*(*info).p_application_info).api_version
        } else {
            vk::API_VERSION_1_0
        };
        let has_gpdp2 = (*info).enabled_extension_count > 0
            && !(*info).pp_enabled_extension_names.is_null()
            && std::slice::from_raw_parts(
                (*info).pp_enabled_extension_names,
                (*info).enabled_extension_count as usize,
            )
            .iter()
            .any(|&p| {
                !p.is_null() && CStr::from_ptr(p) == c"VK_KHR_get_physical_device_properties2"
            });
        let can_query_features2 = api_version >= vk::API_VERSION_1_1 || has_gpdp2;
        let table = ash::Instance::load_with(
            |n| gipa(*out, n.as_ptr()).map_or(std::ptr::null(), |f| f as *const c_void),
            *out,
        );
        registry().instances.insert(
            (*out).as_raw(),
            Arc::new(InstanceDispatch {
                table,
                gipa,
                gpdpa,
                can_query_features2,
            }),
        );
    }
    result
}
/// # Safety
/// Called by the Vulkan loader or the layer above, with arguments valid for this command per the Vulkan spec.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkDestroyInstance(
    instance: vk::Instance,
    alloc: *const vk::AllocationCallbacks,
) {
    let d = {
        let mut r = registry();
        r.physical.retain(|_, i| *i != instance.as_raw());
        r.instances.remove(&instance.as_raw())
    };
    if let Some(d) = d {
        (d.table.fp_v1_0().destroy_instance)(instance, alloc);
    }
}
/// # Safety
/// Called by the Vulkan loader or the layer above, with arguments valid for this command per the Vulkan spec.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkEnumeratePhysicalDevices(
    instance: vk::Instance,
    count: *mut u32,
    out: *mut vk::PhysicalDevice,
) -> vk::Result {
    let Some(d) = registry().instances.get(&instance.as_raw()).cloned() else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let result = (d.table.fp_v1_0().enumerate_physical_devices)(instance, count, out);
    if !out.is_null() && (result == vk::Result::SUCCESS || result == vk::Result::INCOMPLETE) {
        let mut r = registry();
        for p in std::slice::from_raw_parts(out, *count as usize) {
            r.physical.insert(p.as_raw(), instance.as_raw());
        }
    }
    result
}
/// # Safety
/// Called by the Vulkan loader or the layer above, with arguments valid for this command per the Vulkan spec.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkEnumeratePhysicalDeviceGroups(
    instance: vk::Instance,
    count: *mut u32,
    out: *mut vk::PhysicalDeviceGroupProperties,
) -> vk::Result {
    let Some(d) = registry().instances.get(&instance.as_raw()).cloned() else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let f = (d.gipa)(instance, c"vkEnumeratePhysicalDeviceGroups".as_ptr())
        .or_else(|| (d.gipa)(instance, c"vkEnumeratePhysicalDeviceGroupsKHR".as_ptr()));
    let Some(f) = f else {
        return vk::Result::ERROR_EXTENSION_NOT_PRESENT;
    };
    let f: vk::PFN_vkEnumeratePhysicalDeviceGroups = std::mem::transmute(f);
    let result = f(instance, count, out);
    if !out.is_null() && (result == vk::Result::SUCCESS || result == vk::Result::INCOMPLETE) {
        let mut r = registry();
        for g in std::slice::from_raw_parts(out, *count as usize) {
            for p in &g.physical_devices[..g.physical_device_count as usize] {
                r.physical.insert(p.as_raw(), instance.as_raw());
            }
        }
    }
    result
}
/// # Safety
/// Called by the Vulkan loader or the layer above, with arguments valid for this command per the Vulkan spec.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkEnumerateDeviceExtensionProperties(
    physical: vk::PhysicalDevice,
    layer_name: *const c_char,
    count: *mut u32,
    props: *mut vk::ExtensionProperties,
) -> vk::Result {
    let d = {
        let r = registry_read();
        r.physical
            .get(&physical.as_raw())
            .and_then(|i| r.instances.get(i))
            .cloned()
    };
    let Some(d) = d else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let next = d.table.fp_v1_0().enumerate_device_extension_properties;
    frame_dump::filter_device_extensions(next, physical, layer_name, count, props)
}
/// # Safety
/// Called by the Vulkan loader or the layer above, with arguments valid for this command per the Vulkan spec.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCreateDevice(
    physical: vk::PhysicalDevice,
    info: *const vk::DeviceCreateInfo,
    alloc: *const vk::AllocationCallbacks,
    out: *mut vk::Device,
) -> vk::Result {
    let d = {
        let r = registry();
        r.physical
            .get(&physical.as_raw())
            .and_then(|i| r.instances.get(i))
            .cloned()
    };
    let Some(d) = d else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let l = link_info((*info).p_next, vk::StructureType::LOADER_DEVICE_CREATE_INFO);
    if l.is_null() || (*l).link.is_null() {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    }
    let link = &*((*l).link as *const DeviceLink);
    let gdpa = link.gdpa;
    let Some(f) = (link.gipa)(d.table.handle(), c"vkCreateDevice".as_ptr()) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let f: vk::PFN_vkCreateDevice = std::mem::transmute(f);
    (*l).link = link.next.cast();
    let mut prepared = if fault_guard::enabled() {
        Some(fault_guard::prepare_device_create(
            &d.table,
            physical,
            &*info,
            d.can_query_features2,
        ))
    } else {
        None
    };
    let mut modified_info = *info;
    if let Some(ref mut prep) = prepared {
        modified_info.enabled_extension_count = prep.extensions.len() as u32;
        modified_info.pp_enabled_extension_names = if prep.extensions.is_empty() {
            std::ptr::null()
        } else {
            prep.extensions.as_ptr()
        };
        if let Some(ref mut feat) = prep.fault_features {
            feat.p_next = modified_info.p_next as *mut c_void;
            modified_info.p_next = (feat as *const vk::PhysicalDeviceFaultFeaturesEXT<'_>).cast();
        }
        if let Some(ref mut df) = prep.diag_features {
            df.p_next = modified_info.p_next as *mut c_void;
            modified_info.p_next =
                (df as *const vk::PhysicalDeviceDiagnosticsConfigFeaturesNV<'_>).cast();
        }
        if let Some(ref mut dci) = prep.diag_create_info {
            dci.p_next = modified_info.p_next as *mut c_void;
            modified_info.p_next =
                (dci as *const vk::DeviceDiagnosticsConfigCreateInfoNV<'_>).cast();
        }
    }
    let result = f(
        physical,
        if prepared.is_some() {
            &modified_info
        } else {
            info
        },
        alloc,
        out,
    );
    if result == vk::Result::SUCCESS {
        let table = ash::Device::load_with(
            |n| gdpa(*out, n.as_ptr()).map_or(std::ptr::null(), |f| f as *const c_void),
            *out,
        );
        registry().devices.insert(
            (*out).as_raw(),
            Arc::new(DeviceDispatch {
                table,
                instance: d.table.clone(),
                physical_device: physical,
                gdpa,
            }),
        );
        if let Some(ref prep) = prepared {
            fault_guard::on_device_created(*out, gdpa, prep);
        }
        if frame_dump::exclusive_mode() {
            frame_dump::on_device_created(*out, physical, &d.table, gdpa);
        }
        #[cfg(feature = "journal")]
        if !fault_guard::exclusive_mode() && !frame_dump::exclusive_mode() {
            journal::device_created_with_info(*out, &*info);
        }
    }
    result
}
/// # Safety
/// Called by the Vulkan loader or the layer above, with arguments valid for this command per the Vulkan spec.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkDestroyDevice(
    device: vk::Device,
    alloc: *const vk::AllocationCallbacks,
) {
    if fault_guard::enabled() {
        fault_guard::on_device_destroyed(device);
    }
    if frame_dump::exclusive_mode() {
        frame_dump::on_device_destroyed(device);
    }
    if !fault_guard::exclusive_mode() && !frame_dump::exclusive_mode() {
        completion::device_destroyed(device);
        #[cfg(feature = "journal")]
        {
            // Owner maps may still retain staging after their deferred callbacks ran.
            // Release those references while their ash device is still alive.
            let commands: Vec<_> = registry()
                .commands
                .iter()
                .filter(|(_, (owner, _))| *owner == device.as_raw())
                .map(|(handle, _)| vk::CommandBuffer::from_raw(*handle))
                .collect();
            journal::command_buffers_freed(&commands);
            journal::device_destroyed(device);
        }
    }
    let d = {
        let mut r = registry();
        r.queues.retain(|_, d| *d != device.as_raw());
        r.commands.retain(|_, (d, _)| *d != device.as_raw());
        r.devices.remove(&device.as_raw())
    };
    if let Some(d) = d {
        (d.table.fp_v1_0().destroy_device)(device, alloc);
    }
}
/// # Safety
/// Called by the Vulkan loader or the layer above, with arguments valid for this command per the Vulkan spec.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetDeviceQueue(
    device: vk::Device,
    family: u32,
    index: u32,
    out: *mut vk::Queue,
) {
    if let Some(d) = device_dispatch(device) {
        (d.table.fp_v1_0().get_device_queue)(device, family, index, out);
        if *out != vk::Queue::null() {
            registry().queues.insert((*out).as_raw(), device.as_raw());
            if fault_guard::enabled() {
                fault_guard::on_queue_retrieved(device, *out, family, index);
            }
            if frame_dump::exclusive_mode() {
                frame_dump::on_queue_retrieved(device, *out, family);
            }
        }
    }
}
/// # Safety
/// Called by the Vulkan loader or the layer above, with arguments valid for this command per the Vulkan spec.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetDeviceQueue2(
    device: vk::Device,
    info: *const vk::DeviceQueueInfo2,
    out: *mut vk::Queue,
) {
    if let Some(d) = device_dispatch(device) {
        (d.table.fp_v1_1().get_device_queue2)(device, info, out);
        if *out != vk::Queue::null() {
            registry().queues.insert((*out).as_raw(), device.as_raw());
            if fault_guard::enabled() && !info.is_null() {
                fault_guard::on_queue_retrieved(
                    device,
                    *out,
                    (*info).queue_family_index,
                    (*info).queue_index,
                );
            }
            if frame_dump::exclusive_mode() && !info.is_null() {
                frame_dump::on_queue_retrieved(device, *out, (*info).queue_family_index);
            }
        }
    }
}
/// # Safety
/// Called by the Vulkan loader or the layer above, with arguments valid for this command per the Vulkan spec.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkAllocateCommandBuffers(
    device: vk::Device,
    info: *const vk::CommandBufferAllocateInfo,
    out: *mut vk::CommandBuffer,
) -> vk::Result {
    let Some(d) = device_dispatch(device) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let result = (d.table.fp_v1_0().allocate_command_buffers)(device, info, out);
    if result == vk::Result::SUCCESS {
        let cmds = std::slice::from_raw_parts(out, (*info).command_buffer_count as usize);
        {
            let mut r = registry();
            for c in cmds {
                r.commands
                    .insert(c.as_raw(), (device.as_raw(), (*info).command_pool.as_raw()));
            }
        }
        if fault_guard::enabled() {
            fault_guard::on_command_buffers_allocated(device, (*info).command_pool, cmds);
        }
        if frame_dump::exclusive_mode() {
            frame_dump::on_command_buffers_allocated(device, (*info).command_pool, cmds);
        }
        #[cfg(feature = "journal")]
        if !fault_guard::exclusive_mode() && !frame_dump::exclusive_mode() {
            journal::command_buffers_allocated(device, cmds);
        }
    }
    result
}
/// # Safety
/// Called by the Vulkan loader or the layer above, with arguments valid for this command per the Vulkan spec.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkFreeCommandBuffers(
    device: vk::Device,
    pool: vk::CommandPool,
    count: u32,
    cmds: *const vk::CommandBuffer,
) {
    let Some(d) = device_dispatch(device) else {
        return;
    };
    if count > 0 {
        let cmds = std::slice::from_raw_parts(cmds, count as usize);
        if fault_guard::enabled() {
            fault_guard::on_command_buffers_freed(device, cmds);
        }
        if frame_dump::exclusive_mode() {
            frame_dump::on_command_buffers_freed(device, cmds);
        }
        if !fault_guard::exclusive_mode() && !frame_dump::exclusive_mode() {
            for &cmd in cmds {
                completion::recording_reset(cmd);
            }
            #[cfg(feature = "journal")]
            journal::command_buffers_freed(cmds);
        }
        let mut r = registry();
        for c in cmds {
            r.commands.remove(&c.as_raw());
        }
    }
    (d.table.fp_v1_0().free_command_buffers)(device, pool, count, cmds);
}
/// # Safety
/// Called by the Vulkan loader or the layer above, with arguments valid for this command per the Vulkan spec.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkDestroyCommandPool(
    device: vk::Device,
    pool: vk::CommandPool,
    alloc: *const vk::AllocationCallbacks,
) {
    let Some(d) = device_dispatch(device) else {
        return;
    };
    let cmds: Vec<_> = {
        let r = registry();
        r.commands
            .iter()
            .filter(|(_, v)| **v == (device.as_raw(), pool.as_raw()))
            .map(|(c, _)| vk::CommandBuffer::from_raw(*c))
            .collect()
    };
    if fault_guard::enabled() {
        fault_guard::on_command_buffers_freed(device, &cmds);
        fault_guard::on_command_pool_destroyed(device, pool);
    }
    if frame_dump::exclusive_mode() {
        frame_dump::on_command_buffers_freed(device, &cmds);
        frame_dump::on_command_pool_destroyed(device, pool);
    }
    if !fault_guard::exclusive_mode() && !frame_dump::exclusive_mode() {
        for &cmd in &cmds {
            completion::recording_reset(cmd);
        }
        #[cfg(feature = "journal")]
        journal::command_buffers_freed(&cmds);
    }
    {
        let mut r = registry();
        for c in cmds {
            r.commands.remove(&c.as_raw());
        }
    }
    (d.table.fp_v1_0().destroy_command_pool)(device, pool, alloc);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    #[test]
    fn negotiated_abi_rejects_old_loader_and_sets_all_entries() {
        unsafe {
            assert_eq!(
                vkNegotiateLoaderLayerInterfaceVersion(std::ptr::null_mut()),
                vk::Result::ERROR_INITIALIZATION_FAILED
            );
            let mut n = Negotiate {
                s_type: 1,
                next: std::ptr::null_mut(),
                version: 1,
                gipa: None,
                gdpa: None,
                gpdpa: None,
            };
            assert_eq!(
                vkNegotiateLoaderLayerInterfaceVersion(&mut n),
                vk::Result::ERROR_INITIALIZATION_FAILED
            );
            n.version = 9;
            assert_eq!(
                vkNegotiateLoaderLayerInterfaceVersion(&mut n),
                vk::Result::SUCCESS
            );
            assert_eq!(n.version, 2);
            assert!(n.gipa.is_some() && n.gdpa.is_some() && n.gpdpa.is_some());
        }
    }
    #[test]
    fn arbitrary_unregistered_handles_are_not_dereferenced() {
        assert!(device_dispatch(vk::Device::from_raw(0x1234)).is_none());
        assert!(queue_dispatch(vk::Queue::from_raw(0x5678)).is_none());
        assert!(command_dispatch(vk::CommandBuffer::from_raw(0x9abc)).is_none());
    }

    #[cfg(feature = "journal")]
    #[test]
    fn indirect_mesh_journal_forwards_adjacent_draws() {
        // cmd, buffer, offset, draw count, stride
        type Call = (u64, u64, u64, u32, u32);
        static CALLS: Mutex<Vec<Call>> = Mutex::new(Vec::new());
        unsafe extern "system" fn draw(
            cmd: vk::CommandBuffer,
            buffer: vk::Buffer,
            offset: u64,
            count: u32,
            stride: u32,
        ) {
            CALLS
                .lock()
                .unwrap()
                .push((cmd.as_raw(), buffer.as_raw(), offset, count, stride));
        }
        unsafe extern "system" fn gdpa(
            _: vk::Device,
            name: *const c_char,
        ) -> vk::PFN_vkVoidFunction {
            match CStr::from_ptr(name).to_bytes() {
                b"vkCmdDrawMeshTasksIndirectEXT" => {
                    erased!(draw, vk::PFN_vkCmdDrawMeshTasksIndirectEXT)
                }
                _ => None,
            }
        }
        unsafe {
            let device = vk::Device::from_raw(0x51701);
            let cmd = vk::CommandBuffer::from_raw(0x51702);
            let buffer = vk::Buffer::from_raw(0x51703);
            let dispatch = DeviceDispatch {
                table: ash::Device::load_with(|_| std::ptr::null(), device),
                instance: ash::Instance::load_with(|_| std::ptr::null(), vk::Instance::null()),
                physical_device: vk::PhysicalDevice::null(),
                gdpa,
            };
            {
                let mut r = registry();
                r.devices.insert(device.as_raw(), Arc::new(dispatch));
                r.commands.insert(cmd.as_raw(), (device.as_raw(), 0));
            }
            let hook =
                vkGetDeviceProcAddr(device, c"vkCmdDrawMeshTasksIndirectEXT".as_ptr()).unwrap();
            assert_eq!(
                hook as usize,
                journal::resolve(c"vkCmdDrawMeshTasksIndirectEXT").unwrap() as usize
            );
            let call: vk::PFN_vkCmdDrawMeshTasksIndirectEXT = std::mem::transmute(hook);
            for offset in [0x2864d92140, 0x2864d92160] {
                call(cmd, buffer, offset, 1, 12);
            }
            let mut r = registry();
            r.commands.remove(&cmd.as_raw());
            r.devices.remove(&device.as_raw());
            assert_eq!(
                *CALLS.lock().unwrap(),
                [
                    (cmd.as_raw(), buffer.as_raw(), 0x2864d92140, 1, 12),
                    (cmd.as_raw(), buffer.as_raw(), 0x2864d92160, 1, 12),
                ]
            );
        }
    }

    #[test]
    #[cfg(not(feature = "journal"))]
    fn fallback_forwards_arguments_results_and_reports_execution_only() {
        unsafe extern "system" fn line(cmd: vk::CommandBuffer, width: f32) {
            assert_eq!(cmd.as_raw(), 0x10002);
            assert_eq!(width, 3.25);
        }
        unsafe extern "system" fn sparse(
            queue: vk::Queue,
            count: u32,
            info: *const vk::BindSparseInfo,
            fence: vk::Fence,
        ) -> vk::Result {
            assert_eq!(queue.as_raw(), 0x10003);
            assert_eq!(count, 0);
            assert!(info.is_null());
            assert_eq!(fence.as_raw(), 0x10004);
            vk::Result::ERROR_DEVICE_LOST
        }
        unsafe extern "system" fn unknown() {}
        type RawClamp = unsafe extern "system" fn(vk::CommandBuffer, i32, *const c_void);
        type RawCopy = unsafe extern "system" fn(vk::Device, *const c_void) -> vk::Result;
        unsafe extern "system" fn clamp(cmd: vk::CommandBuffer, mode: i32, data: *const c_void) {
            assert_eq!(cmd.as_raw(), 0x10002);
            assert_eq!(mode, 17);
            assert_eq!(data as usize, 0x123456);
        }
        unsafe extern "system" fn copy(device: vk::Device, data: *const c_void) -> vk::Result {
            assert_eq!(device.as_raw(), 0x10001);
            assert_eq!(data as usize, 0x654321);
            vk::Result::ERROR_MEMORY_MAP_FAILED
        }
        unsafe extern "system" fn gdpa(
            _: vk::Device,
            name: *const c_char,
        ) -> vk::PFN_vkVoidFunction {
            match CStr::from_ptr(name).to_bytes() {
                b"vkCmdSetLineWidth" => erased!(line, vk::PFN_vkCmdSetLineWidth),
                b"vkQueueBindSparse" => erased!(sparse, vk::PFN_vkQueueBindSparse),
                b"vkCmdSetDepthClampRangeEXT" => erased!(clamp, RawClamp),
                b"vkCopyMemoryToImage" => erased!(copy, RawCopy),
                b"vkCmdFutureUnknownTEST" => Some(unknown),
                _ => None,
            }
        }
        unsafe {
            assert_eq!(unsupported::WRAPPER_COUNT, 567);
            let device = vk::Device::from_raw(0x10001);
            let cmd = vk::CommandBuffer::from_raw(0x10002);
            let queue = vk::Queue::from_raw(0x10003);
            let d = DeviceDispatch {
                table: ash::Device::load_with(|_| std::ptr::null(), device),
                instance: ash::Instance::load_with(|_| std::ptr::null(), vk::Instance::null()),
                physical_device: vk::PhysicalDevice::null(),
                gdpa,
            };
            {
                let mut r = registry();
                r.devices.insert(device.as_raw(), Arc::new(d));
                r.commands.insert(cmd.as_raw(), (device.as_raw(), 0));
                r.queues.insert(queue.as_raw(), device.as_raw());
            }
            unsupported_events::EVENTS.lock().unwrap().clear();
            let f = vkGetDeviceProcAddr(device, c"vkCmdSetLineWidth".as_ptr()).unwrap();
            let q = vkGetDeviceProcAddr(device, c"vkQueueBindSparse".as_ptr()).unwrap();
            let c = vkGetDeviceProcAddr(device, c"vkCmdSetDepthClampRangeEXT".as_ptr()).unwrap();
            let h = vkGetDeviceProcAddr(device, c"vkCopyMemoryToImage".as_ptr()).unwrap();
            assert!(
                unsupported_events::EVENTS.lock().unwrap().is_empty(),
                "lookup must not poison recordings"
            );
            assert!(
                vkGetDeviceProcAddr(device, c"vkCmdDrawMeshTasksEXT".as_ptr()).is_none(),
                "driver unsupported must stay null"
            );
            let f: vk::PFN_vkCmdSetLineWidth = std::mem::transmute(f);
            f(cmd, 3.25);
            let q: vk::PFN_vkQueueBindSparse = std::mem::transmute(q);
            assert_eq!(
                q(queue, 0, std::ptr::null(), vk::Fence::from_raw(0x10004)),
                vk::Result::ERROR_DEVICE_LOST
            );
            assert_eq!(
                *unsupported_events::EVENTS.lock().unwrap(),
                vec![
                    (cmd.as_raw(), "vkCmdSetLineWidth".into()),
                    (queue.as_raw(), "vkQueueBindSparse".into())
                ]
            );
            let c: RawClamp = std::mem::transmute(c);
            c(cmd, 17, 0x123456usize as *const c_void);
            let h: RawCopy = std::mem::transmute(h);
            assert_eq!(
                h(device, 0x654321usize as *const c_void),
                vk::Result::ERROR_MEMORY_MAP_FAILED
            );
            assert_eq!(
                &unsupported_events::EVENTS.lock().unwrap()[2..],
                &[
                    (cmd.as_raw(), "vkCmdSetDepthClampRangeEXT".into()),
                    (device.as_raw(), "vkCopyMemoryToImage".into())
                ]
            );
            assert!(vkGetDeviceProcAddr(device, c"vkCmdFutureUnknownTEST".as_ptr()).is_some());
            assert_eq!(
                unsupported_events::EVENTS.lock().unwrap().last().unwrap(),
                &(0, "vkCmdFutureUnknownTEST".into())
            );
            {
                let mut r = registry();
                r.devices.remove(&device.as_raw());
                r.commands.remove(&cmd.as_raw());
                r.queues.remove(&queue.as_raw());
            }
        }
    }
}
