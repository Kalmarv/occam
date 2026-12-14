//! Real GPU proof workloads for Occam's zero-bloat fault-guard layer (`OCCAM_FAULT_GUARD=1`).
//!
//! Run under `occam fault-watch --out <dir> -- <path-to-fault_proofs> <mode>`:
//!   - `oob-bda`:       Intentional OOB BDA write via VK_EXT_shader_object + vkQueueSubmit2
//!   - `sparse-unbind`: Intentional sparse-unbind race via vkQueueBindSparse + compute write
//!   - `tdr-loop`:      Intentional infinite-loop TDR via VK_EXT_shader_object + vkQueueSubmit2
//!   - `ram-check`:     2,500 unique shader objects (~80 MiB SPIR-V) + 5,000 dispatches RAM check
//!   - `oom`:           Live allocations across sizes + intentional VK_ERROR_OUT_OF_DEVICE_MEMORY

#![allow(unsafe_op_in_unsafe_fn)]
use ash::{Entry, vk};
use std::{
    ffi::{CStr, c_void},
    mem::size_of,
};

const BDA_WRITE_SPV: &[u32] = &[
    0x07230203, 0x00010600, 0x000d000b, 0x00000022, 0x00000000, 0x00020011, 0x00000001, 0x00020011,
    0x0000000b, 0x00020011, 0x000014e3, 0x0006000b, 0x00000001, 0x4c534c47, 0x6474732e, 0x3035342e,
    0x00000000, 0x0003000e, 0x000014e4, 0x00000001, 0x0006000f, 0x00000005, 0x00000004, 0x6e69616d,
    0x00000000, 0x0000000f, 0x00060010, 0x00000004, 0x00000011, 0x00000001, 0x00000001, 0x00000001,
    0x00040047, 0x00000008, 0x00000006, 0x00000004, 0x00030047, 0x00000009, 0x00000002, 0x00050048,
    0x00000009, 0x00000000, 0x00000023, 0x00000000, 0x00030047, 0x0000000d, 0x00000002, 0x00050048,
    0x0000000d, 0x00000000, 0x00000023, 0x00000000, 0x00050048, 0x0000000d, 0x00000001, 0x00000023,
    0x00000008, 0x00050048, 0x0000000d, 0x00000002, 0x00000023, 0x0000000c, 0x00020013, 0x00000002,
    0x00030021, 0x00000003, 0x00000002, 0x00030027, 0x00000006, 0x000014e5, 0x00040015, 0x00000007,
    0x00000020, 0x00000000, 0x0003001d, 0x00000008, 0x00000007, 0x0003001e, 0x00000009, 0x00000008,
    0x00040020, 0x00000006, 0x000014e5, 0x00000009, 0x00040015, 0x0000000c, 0x00000040, 0x00000000,
    0x0005001e, 0x0000000d, 0x0000000c, 0x00000007, 0x00000007, 0x00040020, 0x0000000e, 0x00000009,
    0x0000000d, 0x0004003b, 0x0000000e, 0x0000000f, 0x00000009, 0x00040015, 0x00000010, 0x00000020,
    0x00000001, 0x0004002b, 0x00000010, 0x00000011, 0x00000000, 0x00040020, 0x00000012, 0x00000009,
    0x0000000c, 0x0004002b, 0x00000010, 0x00000017, 0x00000002, 0x00040020, 0x00000018, 0x00000009,
    0x00000007, 0x0004002b, 0x00000010, 0x0000001b, 0x00000001, 0x0004002b, 0x00000007, 0x0000001e,
    0x12345678, 0x00040020, 0x00000020, 0x000014e5, 0x00000007, 0x00050036, 0x00000002, 0x00000004,
    0x00000000, 0x00000003, 0x000200f8, 0x00000005, 0x00050041, 0x00000012, 0x00000013, 0x0000000f,
    0x00000011, 0x0004003d, 0x0000000c, 0x00000014, 0x00000013, 0x00040078, 0x00000006, 0x00000015,
    0x00000014, 0x00050041, 0x00000018, 0x00000019, 0x0000000f, 0x00000017, 0x0004003d, 0x00000007,
    0x0000001a, 0x00000019, 0x00050041, 0x00000018, 0x0000001c, 0x0000000f, 0x0000001b, 0x0004003d,
    0x00000007, 0x0000001d, 0x0000001c, 0x000500c6, 0x00000007, 0x0000001f, 0x0000001d, 0x0000001e,
    0x00060041, 0x00000020, 0x00000021, 0x00000015, 0x00000011, 0x0000001a, 0x0005003e, 0x00000021,
    0x0000001f, 0x00000002, 0x00000004, 0x000100fd, 0x00010038,
];
const BDA_WRITE_TAG_WORD: usize = 128;

const TDR_SPIN_SPV: &[u32] = &[
    0x07230203, 0x00010600, 0x000d000b, 0x00000035, 0x00000000, 0x00020011, 0x00000001, 0x00020011,
    0x0000000b, 0x00020011, 0x000014e3, 0x0006000b, 0x00000001, 0x4c534c47, 0x6474732e, 0x3035342e,
    0x00000000, 0x0003000e, 0x000014e4, 0x00000001, 0x0006000f, 0x00000005, 0x00000004, 0x6e69616d,
    0x00000000, 0x0000000e, 0x00060010, 0x00000004, 0x00000011, 0x00000001, 0x00000001, 0x00000001,
    0x00030047, 0x00000008, 0x00000002, 0x00040048, 0x00000008, 0x00000000, 0x00000017, 0x00050048,
    0x00000008, 0x00000000, 0x00000023, 0x00000000, 0x00040048, 0x00000008, 0x00000001, 0x00000017,
    0x00050048, 0x00000008, 0x00000001, 0x00000023, 0x00000004, 0x00030047, 0x0000000c, 0x00000002,
    0x00050048, 0x0000000c, 0x00000000, 0x00000023, 0x00000000, 0x00050048, 0x0000000c, 0x00000001,
    0x00000023, 0x00000008, 0x00050048, 0x0000000c, 0x00000002, 0x00000023, 0x0000000c, 0x00020013,
    0x00000002, 0x00030021, 0x00000003, 0x00000002, 0x00030027, 0x00000006, 0x000014e5, 0x00040015,
    0x00000007, 0x00000020, 0x00000000, 0x0004001e, 0x00000008, 0x00000007, 0x00000007, 0x00040020,
    0x00000006, 0x000014e5, 0x00000008, 0x00040015, 0x0000000b, 0x00000040, 0x00000000, 0x0005001e,
    0x0000000c, 0x0000000b, 0x00000007, 0x00000007, 0x00040020, 0x0000000d, 0x00000009, 0x0000000c,
    0x0004003b, 0x0000000d, 0x0000000e, 0x00000009, 0x00040015, 0x0000000f, 0x00000020, 0x00000001,
    0x0004002b, 0x0000000f, 0x00000010, 0x00000000, 0x00040020, 0x00000011, 0x00000009, 0x0000000b,
    0x0004002b, 0x0000000f, 0x00000016, 0x00000001, 0x0004002b, 0x0000000f, 0x00000017, 0x00000002,
    0x00040020, 0x00000018, 0x00000009, 0x00000007, 0x00040020, 0x0000001b, 0x000014e5, 0x00000007,
    0x0004002b, 0x00000007, 0x0000001f, 0x00000000, 0x00020014, 0x00000020, 0x0004002b, 0x00000007,
    0x00000026, 0x00000001, 0x00050036, 0x00000002, 0x00000004, 0x00000000, 0x00000003, 0x000200f8,
    0x00000005, 0x00050041, 0x00000011, 0x00000012, 0x0000000e, 0x00000010, 0x0004003d, 0x0000000b,
    0x00000013, 0x00000012, 0x00040078, 0x00000006, 0x00000014, 0x00000013, 0x00050041, 0x00000018,
    0x00000019, 0x0000000e, 0x00000017, 0x0004003d, 0x00000007, 0x0000001a, 0x00000019, 0x00050041,
    0x0000001b, 0x0000001c, 0x00000014, 0x00000016, 0x0005003e, 0x0000001c, 0x0000001a, 0x00000002,
    0x00000004, 0x00050041, 0x00000018, 0x0000001d, 0x0000000e, 0x00000016, 0x0004003d, 0x00000007,
    0x0000001e, 0x0000001d, 0x000500ab, 0x00000020, 0x00000021, 0x0000001e, 0x0000001f, 0x000300f7,
    0x00000023, 0x00000000, 0x000400fa, 0x00000021, 0x00000022, 0x00000023, 0x000200f8, 0x00000022,
    0x000200f9, 0x00000027, 0x000200f8, 0x00000027, 0x000700f5, 0x00000007, 0x00000034, 0x00000026,
    0x00000022, 0x00000031, 0x00000028, 0x000500ab, 0x00000020, 0x0000002d, 0x00000034, 0x0000001f,
    0x000400f6, 0x00000029, 0x00000028, 0x00000000, 0x000400fa, 0x0000002d, 0x00000028, 0x00000029,
    0x000200f8, 0x00000028, 0x00050041, 0x0000001b, 0x0000002f, 0x00000014, 0x00000010, 0x000700ea,
    0x00000007, 0x00000030, 0x0000002f, 0x00000026, 0x0000001f, 0x00000026, 0x000500c5, 0x00000007,
    0x00000031, 0x00000030, 0x00000026, 0x000200f9, 0x00000027, 0x000200f8, 0x00000029, 0x000200f9,
    0x00000023, 0x000200f8, 0x00000023, 0x000100fd, 0x00010038,
];

#[repr(C)]
#[derive(Clone, Copy)]
struct PushArgs {
    addr: u64,
    a: u32,
    b: u32,
}

#[cfg(windows)]
#[repr(C)]
#[derive(Default)]
struct ProcessMemoryCountersEx {
    cb: u32,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
    private_usage: usize,
}

#[cfg(windows)]
unsafe extern "system" {
    fn GetCurrentProcess() -> *mut c_void;
    fn K32GetProcessMemoryInfo(
        process: *mut c_void,
        counters: *mut ProcessMemoryCountersEx,
        cb: u32,
    ) -> i32;
}

#[cfg(windows)]
fn process_memory_bytes() -> (usize, usize) {
    unsafe {
        let mut c = ProcessMemoryCountersEx {
            cb: size_of::<ProcessMemoryCountersEx>() as u32,
            ..Default::default()
        };
        let ok = K32GetProcessMemoryInfo(GetCurrentProcess(), &mut c, c.cb);
        assert!(ok != 0, "K32GetProcessMemoryInfo failed");
        (c.private_usage, c.working_set_size)
    }
}

#[cfg(not(windows))]
fn process_memory_bytes() -> (usize, usize) {
    (0, 0)
}

struct VkCtx {
    _entry: Entry,
    instance: ash::Instance,
    physical: vk::PhysicalDevice,
    device: ash::Device,
    queue: vk::Queue,
    pool: vk::CommandPool,
    cmd: vk::CommandBuffer,
    layout: vk::PipelineLayout,
    create_shaders_ext: vk::PFN_vkCreateShadersEXT,
    destroy_shader_ext: vk::PFN_vkDestroyShaderEXT,
    cmd_bind_shaders_ext: vk::PFN_vkCmdBindShadersEXT,
    set_debug_name: Option<vk::PFN_vkSetDebugUtilsObjectNameEXT>,
}

impl VkCtx {
    unsafe fn new(need_sparse: bool) -> Self {
        let entry = Entry::load().expect("load Vulkan loader");
        let app = vk::ApplicationInfo::default().api_version(vk::API_VERSION_1_3);
        let inst_exts_avail = entry
            .enumerate_instance_extension_properties(None)
            .unwrap_or_default();
        let has_debug_utils = inst_exts_avail
            .iter()
            .any(|e| CStr::from_ptr(e.extension_name.as_ptr()) == c"VK_EXT_debug_utils");
        let mut inst_exts = Vec::new();
        if has_debug_utils {
            inst_exts.push(c"VK_EXT_debug_utils".as_ptr());
        }
        let instance = entry
            .create_instance(
                &vk::InstanceCreateInfo::default()
                    .application_info(&app)
                    .enabled_extension_names(&inst_exts),
                None,
            )
            .expect("create_instance");

        let physical = instance
            .enumerate_physical_devices()
            .expect("enumerate_physical_devices")[0];
        let props = instance.get_physical_device_properties(physical);
        eprintln!(
            "fault_proofs: GPU = {}",
            CStr::from_ptr(props.device_name.as_ptr()).to_string_lossy()
        );

        let qfamilies = instance.get_physical_device_queue_family_properties(physical);
        let family = qfamilies
            .iter()
            .position(|q| {
                q.queue_flags.contains(vk::QueueFlags::COMPUTE)
                    && (!need_sparse || q.queue_flags.contains(vk::QueueFlags::SPARSE_BINDING))
            })
            .expect("suitable compute/sparse queue family") as u32;

        let priorities = [1.0f32];
        let qcis = [vk::DeviceQueueCreateInfo::default()
            .queue_family_index(family)
            .queue_priorities(&priorities)];

        // Intentionally do NOT request VK_NV_device_diagnostic_checkpoints or VK_EXT_device_fault:
        // Occam's fault-guard layer must auto-enable BOTH transparently!
        let dev_exts = [c"VK_EXT_shader_object".as_ptr()];
        let core_features = vk::PhysicalDeviceFeatures::default()
            .shader_int64(true)
            .sparse_binding(need_sparse);
        let mut vk12 = vk::PhysicalDeviceVulkan12Features::default().buffer_device_address(true);
        let mut vk13 = vk::PhysicalDeviceVulkan13Features::default().synchronization2(true);
        let mut shobj = vk::PhysicalDeviceShaderObjectFeaturesEXT::default().shader_object(true);
        let mut feat2 = vk::PhysicalDeviceFeatures2::default().features(core_features);
        let dci = vk::DeviceCreateInfo::default()
            .queue_create_infos(&qcis)
            .enabled_extension_names(&dev_exts)
            .push_next(&mut feat2)
            .push_next(&mut vk12)
            .push_next(&mut vk13)
            .push_next(&mut shobj);

        let device = instance
            .create_device(physical, &dci, None)
            .expect("create_device");
        let queue = device.get_device_queue(family, 0);
        let pool = device
            .create_command_pool(
                &vk::CommandPoolCreateInfo::default()
                    .queue_family_index(family)
                    .flags(vk::CommandPoolCreateFlags::RESET_COMMAND_BUFFER),
                None,
            )
            .expect("create_command_pool");
        let cmd = device
            .allocate_command_buffers(
                &vk::CommandBufferAllocateInfo::default()
                    .command_pool(pool)
                    .level(vk::CommandBufferLevel::PRIMARY)
                    .command_buffer_count(1),
            )
            .expect("allocate_command_buffers")[0];

        let push_ranges = [vk::PushConstantRange::default()
            .stage_flags(vk::ShaderStageFlags::COMPUTE)
            .offset(0)
            .size(size_of::<PushArgs>() as u32)];
        let layout = device
            .create_pipeline_layout(
                &vk::PipelineLayoutCreateInfo::default().push_constant_ranges(&push_ranges),
                None,
            )
            .expect("create_pipeline_layout");

        let gdpa = |name: &CStr| instance.get_device_proc_addr(device.handle(), name.as_ptr());
        let create_shaders_ext: vk::PFN_vkCreateShadersEXT =
            std::mem::transmute(gdpa(c"vkCreateShadersEXT").expect("vkCreateShadersEXT"));
        let destroy_shader_ext: vk::PFN_vkDestroyShaderEXT =
            std::mem::transmute(gdpa(c"vkDestroyShaderEXT").expect("vkDestroyShaderEXT"));
        let cmd_bind_shaders_ext: vk::PFN_vkCmdBindShadersEXT =
            std::mem::transmute(gdpa(c"vkCmdBindShadersEXT").expect("vkCmdBindShadersEXT"));
        let set_debug_name: Option<vk::PFN_vkSetDebugUtilsObjectNameEXT> =
            gdpa(c"vkSetDebugUtilsObjectNameEXT").map(|f| std::mem::transmute(f));

        Self {
            _entry: entry,
            instance,
            physical,
            device,
            queue,
            pool,
            cmd,
            layout,
            create_shaders_ext,
            destroy_shader_ext,
            cmd_bind_shaders_ext,
            set_debug_name,
        }
    }

    unsafe fn name_object(&self, obj_type: vk::ObjectType, handle: u64, name: &CStr) {
        if let Some(f) = self.set_debug_name {
            let mut info = vk::DebugUtilsObjectNameInfoEXT::default().object_name(name);
            info.object_type = obj_type;
            info.object_handle = handle;
            let _ = f(self.device.handle(), &info);
        }
    }

    unsafe fn find_memory_type(&self, bits: u32, flags: vk::MemoryPropertyFlags) -> u32 {
        let mem = self
            .instance
            .get_physical_device_memory_properties(self.physical);
        for i in 0..mem.memory_type_count {
            if (bits & (1 << i)) != 0 && mem.memory_types[i as usize].property_flags.contains(flags)
            {
                return i;
            }
        }
        panic!("no matching memory type for bits=0x{bits:x} flags={flags:?}");
    }

    unsafe fn create_compute_shader_object(&self, words: &[u32]) -> vk::ShaderEXT {
        let push_ranges = [vk::PushConstantRange::default()
            .stage_flags(vk::ShaderStageFlags::COMPUTE)
            .offset(0)
            .size(size_of::<PushArgs>() as u32)];
        let ci = vk::ShaderCreateInfoEXT::default()
            .stage(vk::ShaderStageFlags::COMPUTE)
            .code_type(vk::ShaderCodeTypeEXT::SPIRV)
            .code(std::slice::from_raw_parts(
                words.as_ptr().cast::<u8>(),
                words.len() * 4,
            ))
            .name(c"main")
            .push_constant_ranges(&push_ranges);
        let mut shader = vk::ShaderEXT::null();
        let r =
            (self.create_shaders_ext)(self.device.handle(), 1, &ci, std::ptr::null(), &mut shader);
        assert_eq!(r, vk::Result::SUCCESS, "vkCreateShadersEXT failed: {r:?}");
        shader
    }

    unsafe fn create_dedicated_bda_buffer(
        &self,
        size: u64,
        name: &CStr,
    ) -> (vk::Buffer, vk::DeviceMemory, u64) {
        let buf = self
            .device
            .create_buffer(
                &vk::BufferCreateInfo::default()
                    .size(size)
                    .usage(
                        vk::BufferUsageFlags::STORAGE_BUFFER
                            | vk::BufferUsageFlags::SHADER_DEVICE_ADDRESS,
                    )
                    .sharing_mode(vk::SharingMode::EXCLUSIVE),
                None,
            )
            .expect("create_buffer");
        use ash::vk::Handle;
        self.name_object(vk::ObjectType::BUFFER, buf.as_raw(), name);
        let req = self.device.get_buffer_memory_requirements(buf);
        let mem_type =
            self.find_memory_type(req.memory_type_bits, vk::MemoryPropertyFlags::DEVICE_LOCAL);
        let mut alloc_flags =
            vk::MemoryAllocateFlagsInfo::default().flags(vk::MemoryAllocateFlags::DEVICE_ADDRESS);
        let mut dedicated = vk::MemoryDedicatedAllocateInfo::default().buffer(buf);
        let mem = self
            .device
            .allocate_memory(
                &vk::MemoryAllocateInfo::default()
                    .allocation_size(req.size)
                    .memory_type_index(mem_type)
                    .push_next(&mut alloc_flags)
                    .push_next(&mut dedicated),
                None,
            )
            .expect("allocate_memory");
        self.device
            .bind_buffer_memory(buf, mem, 0)
            .expect("bind_buffer_memory");
        let bda = self
            .device
            .get_buffer_device_address(&vk::BufferDeviceAddressInfo::default().buffer(buf));
        (buf, mem, bda)
    }

    unsafe fn submit2_and_wait(&self) -> vk::Result {
        let cb_info = [vk::CommandBufferSubmitInfo::default().command_buffer(self.cmd)];
        let submit = [vk::SubmitInfo2::default().command_buffer_infos(&cb_info)];
        let r = self
            .device
            .queue_submit2(self.queue, &submit, vk::Fence::null());
        if let Err(e) = r {
            return e;
        }
        match self.device.queue_wait_idle(self.queue) {
            Ok(()) => vk::Result::SUCCESS,
            Err(e) => e,
        }
    }

    unsafe fn record_compute_dispatch(
        &self,
        shader: vk::ShaderEXT,
        push: PushArgs,
        groups: [u32; 3],
    ) {
        let stage = vk::ShaderStageFlags::COMPUTE;
        (self.cmd_bind_shaders_ext)(self.cmd, 1, &stage, &shader);
        let bytes = std::slice::from_raw_parts(
            (&push as *const PushArgs).cast::<u8>(),
            size_of::<PushArgs>(),
        );
        self.device.cmd_push_constants(
            self.cmd,
            self.layout,
            vk::ShaderStageFlags::COMPUTE,
            0,
            bytes,
        );
        self.device
            .cmd_dispatch(self.cmd, groups[0], groups[1], groups[2]);
    }
}

unsafe fn run_oob_bda() {
    let ctx = VkCtx::new(false);
    let shader = ctx.create_compute_shader_object(BDA_WRITE_SPV);
    use ash::vk::Handle;
    ctx.name_object(vk::ObjectType::SHADER_EXT, shader.as_raw(), c"oob_bda_cs");

    let buf_size = 0x10000u64; // 64 KiB
    let (_buf, _mem, bda) = ctx.create_dedicated_bda_buffer(buf_size, c"oob_target_buf");

    // Step past buffer end until we hit an unmapped GPU VA page (typically +0x100 immediately,
    // or +0x200000 if driver coalesced adjacent VA slab).
    let oob_deltas: &[u64] = &[0x100, 0x10_0100, 0x20_0100, 0x100_0100, 0x1000_0100];
    let mut hit_lost = false;
    for &delta in oob_deltas {
        let fault_va = bda + buf_size + delta;
        eprintln!(
            "oob-bda: buf base=0x{:x} size=0x{:x} trying OOB write va=0x{:x} (+0x{:x} past end)",
            bda, buf_size, fault_va, delta
        );
        ctx.device
            .begin_command_buffer(ctx.cmd, &vk::CommandBufferBeginInfo::default())
            .expect("begin");
        // Op 1: benign in-bounds write
        ctx.record_compute_dispatch(
            shader,
            PushArgs {
                addr: bda,
                a: 0x1111_2222,
                b: 0,
            },
            [1, 1, 1],
        );
        // Op 2: intentional OOB write past buffer end
        ctx.record_compute_dispatch(
            shader,
            PushArgs {
                addr: fault_va,
                a: 0xBAD0_C0DE,
                b: 0,
            },
            [4, 1, 1],
        );
        ctx.device.end_command_buffer(ctx.cmd).expect("end");
        let r = ctx.submit2_and_wait();
        eprintln!("oob-bda: submit2_and_wait -> {r:?}");
        if r == vk::Result::ERROR_DEVICE_LOST {
            hit_lost = true;
            break;
        }
    }
    assert!(hit_lost, "expected VK_ERROR_DEVICE_LOST on OOB BDA write");
    eprintln!("oob-bda: PASS (triggered real VK_ERROR_DEVICE_LOST)");
}

unsafe fn run_sparse_unbind() {
    let ctx = VkCtx::new(true);
    let shader = ctx.create_compute_shader_object(BDA_WRITE_SPV);
    use ash::vk::Handle;
    ctx.name_object(
        vk::ObjectType::SHADER_EXT,
        shader.as_raw(),
        c"sparse_race_cs",
    );

    // SPARSE_BINDING without SPARSE_RESIDENCY: unbound tiles are unmapped GPU VA (like xcl-vk's 256 GiB aperture).
    let buf_size = 256 * 1024 * 1024u64;
    let buf = ctx
        .device
        .create_buffer(
            &vk::BufferCreateInfo::default()
                .flags(vk::BufferCreateFlags::SPARSE_BINDING)
                .size(buf_size)
                .usage(
                    vk::BufferUsageFlags::STORAGE_BUFFER
                        | vk::BufferUsageFlags::SHADER_DEVICE_ADDRESS,
                )
                .sharing_mode(vk::SharingMode::EXCLUSIVE),
            None,
        )
        .expect("create sparse buffer");
    ctx.name_object(
        vk::ObjectType::BUFFER,
        buf.as_raw(),
        c"xbox_sparse_aperture",
    );

    let req = ctx.device.get_buffer_memory_requirements(buf);
    // Use 2 MiB sparse tile so NVIDIA large-page/PDE unbind definitely clears hardware PTEs.
    let tile_size = req.alignment.max(2 * 1024 * 1024);
    let tile_offset = tile_size * 4;
    let mem_type =
        ctx.find_memory_type(req.memory_type_bits, vk::MemoryPropertyFlags::DEVICE_LOCAL);
    let mut alloc_flags =
        vk::MemoryAllocateFlagsInfo::default().flags(vk::MemoryAllocateFlags::DEVICE_ADDRESS);
    let mem = ctx
        .device
        .allocate_memory(
            &vk::MemoryAllocateInfo::default()
                .allocation_size(tile_size)
                .memory_type_index(mem_type)
                .push_next(&mut alloc_flags),
            None,
        )
        .expect("allocate sparse tile memory");

    let bda = ctx
        .device
        .get_buffer_device_address(&vk::BufferDeviceAddressInfo::default().buffer(buf));
    eprintln!(
        "sparse-unbind: sparse buffer base=0x{:x} tile_offset=0x{:x} tile_size=0x{:x} (req.align=0x{:x})",
        bda, tile_offset, tile_size, req.alignment
    );

    // 1. Bind tile [tile_offset .. tile_offset + tile_size)
    let bind_entry = [vk::SparseMemoryBind::default()
        .resource_offset(tile_offset)
        .size(tile_size)
        .memory(mem)
        .memory_offset(0)];
    let buf_bind = [vk::SparseBufferMemoryBindInfo::default()
        .buffer(buf)
        .binds(&bind_entry)];
    ctx.device
        .queue_bind_sparse(
            ctx.queue,
            &[vk::BindSparseInfo::default().buffer_binds(&buf_bind)],
            vk::Fence::null(),
        )
        .expect("sparse bind");
    ctx.device.queue_wait_idle(ctx.queue).expect("wait bind");

    // 2. Benign write while tile is mapped
    ctx.device
        .begin_command_buffer(ctx.cmd, &vk::CommandBufferBeginInfo::default())
        .expect("begin benign");
    ctx.record_compute_dispatch(
        shader,
        PushArgs {
            addr: bda + tile_offset,
            a: 0xCAFE_BABE,
            b: 0,
        },
        [1, 1, 1],
    );
    ctx.device.end_command_buffer(ctx.cmd).expect("end benign");
    assert_eq!(ctx.submit2_and_wait(), vk::Result::SUCCESS);

    // 3. Unbind the tile (memory = VK_NULL_HANDLE)
    let unbind_entry = [vk::SparseMemoryBind::default()
        .resource_offset(tile_offset)
        .size(tile_size)
        .memory(vk::DeviceMemory::null())
        .memory_offset(0)];
    let buf_unbind = [vk::SparseBufferMemoryBindInfo::default()
        .buffer(buf)
        .binds(&unbind_entry)];
    ctx.device
        .queue_bind_sparse(
            ctx.queue,
            &[vk::BindSparseInfo::default().buffer_binds(&buf_unbind)],
            vk::Fence::null(),
        )
        .expect("sparse unbind");
    ctx.device.queue_wait_idle(ctx.queue).expect("wait unbind");

    // 4. Immediately dispatch a write into the just-unbound tile!
    let race_va = bda + tile_offset + 0x400;
    eprintln!("sparse-unbind: writing to unbound tile va=0x{:x}", race_va);
    ctx.device
        .begin_command_buffer(ctx.cmd, &vk::CommandBufferBeginInfo::default())
        .expect("begin race");
    ctx.record_compute_dispatch(
        shader,
        PushArgs {
            addr: race_va,
            a: 0xDEAD_1234,
            b: 0,
        },
        [2, 1, 1],
    );
    ctx.device.end_command_buffer(ctx.cmd).expect("end race");
    let mut r = ctx.submit2_and_wait();
    eprintln!("sparse-unbind: submit2_and_wait after vkQueueBindSparse unbind -> {r:?}");
    if r == vk::Result::SUCCESS {
        // On some NVIDIA WDDM drivers, unbinding via vkQueueBindSparse alone maps the tile to
        // a hardware null-sink PTE while the backing memory/buffer stays live; freeing the
        // backing allocation and retrying tests the real unmapped VA page fault as well.
        eprintln!(
            "sparse-unbind: driver kept null-sink PTE after unbind; freeing memory and retrying..."
        );
        ctx.device.free_memory(mem, None);
        ctx.device.destroy_buffer(buf, None);
        ctx.device
            .begin_command_buffer(ctx.cmd, &vk::CommandBufferBeginInfo::default())
            .expect("begin race2");
        ctx.record_compute_dispatch(
            shader,
            PushArgs {
                addr: race_va,
                a: 0xDEAD_5678,
                b: 0,
            },
            [2, 1, 1],
        );
        ctx.device.end_command_buffer(ctx.cmd).expect("end race2");
        r = ctx.submit2_and_wait();
        eprintln!("sparse-unbind: submit2_and_wait after free+destroy -> {r:?}");
    }
    assert_eq!(
        r,
        vk::Result::ERROR_DEVICE_LOST,
        "expected VK_ERROR_DEVICE_LOST on unbound sparse tile write"
    );
    eprintln!("sparse-unbind: PASS (triggered real VK_ERROR_DEVICE_LOST)");
}

unsafe fn run_tdr_loop() {
    let ctx = VkCtx::new(false);
    let shader = ctx.create_compute_shader_object(TDR_SPIN_SPV);
    use ash::vk::Handle;
    ctx.name_object(vk::ObjectType::SHADER_EXT, shader.as_raw(), c"tdr_spin_cs");

    let (_buf, _mem, bda) = ctx.create_dedicated_bda_buffer(0x1000, c"tdr_counter_buf");

    ctx.device
        .begin_command_buffer(ctx.cmd, &vk::CommandBufferBeginInfo::default())
        .expect("begin tdr");
    // Op 1: benign dispatch (spin_forever = 0)
    ctx.record_compute_dispatch(
        shader,
        PushArgs {
            addr: bda,
            a: 0,
            b: 0x1111_0001,
        },
        [1, 1, 1],
    );
    // Op 2: infinite-loop TDR dispatch (spin_forever = 1, magic = 0xDEAD_BEEF)
    ctx.record_compute_dispatch(
        shader,
        PushArgs {
            addr: bda,
            a: 1,
            b: 0xDEAD_BEEF,
        },
        [1, 1, 1],
    );
    ctx.device.end_command_buffer(ctx.cmd).expect("end tdr");
    eprintln!("tdr-loop: submitting infinite compute loop (waiting for WDDM TDR ~2s)...");
    let r = ctx.submit2_and_wait();
    eprintln!("tdr-loop: submit2_and_wait -> {r:?}");
    assert_eq!(
        r,
        vk::Result::ERROR_DEVICE_LOST,
        "expected VK_ERROR_DEVICE_LOST on infinite loop TDR"
    );
    eprintln!("tdr-loop: PASS (triggered real TDR VK_ERROR_DEVICE_LOST)");
}

unsafe fn run_ram_check() {
    let ctx = VkCtx::new(false);
    let (buf, mem, bda) = ctx.create_dedicated_bda_buffer(0x10000, c"ram_check_buf");

    // Warm up one shader + dispatch so driver one-time init is outside the measurement delta.
    let warmup = ctx.create_compute_shader_object(BDA_WRITE_SPV);
    ctx.device
        .begin_command_buffer(ctx.cmd, &vk::CommandBufferBeginInfo::default())
        .expect("begin warmup");
    ctx.record_compute_dispatch(
        warmup,
        PushArgs {
            addr: bda,
            a: 1,
            b: 0,
        },
        [1, 1, 1],
    );
    ctx.device.end_command_buffer(ctx.cmd).expect("end warmup");
    assert_eq!(ctx.submit2_and_wait(), vk::Result::SUCCESS);
    (ctx.destroy_shader_ext)(ctx.device.handle(), warmup, std::ptr::null());

    let (base_priv, base_ws) = process_memory_bytes();

    // Create 2,500 unique SPIR-V shader objects (~32 KiB each = ~80 MiB total unique SPIR-V)
    // and destroy them in small batches (like a streaming shader cache) OR keep recent ones live,
    // plus record & submit 5,000 dispatches!
    const SHADER_COUNT: u32 = 2500;
    const TARGET_WORDS: usize = 8192; // 32 KiB per shader -> 80 MiB total raw SPIR-V
    let mut padded = Vec::with_capacity(TARGET_WORDS);
    // Insert valid OpNop (0x00010000) right before OpReturn (len - 2).
    let insert_at = BDA_WRITE_SPV.len() - 2;
    padded.extend_from_slice(&BDA_WRITE_SPV[..insert_at]);
    padded.resize(TARGET_WORDS - 2, 0x0001_0000); // OpNop
    padded.extend_from_slice(&BDA_WRITE_SPV[insert_at..]);

    let mut live_shaders = Vec::with_capacity(64);
    let mut dispatches = 0u32;

    for i in 0..SHADER_COUNT {
        padded[BDA_WRITE_TAG_WORD] = 0x1234_0000 ^ i;
        let sh = ctx.create_compute_shader_object(&padded);
        live_shaders.push(sh);

        // Every 25 shaders, record and submit 50 dispatches (total 5,000 dispatches).
        if live_shaders.len() == 25 {
            ctx.device
                .begin_command_buffer(ctx.cmd, &vk::CommandBufferBeginInfo::default())
                .expect("begin batch");
            for (j, &s) in live_shaders.iter().enumerate() {
                for rep in 0..2u32 {
                    ctx.record_compute_dispatch(
                        s,
                        PushArgs {
                            addr: bda,
                            a: i ^ rep,
                            b: (j as u32) & 0x3f,
                        },
                        [1, 1, 1],
                    );
                    dispatches += 1;
                }
            }
            ctx.device.end_command_buffer(ctx.cmd).expect("end batch");
            assert_eq!(ctx.submit2_and_wait(), vk::Result::SUCCESS);
            for s in live_shaders.drain(..) {
                (ctx.destroy_shader_ext)(ctx.device.handle(), s, std::ptr::null());
            }
        }
    }

    let (end_priv, end_ws) = process_memory_bytes();
    let delta_priv_mib = (end_priv.saturating_sub(base_priv)) as f64 / (1024.0 * 1024.0);
    let delta_ws_mib = (end_ws.saturating_sub(base_ws)) as f64 / (1024.0 * 1024.0);
    let raw_spirv_mib = (SHADER_COUNT as f64 * (TARGET_WORDS * 4) as f64) / (1024.0 * 1024.0);

    println!(
        "ram-check: shaders={} raw_spirv={:.1}MiB dispatches={} private_delta={:.2}MiB ws_delta={:.2}MiB (end_private={:.2}MiB)",
        SHADER_COUNT,
        raw_spirv_mib,
        dispatches,
        delta_priv_mib,
        delta_ws_mib,
        end_priv as f64 / (1024.0 * 1024.0)
    );
    assert!(
        delta_priv_mib < 100.0,
        "host RAM growth {delta_priv_mib:.2} MiB exceeded 100 MiB budget"
    );

    ctx.device.destroy_buffer(buf, None);
    ctx.device.free_memory(mem, None);
    ctx.device.destroy_pipeline_layout(ctx.layout, None);
    ctx.device.destroy_command_pool(ctx.pool, None);
    ctx.device.destroy_device(None);
    ctx.instance.destroy_instance(None);
}

unsafe fn run_oom() {
    let ctx = VkCtx::new(false);
    let mem_props = ctx
        .instance
        .get_physical_device_memory_properties(ctx.physical);
    let dev_local_mt = (0..mem_props.memory_type_count)
        .find(|&i| {
            mem_props.memory_types[i as usize]
                .property_flags
                .contains(vk::MemoryPropertyFlags::DEVICE_LOCAL)
        })
        .expect("device local memory type");
    let host_vis_mt = (0..mem_props.memory_type_count)
        .find(|&i| {
            let f = mem_props.memory_types[i as usize].property_flags;
            f.contains(vk::MemoryPropertyFlags::HOST_VISIBLE)
                && !f.contains(vk::MemoryPropertyFlags::DEVICE_LOCAL)
        })
        .unwrap_or(dev_local_mt);

    let mut live = Vec::new();
    for &(size, mt) in &[
        (64u64 * 1024, dev_local_mt),
        (256 * 1024, dev_local_mt),
        (2 * 1024 * 1024, dev_local_mt),
        (8 * 1024 * 1024, dev_local_mt),
        (1024 * 1024, host_vis_mt),
    ] {
        let m = ctx
            .device
            .allocate_memory(
                &vk::MemoryAllocateInfo::default()
                    .allocation_size(size)
                    .memory_type_index(mt),
                None,
            )
            .expect("seed allocation");
        live.push(m);
    }

    // Request an impossibly large allocation on the DEVICE_LOCAL heap to deterministically
    // trigger VK_ERROR_OUT_OF_DEVICE_MEMORY without thrashing host RAM.
    let heap_idx = mem_props.memory_types[dev_local_mt as usize].heap_index as usize;
    let impossible_size = mem_props.memory_heaps[heap_idx]
        .size
        .saturating_mul(4)
        .max(256u64 << 30);
    let res = ctx.device.allocate_memory(
        &vk::MemoryAllocateInfo::default()
            .allocation_size(impossible_size)
            .memory_type_index(dev_local_mt),
        None,
    );
    eprintln!(
        "oom: allocate_memory(size={} GiB, mt={}) -> {:?}",
        impossible_size >> 30,
        dev_local_mt,
        res
    );
    assert!(
        matches!(
            res,
            Err(vk::Result::ERROR_OUT_OF_DEVICE_MEMORY | vk::Result::ERROR_OUT_OF_HOST_MEMORY)
        ),
        "expected OOM error, got {res:?}"
    );
    for m in live {
        ctx.device.free_memory(m, None);
    }
    ctx.device.destroy_pipeline_layout(ctx.layout, None);
    ctx.device.destroy_command_pool(ctx.pool, None);
    ctx.device.destroy_device(None);
    ctx.instance.destroy_instance(None);
    eprintln!("oom: PASS (triggered real Vulkan OOM)");
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_default();
    unsafe {
        match mode.as_str() {
            "oob-bda" => run_oob_bda(),
            "sparse-unbind" => run_sparse_unbind(),
            "tdr-loop" => run_tdr_loop(),
            "ram-check" => run_ram_check(),
            "oom" => run_oom(),
            other => {
                eprintln!(
                    "usage: fault_proofs <oob-bda|sparse-unbind|tdr-loop|ram-check|oom> (got {other:?})"
                );
                std::process::exit(2);
            }
        }
    }
}
