use ash::{Entry, vk};
fn main() {
    unsafe {
        let entry = Entry::load().expect("Vulkan loader");
        let layers = entry.enumerate_instance_layer_properties().unwrap();
        assert!(
            layers
                .iter()
                .any(|p| std::ffi::CStr::from_ptr(p.layer_name.as_ptr())
                    == c"VK_LAYER_OCCAM_capture")
        );
        // No layer API calls: activation is exclusively VK_INSTANCE_LAYERS.
        let app = vk::ApplicationInfo::default().api_version(vk::API_VERSION_1_1);
        let instance = entry
            .create_instance(
                &vk::InstanceCreateInfo::default().application_info(&app),
                None,
            )
            .unwrap();
        let physical = instance.enumerate_physical_devices().unwrap()[0];
        let family = instance
            .get_physical_device_queue_family_properties(physical)
            .iter()
            .position(|p| p.queue_flags.contains(vk::QueueFlags::GRAPHICS))
            .unwrap() as u32;
        let priorities = [1.0];
        let queues = [vk::DeviceQueueCreateInfo::default()
            .queue_family_index(family)
            .queue_priorities(&priorities)];
        let device = instance
            .create_device(
                physical,
                &vk::DeviceCreateInfo::default().queue_create_infos(&queues),
                None,
            )
            .unwrap();
        let queue = device.get_device_queue(family, 0);
        let semaphore = device
            .create_semaphore(&vk::SemaphoreCreateInfo::default(), None)
            .unwrap();
        let fence = device
            .create_fence(&vk::FenceCreateInfo::default(), None)
            .unwrap();
        let queue2 = device.get_device_queue2(
            &vk::DeviceQueueInfo2::default()
                .queue_family_index(family)
                .queue_index(0),
        );
        assert_eq!(queue, queue2);
        let pool = device
            .create_command_pool(
                &vk::CommandPoolCreateInfo::default().queue_family_index(family),
                None,
            )
            .unwrap();
        let commands = device
            .allocate_command_buffers(
                &vk::CommandBufferAllocateInfo::default()
                    .command_pool(pool)
                    .level(vk::CommandBufferLevel::PRIMARY)
                    .command_buffer_count(2),
            )
            .unwrap();
        let buffer = device
            .create_buffer(
                &vk::BufferCreateInfo::default()
                    .size(256)
                    .usage(vk::BufferUsageFlags::TRANSFER_DST | vk::BufferUsageFlags::TRANSFER_SRC),
                None,
            )
            .unwrap();
        let req = device.get_buffer_memory_requirements(buffer);
        let props = instance.get_physical_device_memory_properties(physical);
        let ty = (0..props.memory_type_count)
            .find(|n| req.memory_type_bits & (1 << n) != 0)
            .unwrap();
        let memory = device
            .allocate_memory(
                &vk::MemoryAllocateInfo::default()
                    .allocation_size(req.size)
                    .memory_type_index(ty),
                None,
            )
            .unwrap();
        device.bind_buffer_memory(buffer, memory, 0).unwrap();
        let ranges = [vk::PushConstantRange::default()
            .stage_flags(vk::ShaderStageFlags::COMPUTE)
            .size(16)];
        let layout = device
            .create_pipeline_layout(
                &vk::PipelineLayoutCreateInfo::default().push_constant_ranges(&ranges),
                None,
            )
            .unwrap();
        device
            .begin_command_buffer(commands[0], &vk::CommandBufferBeginInfo::default())
            .unwrap();
        device.cmd_update_buffer(
            commands[0],
            buffer,
            0,
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
        );
        device.cmd_push_constants(
            commands[0],
            layout,
            vk::ShaderStageFlags::COMPUTE,
            0,
            &[42u8; 16],
        );
        device.end_command_buffer(commands[0]).unwrap();
        device
            .queue_submit(
                queue,
                &[vk::SubmitInfo::default().command_buffers(&commands[..1])],
                fence,
            )
            .unwrap();
        device.wait_for_fences(&[fence], true, u64::MAX).unwrap();
        device.reset_fences(&[fence]).unwrap();
        device.queue_wait_idle(queue).unwrap();
        device
            .reset_command_pool(pool, vk::CommandPoolResetFlags::empty())
            .unwrap();
        device
            .begin_command_buffer(commands[0], &vk::CommandBufferBeginInfo::default())
            .unwrap();
        device.cmd_fill_buffer(commands[0], buffer, 0, 256, 0x12345678);
        device.end_command_buffer(commands[0]).unwrap();
        device
            .queue_submit(
                queue,
                &[vk::SubmitInfo::default().command_buffers(&commands[..1])],
                vk::Fence::null(),
            )
            .unwrap();
        device.queue_wait_idle(queue).unwrap();
        device.destroy_pipeline_layout(layout, None);
        device.destroy_buffer(buffer, None);
        device.free_memory(memory, None);
        device.free_command_buffers(pool, &commands[..1]);
        device.destroy_command_pool(pool, None);
        device.destroy_fence(fence, None);
        device.destroy_semaphore(semaphore, None);
        device.destroy_device(None);
        instance.destroy_instance(None);
        let db =
            occam_vk_store::Store::read(std::env::var_os("OCCAM_DB").expect("OCCAM_DB")).unwrap();
        let mut q = db
            .db
            .prepare("SELECT kind,payload FROM events ORDER BY id")
            .unwrap();
        let rows = q
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect::<Vec<_>>();
        let pushes = rows
            .iter()
            .filter(|(k, _)| k == "vkCmdPushConstants")
            .collect::<Vec<_>>();
        assert_eq!(pushes.len(), 1);
        let push: serde_json::Value = serde_json::from_str(&pushes[0].1).unwrap();
        assert_eq!(
            db.get_blob(push["bytes"].as_str().unwrap()).unwrap(),
            [42u8; 16]
        );
        let submits = rows
            .iter()
            .filter(|(k, _)| k == "vkQueueSubmit")
            .map(|(_, p)| serde_json::from_str::<serde_json::Value>(p).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(submits.len(), 2);
        assert_eq!(submits[0]["batches"][0]["commands"][0]["generation"], 1);
        assert_eq!(submits[1]["batches"][0]["commands"][0]["generation"], 2);
        assert_ne!(
            submits[0]["batches"][0]["commands"][0]["events"],
            submits[1]["batches"][0]["commands"][0]["events"]
        );
        assert!(rows.iter().any(|(k, _)| k == "vkCreateBuffer"));
        assert!(rows.iter().any(|(k, _)| k == "vkCreateSemaphore"));
        assert!(rows.iter().any(|(k, _)| k == "vkCreateFence"));
        assert!(rows.iter().any(|(k, _)| k == "vkResetFences"));
        assert!(rows.iter().any(|(k, _)| k == "vkBindBufferMemory"));
        println!(
            "PASS: real Vulkan resource forwarding, stored push bytes, two command generations and submitted stream references"
        );
    }
}
