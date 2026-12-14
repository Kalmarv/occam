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
        device
            .begin_command_buffer(commands[0], &vk::CommandBufferBeginInfo::default())
            .unwrap();
        device.cmd_set_line_width(commands[0], 1.0);
        device.end_command_buffer(commands[0]).unwrap();
        device
            .queue_submit(
                queue,
                &[vk::SubmitInfo::default().command_buffers(&commands[..1])],
                vk::Fence::null(),
            )
            .unwrap();
        device.queue_wait_idle(queue).unwrap();
        device.free_command_buffers(pool, &commands[..1]);
        device.destroy_command_pool(pool, None);
        device.destroy_device(None);
        instance.destroy_instance(None);
        println!(
            "PASS: explicit layer instance/device/queue2/command allocation/submit/wait/free/pool destroy"
        );
    }
}
