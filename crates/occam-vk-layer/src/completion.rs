//! Deferred readback completion. Never waits in submit/poll paths.
//! Call before_submit before the application's downstream submit, defer for each
//! owner's immutable readback snapshot after success, then submitted once.
use ash::vk::{self, Handle};
use std::{
    collections::{HashMap, HashSet},
    sync::{Mutex, MutexGuard, OnceLock},
};

type Recording = (u64, u64);
type Callback = Box<dyn FnOnce(Result<(), &'static str>) + Send>;
struct Job {
    recordings: Vec<Recording>,
    callback: Callback,
}
struct Batch {
    device: vk::Device,
    fence: Option<vk::Fence>,
    jobs: Vec<Job>,
    error: Option<&'static str>,
    recordings: Vec<Recording>,
}
#[derive(Default)]
struct State {
    generations: HashMap<u64, u64>,
    active: HashMap<Recording, usize>,
    invalid: HashSet<Recording>,
    deferred: HashMap<u64, Vec<Job>>,
    batches: Vec<Batch>,
}
fn state() -> MutexGuard<'static, State> {
    static STATE: OnceLock<Mutex<State>> = OnceLock::new();
    STATE
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}
// Serialize host reads with before_submit, including across different queues.
// A repeated recording is marked invalid before its GPU writes can be submitted.
fn operation() -> MutexGuard<'static, ()> {
    static OP: Mutex<()> = Mutex::new(());
    OP.lock().unwrap_or_else(|p| p.into_inner())
}
fn recordings(s: &State, commands: &[vk::CommandBuffer]) -> Vec<Recording> {
    commands
        .iter()
        .map(|c| (c.as_raw(), *s.generations.get(&c.as_raw()).unwrap_or(&0)))
        .collect()
}
/// Call before forwarding the application's submit. Nonblocking. Duplicate
/// recordings (including simultaneous-use and duplicate entries in one submit)
/// invalidate all outstanding readbacks using the same staging generation.
/// A failed application submit may conservatively invalidate a checkpoint.
pub fn before_submit(queue: vk::Queue, commands: &[vk::CommandBuffer]) {
    let _op = operation();
    if let Some(d) = crate::queue_dispatch(queue) {
        poll_inner(d.table.handle());
    }
    let mut s = state();
    for key in recordings(&s, commands) {
        let count = s.active.entry(key).or_default();
        *count += 1;
        if *count > 1 {
            s.invalid.insert(key);
        }
    }
}
/// Snapshot metadata and retain Arc staging in the closure. It must only read
/// GPU memory on Ok, emit an explicit gap on Err, and never call this scheduler.
pub fn defer(
    queue: vk::Queue,
    commands: &[vk::CommandBuffer],
    job: impl FnOnce(Result<(), &'static str>) + Send + 'static,
) {
    let mut s = state();
    let recordings = recordings(&s, commands);
    s.deferred.entry(queue.as_raw()).or_default().push(Job {
        recordings,
        callback: Box::new(job),
    });
}
/// Arm all queued jobs once after successful original submission and defer calls.
/// Caller still owns Vulkan's application queue external synchronization here.
/// The zero-submit fence follows prior queue work without waiting on the host.
pub fn submitted(queue: vk::Queue, commands: &[vk::CommandBuffer]) {
    let _op = operation();
    let keys = recordings(&state(), commands);
    let jobs = state().deferred.remove(&queue.as_raw()).unwrap_or_default();
    if jobs.is_empty() {
        release(&keys);
        return;
    }
    let Some(d) = crate::queue_dispatch(queue) else {
        for job in jobs {
            (job.callback)(Err("completion queue has no dispatch mapping"));
        }
        release(&keys);
        return;
    };
    let device = d.table.handle();
    let (fence, error) = unsafe {
        match d.table.create_fence(&vk::FenceCreateInfo::default(), None) {
            Ok(fence) => {
                match d.table.queue_submit(queue, &[], fence) {
                    Ok(()) => (Some(fence), None),
                    Err(_) => {
                        d.table.destroy_fence(fence, None);
                        (None,Some("private completion fence submit failed; checkpoint cannot be proven"))
                    }
                }
            }
            Err(_) => (
                None,
                Some("private completion fence allocation failed; checkpoint cannot be proven"),
            ),
        }
    };
    // Failed markers retain all allocations until device teardown. Original work
    // may still be pending, so an error cannot immediately release their Arcs.
    state().batches.push(Batch {
        device,
        fence,
        jobs,
        error,
        recordings: keys,
    });
}
/// Nonblocking; useful after host waits, queue idle, and before command recycling.
pub fn poll(device: vk::Device) {
    let _op = operation();
    poll_inner(device);
}
fn poll_inner(device: vk::Device) {
    let Some(d) = crate::device_dispatch(device) else {
        return;
    };
    let mut ready = Vec::new();
    {
        let mut s = state();
        let mut i = 0;
        while i < s.batches.len() {
            let b = &s.batches[i];
            if b.device == device
                && b.fence
                    .is_some_and(|f| unsafe { d.table.get_fence_status(f) == Ok(true) })
            {
                ready.push(s.batches.remove(i));
            } else {
                i += 1;
            }
        }
    }
    for b in ready {
        finish(b);
    }
}
fn finish(batch: Batch) {
    if let Some(fence) = batch.fence {
        if let Some(d) = crate::device_dispatch(batch.device) {
            unsafe {
                d.table.destroy_fence(fence, None);
            }
        }
    }
    for job in batch.jobs {
        let error = batch.error.or_else(|| {
            let s = state();
            job.recordings
                .iter()
                .any(|r| s.invalid.contains(r))
                .then_some(
                    "recording submitted more than once; checkpoint staging may be overwritten",
                )
        });
        (job.callback)(error.map_or(Ok(()), Err));
    }
    release(&batch.recordings);
}
fn release(keys: &[Recording]) {
    let mut s = state();
    for key in keys {
        if let Some(count) = s.active.get_mut(key) {
            *count -= 1;
            if *count == 0 {
                s.active.remove(key);
                s.invalid.remove(key);
            }
        }
    }
}
/// Undo the reservation if the original application submit failed.
pub fn submission_failed(_queue: vk::Queue, commands: &[vk::CommandBuffer]) {
    let _op = operation();
    let keys = recordings(&state(), commands);
    release(&keys);
}
/// Call after successful begin/reset, before an owner discards its old map refs.
/// Deferred jobs retain the old generation, so a fresh recording cannot alias it.
pub fn recording_reset(command: vk::CommandBuffer) {
    let _op = operation();
    if let Some(d) = crate::command_dispatch(command) {
        poll_inner(d.table.handle());
    }
    let mut s = state();
    let generation = s.generations.entry(command.as_raw()).or_default();
    *generation = generation.wrapping_add(1);
}
/// Device destruction is the sole internal blocking drain. Vulkan already
/// requires the application to finish device work before destroying its device.
/// This also finishes our trailing private markers while the device is alive.
pub fn device_destroyed(device: vk::Device) {
    let _op = operation();
    let Some(d) = crate::device_dispatch(device) else {
        return;
    };
    let needs_drain = state().batches.iter().any(|b| b.device == device);
    if !needs_drain {
        return;
    }
    let idle = unsafe { d.table.device_wait_idle() }.is_ok();
    let batches = {
        let mut s = state();
        let mut result = Vec::new();
        let mut i = 0;
        while i < s.batches.len() {
            if s.batches[i].device == device {
                result.push(s.batches.remove(i));
            } else {
                i += 1;
            }
        }
        result
    };
    for mut b in batches {
        if !idle {
            b.error = Some("device teardown could not establish GPU completion");
        }
        finish(b);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        ffi::{c_char, c_void, CStr},
        sync::{
            atomic::{AtomicBool, AtomicUsize, Ordering},
            Arc,
        },
    };
    static READY: AtomicBool = AtomicBool::new(false);
    static FAIL: AtomicBool = AtomicBool::new(false);
    static FENCES: AtomicUsize = AtomicUsize::new(1);
    static WAITS: AtomicUsize = AtomicUsize::new(0);
    unsafe extern "system" fn create(
        _: vk::Device,
        _: *const vk::FenceCreateInfo,
        _: *const vk::AllocationCallbacks,
        out: *mut vk::Fence,
    ) -> vk::Result {
        if FAIL.load(Ordering::SeqCst) {
            return vk::Result::ERROR_OUT_OF_HOST_MEMORY;
        }
        *out = vk::Fence::from_raw(FENCES.fetch_add(1, Ordering::SeqCst) as u64);
        vk::Result::SUCCESS
    }
    unsafe extern "system" fn destroy(
        _: vk::Device,
        _: vk::Fence,
        _: *const vk::AllocationCallbacks,
    ) {
    }
    unsafe extern "system" fn status(_: vk::Device, _: vk::Fence) -> vk::Result {
        if READY.load(Ordering::SeqCst) {
            vk::Result::SUCCESS
        } else {
            vk::Result::NOT_READY
        }
    }
    unsafe extern "system" fn submit(
        _: vk::Queue,
        count: u32,
        _: *const vk::SubmitInfo,
        fence: vk::Fence,
    ) -> vk::Result {
        assert_eq!(count, 0);
        assert_ne!(fence, vk::Fence::null());
        vk::Result::SUCCESS
    }
    unsafe extern "system" fn idle(_: vk::Device) -> vk::Result {
        WAITS.fetch_add(1, Ordering::SeqCst);
        vk::Result::SUCCESS
    }
    unsafe extern "system" fn gdpa(_: vk::Device, _: *const c_char) -> vk::PFN_vkVoidFunction {
        None
    }
    fn mock_proc(name: &CStr) -> *const c_void {
        match name.to_bytes() {
            b"vkCreateFence" => create as *const c_void,
            b"vkDestroyFence" => destroy as *const c_void,
            b"vkGetFenceStatus" => status as *const c_void,
            b"vkQueueSubmit" => submit as *const c_void,
            b"vkDeviceWaitIdle" => idle as *const c_void,
            _ => std::ptr::null(),
        }
    }
    #[test]
    fn completion_is_nonblocking_retains_staging_rejects_overlap_and_allows_sequential_reuse() {
        let device = vk::Device::from_raw(0x20001);
        let queue = vk::Queue::from_raw(0x20002);
        let cmd = vk::CommandBuffer::from_raw(0x20003);
        let dispatch = unsafe {
            crate::DeviceDispatch {
                table: ash::Device::load_with(mock_proc, device),
                instance: ash::Instance::load_with(|_| std::ptr::null(), vk::Instance::null()),
                physical_device: vk::PhysicalDevice::null(),
                gdpa,
            }
        };
        {
            let mut r = crate::registry();
            r.devices.insert(device.as_raw(), Arc::new(dispatch));
            r.queues.insert(queue.as_raw(), device.as_raw());
            r.commands.insert(cmd.as_raw(), (device.as_raw(), 0));
        }
        let results = Arc::new(Mutex::new(Vec::new()));
        let retained = Arc::new(());
        let enqueue = |tag| {
            let results = results.clone();
            let retained = retained.clone();
            defer(queue, &[cmd], move |r| {
                let _hold = retained;
                results.lock().unwrap().push((tag, r.is_ok()));
            });
            submitted(queue, &[cmd]);
        };
        before_submit(queue, &[cmd]);
        enqueue(1);
        poll(device);
        assert!(results.lock().unwrap().is_empty());
        assert_eq!(Arc::strong_count(&retained), 2);
        assert_eq!(WAITS.load(Ordering::SeqCst), 0);
        before_submit(queue, &[cmd]);
        enqueue(2);
        poll(device);
        assert!(results.lock().unwrap().is_empty());
        READY.store(true, Ordering::SeqCst);
        poll(device);
        assert_eq!(*results.lock().unwrap(), vec![(1, false), (2, false)]);
        assert_eq!(Arc::strong_count(&retained), 1);
        before_submit(queue, &[cmd]);
        enqueue(3);
        poll(device);
        before_submit(queue, &[cmd]);
        enqueue(4);
        poll(device);
        assert_eq!(
            *results.lock().unwrap(),
            vec![(1, false), (2, false), (3, true), (4, true)]
        );
        // An unsuccessful application submission does not permanently reserve a recording.
        before_submit(queue, &[cmd]);
        submission_failed(queue, &[cmd]);
        before_submit(queue, &[cmd]);
        enqueue(5);
        poll(device);
        assert_eq!(results.lock().unwrap().last(), Some(&(5, true)));
        // Fence creation failure holds resources until explicit device teardown.
        FAIL.store(true, Ordering::SeqCst);
        before_submit(queue, &[cmd]);
        enqueue(6);
        poll(device);
        assert_eq!(Arc::strong_count(&retained), 2);
        assert_eq!(WAITS.load(Ordering::SeqCst), 0);
        device_destroyed(device);
        assert_eq!(results.lock().unwrap().last(), Some(&(6, false)));
        assert_eq!(Arc::strong_count(&retained), 1);
        assert_eq!(WAITS.load(Ordering::SeqCst), 1);
        {
            let mut r = crate::registry();
            r.devices.remove(&device.as_raw());
            r.queues.remove(&queue.as_raw());
            r.commands.remove(&cmd.as_raw());
        }
    }

    #[test]
    #[ignore = "requires a live Vulkan 1.3 device"]
    fn sync2_future_timeline_signal_returns_without_host_wait() {
        unsafe {
            let entry = ash::Entry::load().unwrap();
            let app = vk::ApplicationInfo::default().api_version(vk::API_VERSION_1_3);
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
            let mut timeline =
                vk::PhysicalDeviceTimelineSemaphoreFeatures::default().timeline_semaphore(true);
            let mut sync2 =
                vk::PhysicalDeviceSynchronization2Features::default().synchronization2(true);
            let device = instance
                .create_device(
                    physical,
                    &vk::DeviceCreateInfo::default()
                        .queue_create_infos(&queues)
                        .push_next(&mut timeline)
                        .push_next(&mut sync2),
                    None,
                )
                .unwrap();
            let queue = device.get_device_queue(family, 0);
            let handle = device.handle();
            {
                let mut r = crate::registry();
                r.devices.insert(
                    handle.as_raw(),
                    Arc::new(crate::DeviceDispatch {
                        table: device.clone(),
                        instance: instance.clone(),
                        physical_device: physical,
                        gdpa: instance.fp_v1_0().get_device_proc_addr,
                    }),
                );
                r.queues.insert(queue.as_raw(), handle.as_raw());
            }
            let mut ty =
                vk::SemaphoreTypeCreateInfo::default().semaphore_type(vk::SemaphoreType::TIMELINE);
            let semaphore = device
                .create_semaphore(&vk::SemaphoreCreateInfo::default().push_next(&mut ty), None)
                .unwrap();
            let fence = device
                .create_fence(&vk::FenceCreateInfo::default(), None)
                .unwrap();
            let waits = [vk::SemaphoreSubmitInfo::default()
                .semaphore(semaphore)
                .value(1)
                .stage_mask(vk::PipelineStageFlags2::ALL_COMMANDS)];
            let called = Arc::new(AtomicBool::new(false));
            let result = called.clone();
            let started = std::time::Instant::now();
            before_submit(queue, &[]);
            device
                .queue_submit2(
                    queue,
                    &[vk::SubmitInfo2::default().wait_semaphore_infos(&waits)],
                    fence,
                )
                .unwrap();
            defer(queue, &[], move |r| {
                assert!(r.is_ok());
                result.store(true, Ordering::SeqCst);
            });
            submitted(queue, &[]);
            poll(handle);
            assert!(!called.load(Ordering::SeqCst));
            assert!(started.elapsed() < std::time::Duration::from_secs(2));
            // The same host thread reaches the signal: an inline queue wait would deadlock above.
            device
                .signal_semaphore(
                    &vk::SemaphoreSignalInfo::default()
                        .semaphore(semaphore)
                        .value(1),
                )
                .unwrap();
            device
                .wait_for_fences(&[fence], true, 2_000_000_000)
                .unwrap();
            device.queue_wait_idle(queue).unwrap();
            poll(handle);
            assert!(called.load(Ordering::SeqCst));
            device.destroy_fence(fence, None);
            device.destroy_semaphore(semaphore, None);
            {
                let mut r = crate::registry();
                r.devices.remove(&handle.as_raw());
                r.queues.remove(&queue.as_raw());
            }
            device.destroy_device(None);
            instance.destroy_instance(None);
        }
    }
}
