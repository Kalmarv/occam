use crate::{command_dispatch, device_dispatch, queue_dispatch};
use ash::vk::{self, Handle};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    ffi::CStr,
    sync::{Mutex, OnceLock},
};
mod graphics;

#[derive(Default)]
struct CommandState {
    generation: u64,
    recording: bool,
    events: Vec<u64>,
    secondary: Vec<(u64, u64)>,
}
#[derive(Default)]
struct JournalState {
    sequence: u64,
    commands: HashMap<u64, CommandState>,
    generations: HashMap<u64, u64>,
    submissions: HashMap<u64, u64>,
}
fn state() -> &'static Mutex<JournalState> {
    static STATE: OnceLock<Mutex<JournalState>> = OnceLock::new();
    STATE.get_or_init(Default::default)
}
fn lock() -> std::sync::MutexGuard<'static, JournalState> {
    state().lock().unwrap_or_else(|e| e.into_inner())
}

pub(super) fn emit(kind: &str, object: u64, mut payload: Value) {
    let mut s = lock();
    s.sequence += 1;
    let sequence = s.sequence;
    payload["sequence"] = json!(sequence);
    if kind == "vkQueueSubmit" || kind == "vkQueueSubmit2" {
        s.submissions.insert(object, sequence);
    }
    if kind.starts_with("vkCmd") || (kind == "gap" && s.commands.contains_key(&object)) {
        if let Some(cmd) = s.commands.get_mut(&object) {
            payload["command_buffer"] = json!(object);
            payload["generation"] = json!(cmd.generation);
            payload["recording"] = json!(cmd.recording);
            cmd.events.push(sequence);
            if kind == "vkCmdExecuteCommands" {
                if let Some(refs) = payload["secondary"].as_array() {
                    for r in refs {
                        if let (Some(cb), Some(generation)) =
                            (r["command_buffer"].as_u64(), r["generation"].as_u64())
                        {
                            cmd.secondary.push((cb, generation));
                        }
                    }
                }
            }
        }
    }
    write_event(kind, object, &payload);
    drop(s);
    compute::observe(kind, object, &payload);
    #[cfg(feature = "descriptor-capture")]
    {
        descriptors::observe(kind, object, &payload);
    }
}
pub(super) fn blob(bytes: &[u8]) -> String {
    write_blob(bytes)
}
pub fn command_buffers_allocated(_device: vk::Device, buffers: &[vk::CommandBuffer]) {
    let mut s = lock();
    for b in buffers {
        s.commands.insert(b.as_raw(), CommandState::default());
    }
}
pub fn command_buffers_freed(buffers: &[vk::CommandBuffer]) {
    for b in buffers {
        reset_capture(*b);
    }
    compute::command_buffers_freed(buffers);
    let mut s = lock();
    for b in buffers {
        s.commands.remove(&b.as_raw());
    }
}
pub fn device_created(device: vk::Device) {
    device_created_record(device, None);
}
pub unsafe fn device_created_with_info(device: vk::Device, info: &vk::DeviceCreateInfo<'_>) {
    device_created_record(device, Some(device_features::requested(info)));
}
fn device_created_record(device: vk::Device, enabled_features: Option<Value>) {
    if let Some(ctx) = device_dispatch(device) {
        let p = unsafe {
            ctx.instance
                .get_physical_device_properties(ctx.physical_device)
        };
        let identity = unsafe { device_identity(&ctx) };
        emit(
            "vkCreateDevice",
            device.as_raw(),
            json!({"enabled_features":enabled_features,"identity":identity,"physical_device":ctx.physical_device.as_raw(),"vendor_id":p.vendor_id,"device_id":p.device_id,"driver_version":p.driver_version,"api_version":p.api_version,"device_name":unsafe{text(p.device_name.as_ptr())},"pipeline_cache_uuid":p.pipeline_cache_uuid,"capture_phase":"pre_arm","gap":"generic journal does not infer shader resource access or snapshot all GPU memory"}),
        );
    }
}
pub fn device_destroyed(device: vk::Device) {
    present::device_destroyed(device);
    #[cfg(feature = "descriptor-capture")]
    descriptors::device_destroyed(device);
    emit("vkDestroyDevice", device.as_raw(), json!({}));
}
unsafe fn slice<'a, T>(p: *const T, n: u32) -> &'a [T] {
    if n == 0 || p.is_null() {
        &[]
    } else {
        std::slice::from_raw_parts(p, n as usize)
    }
}
unsafe fn bytes<'a>(p: *const std::ffi::c_void, n: usize) -> &'a [u8] {
    if n == 0 || p.is_null() {
        &[]
    } else {
        std::slice::from_raw_parts(p.cast(), n)
    }
}
unsafe fn text(p: *const std::ffi::c_char) -> String {
    if p.is_null() {
        String::new()
    } else {
        CStr::from_ptr(p).to_string_lossy().into_owned()
    }
}
fn gap(object: u64, reason: &str) {
    emit("gap", object, json!({"reason":reason}));
}
unsafe fn pnext_gap(object: u64, mut p: *const std::ffi::c_void) {
    if p.is_null() {
        return;
    }
    let mut types = Vec::new();
    let mut seen = std::collections::HashSet::new();
    while !p.is_null() && types.len() < 64 {
        if !seen.insert(p as usize) {
            break;
        }
        let b = &*p.cast::<vk::BaseInStructure<'_>>();
        types.push(b.s_type.as_raw());
        p = b.p_next.cast();
    }
    emit(
        "gap",
        object,
        json!({"reason":"unsupported pNext chain; replay must not assume base create-info is complete","s_types":types,"truncated_or_cycle":!p.is_null()}),
    );
}

fn execution_refs(buffers: &[vk::CommandBuffer]) -> Value {
    let s = lock();
    json!(buffers
        .iter()
        .map(|b| match s.commands.get(&b.as_raw()) {
            Some(c) =>
                json!({"command_buffer":b.as_raw(),"generation":c.generation,"events":c.events}),
            None => json!({"command_buffer":b.as_raw(),"gap":"unknown command buffer"}),
        })
        .collect::<Vec<_>>())
}
fn store() -> &'static Mutex<Option<occam_vk_store::Store>> {
    static DB: OnceLock<Mutex<Option<occam_vk_store::Store>>> = OnceLock::new();
    DB.get_or_init(|| {
        Mutex::new(std::env::var_os("OCCAM_DB").or_else(|| std::env::var_os("SIGNUM_DB")).and_then(|path| {
            let path = std::path::PathBuf::from(path);
            let result = if path.exists() {
                occam_vk_store::Store::open(&path)
            } else {
                occam_vk_store::Store::create(&path).or_else(|_| occam_vk_store::Store::open(&path))
            };
            match result {
                Ok(db) => Some(db),
                Err(e) => {
                    eprintln!("Signum journal database: {e:#}");
                    None
                }
            }
        }))
    })
}
fn write_event(kind: &str, object: u64, payload: &Value) {
    let mut payload = payload.clone();
    if !capture_healthy() {
        payload["journal_degraded"] = json!(true);
        payload["journal_gap"] = json!("earlier journal event/blob persistence failed");
    }
    if let Some(db) = store().lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        if let Err(e) = db.event(kind, object, &payload) {
            DEGRADED.store(true, std::sync::atomic::Ordering::SeqCst);
            eprintln!("Signum journal event {kind}: {e:#}");
        }
    }
}
fn write_blob(bytes: &[u8]) -> String {
    if let Some(db) = store().lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        match db.blob(bytes) {
            Ok(key) => return key,
            Err(e) => {
                DEGRADED.store(true, std::sync::atomic::Ordering::SeqCst);
                eprintln!("Signum journal blob: {e:#}");
            }
        }
    }
    String::new()
}
pub fn unsupported_command(command: vk::CommandBuffer, name: &str) {
    emit(
        "vkCmdUnsupported",
        command.as_raw(),
        json!({"api":name,"gap":"unsupported command semantics"}),
    );
}
pub fn unsupported_proc(name: &str) {
    emit(
        "gap",
        0,
        json!({"phase":"proc_lookup","api":name,"reason":"procedure requested outside supported interception registry; invocation unobserved"}),
    );
}
pub fn unsupported_queue(queue: vk::Queue, name: &str) {
    emit(
        "unsupported_queue",
        queue.as_raw(),
        json!({"api":name,"gap":"unsupported queue semantics"}),
    );
}
pub(super) fn sequence() -> u64 {
    lock().sequence
}
mod compute;
mod core;
#[cfg(feature = "descriptor-capture")]
mod descriptors;
mod device_features;
mod metadata;
mod present;
mod sync;
use metadata::*;
pub fn resolve(name: &CStr) -> vk::PFN_vkVoidFunction {
    core::resolve(name)
        .or_else(|| sync::resolve(name))
        .or_else(|| graphics::resolve(name))
        .or_else(|| present::resolve(name))
}

fn reset_capture(cmd: vk::CommandBuffer) {
    crate::completion::recording_reset(cmd);
    graphics::reset(cmd);
    compute::command_buffers_freed(&[cmd]);
    present::reset(cmd);
    #[cfg(feature = "descriptor-capture")]
    {
        descriptors::reset_command(cmd);
    }
}
trait SubmitCommands {
    unsafe fn command_buffers(&self) -> Vec<vk::CommandBuffer>;
}
impl SubmitCommands for vk::SubmitInfo<'_> {
    unsafe fn command_buffers(&self) -> Vec<vk::CommandBuffer> {
        slice(self.p_command_buffers, self.command_buffer_count).to_vec()
    }
}
impl SubmitCommands for vk::SubmitInfo2<'_> {
    unsafe fn command_buffers(&self) -> Vec<vk::CommandBuffer> {
        slice(self.p_command_buffer_infos, self.command_buffer_info_count)
            .iter()
            .map(|c| c.command_buffer)
            .collect()
    }
}
unsafe fn submit_commands(i: &impl SubmitCommands) -> Vec<vk::CommandBuffer> {
    i.command_buffers()
}

fn expanded_commands(commands: &[vk::CommandBuffer]) -> Vec<vk::CommandBuffer> {
    let s = lock();
    let mut result = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut pending = commands.to_vec();
    while let Some(cmd) = pending.pop() {
        if !seen.insert(cmd.as_raw()) {
            continue;
        }
        result.push(cmd);
        if let Some(c) = s.commands.get(&cmd.as_raw()) {
            for (cb, _) in &c.secondary {
                pending.push(vk::CommandBuffer::from_raw(*cb));
            }
        }
    }
    result
}

fn begin_generation(cmd: vk::CommandBuffer) {
    let mut s = lock();
    let next = s.generations.entry(cmd.as_raw()).or_default();
    *next += 1;
    let generation = *next;
    let c = s.commands.entry(cmd.as_raw()).or_default();
    c.generation = generation;
    c.recording = true;
    c.events.clear();
    c.secondary.clear();
}

unsafe fn device_identity(ctx: &crate::DeviceDispatch) -> Value {
    let Some(proc) =
        crate::next_instance_proc(ctx.instance.handle(), c"vkGetPhysicalDeviceProperties2")
    else {
        return json!({"gap":"physical device UUID query unavailable"});
    };
    let call: vk::PFN_vkGetPhysicalDeviceProperties2 = std::mem::transmute(proc);
    let mut ids = vk::PhysicalDeviceIDProperties::default();
    let mut driver = vk::PhysicalDeviceDriverProperties::default();
    let mut props = vk::PhysicalDeviceProperties2::default().push_next(&mut ids);
    let api = ctx
        .instance
        .get_physical_device_properties(ctx.physical_device)
        .api_version;
    if api >= vk::API_VERSION_1_2 {
        props = props.push_next(&mut driver);
    }
    call(ctx.physical_device, &mut props);
    json!({"device_uuid":ids.device_uuid,"driver_uuid":ids.driver_uuid,"device_luid":ids.device_luid,"device_luid_valid":ids.device_luid_valid,"driver_name":text(driver.driver_name.as_ptr()),"driver_info":text(driver.driver_info.as_ptr()),"driver_id":driver.driver_id.as_raw()})
}
/// A registry-known host mutation was actually invoked, rather than merely queried.
pub fn unsupported_host(device: vk::Device, name: &str) {
    emit(
        "unsupported_host",
        device.as_raw(),
        json!({"api":name,"gap":"unsupported host mutation semantics"}),
    );
}

static DEGRADED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub(super) fn capture_healthy() -> bool {
    !DEGRADED.load(std::sync::atomic::Ordering::SeqCst)
}
pub(super) fn submission_sequence(queue: vk::Queue) -> u64 {
    lock()
        .submissions
        .get(&queue.as_raw())
        .copied()
        .unwrap_or(0)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failed_event_persistence_permanently_marks_following_events() {
        let path = std::env::temp_dir().join(format!(
            "signum-journal-failure-{}.sqlite",
            std::process::id()
        ));
        // Unique path per process, with no reliance on the user's capture settings.
        let _ = std::fs::remove_file(&path);
        let db = occam_vk_store::Store::create(&path).unwrap();
        db.db.execute_batch("CREATE TRIGGER inject_failure BEFORE INSERT ON events WHEN NEW.kind='fault' BEGIN SELECT RAISE(FAIL,'injected journal failure'); END;").unwrap();
        *store().lock().unwrap() = Some(db);
        write_event("fault", 0, &json!({"sequence":1}));
        assert!(!capture_healthy());
        write_event("after_fault", 0, &json!({"sequence":2}));
        let held = store().lock().unwrap();
        let payload: String = held
            .as_ref()
            .unwrap()
            .db
            .query_row(
                "SELECT payload FROM events WHERE kind='after_fault'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&payload).unwrap()["journal_degraded"],
            true
        );
        drop(held);
        *store().lock().unwrap() = None;
        DEGRADED.store(false, std::sync::atomic::Ordering::SeqCst);
        let _ = std::fs::remove_file(path);
    }
}
