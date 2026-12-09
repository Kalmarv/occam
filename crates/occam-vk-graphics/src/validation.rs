use anyhow::Result;
use ash::vk;
use std::{
    ffi::{c_void, CStr},
    sync::atomic::{AtomicBool, Ordering},
};

pub(super) struct Validation {
    loader: ash::ext::debug_utils::Instance,
    messenger: vk::DebugUtilsMessengerEXT,
    failed: Box<AtomicBool>,
}
unsafe extern "system" fn callback(
    severity: vk::DebugUtilsMessageSeverityFlagsEXT,
    _kind: vk::DebugUtilsMessageTypeFlagsEXT,
    data: *const vk::DebugUtilsMessengerCallbackDataEXT,
    user: *mut c_void,
) -> vk::Bool32 {
    if severity.contains(vk::DebugUtilsMessageSeverityFlagsEXT::ERROR) {
        (*user.cast::<AtomicBool>()).store(true, Ordering::Relaxed);
        if let Some(data) = data.as_ref() {
            if !data.p_message.is_null() {
                eprintln!(
                    "Signum Vulkan validation: {}",
                    CStr::from_ptr(data.p_message).to_string_lossy()
                );
            }
        }
    }
    vk::FALSE
}
impl Validation {
    pub unsafe fn new(entry: &ash::Entry, instance: &ash::Instance) -> Result<Self> {
        let failed = Box::new(AtomicBool::new(false));
        let loader = ash::ext::debug_utils::Instance::new(entry, instance);
        let info = vk::DebugUtilsMessengerCreateInfoEXT::default()
            .message_severity(vk::DebugUtilsMessageSeverityFlagsEXT::ERROR)
            .message_type(
                vk::DebugUtilsMessageTypeFlagsEXT::VALIDATION
                    | vk::DebugUtilsMessageTypeFlagsEXT::GENERAL
                    | vk::DebugUtilsMessageTypeFlagsEXT::PERFORMANCE,
            )
            .pfn_user_callback(Some(callback))
            .user_data((&*failed as *const AtomicBool).cast_mut().cast());
        let messenger = loader.create_debug_utils_messenger(&info, None)?;
        Ok(Self {
            loader,
            messenger,
            failed,
        })
    }
    pub fn check(&self) -> Result<()> {
        anyhow::ensure!(
            !self.failed.load(Ordering::Relaxed),
            "Vulkan validation reported an error"
        );
        Ok(())
    }
}
impl Drop for Validation {
    fn drop(&mut self) {
        unsafe {
            self.loader
                .destroy_debug_utils_messenger(self.messenger, None)
        }
    }
}
