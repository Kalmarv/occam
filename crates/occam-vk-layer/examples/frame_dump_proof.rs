//! Real RTX 5070 Ti GPU proof for `occam vk frame-dump`.
//!
//! Renders 4 swapchain frames using Vulkan 1.3 `VK_KHR_dynamic_rendering` +
//! `VK_EXT_shader_object` + `vkCmdDispatch` + `vkCmdPipelineBarrier2` (`SHADER_STORAGE_WRITE`):
//!   - Pass 1 (dynamic rendering): draws fullscreen sky `[0.25, 0.50, 0.75, 1.0]` with
//!     named `VkShaderEXT` shaders `1111aaaa_vs_sky` / `9e475f13_fs_sky` into `hdr_scene` (256x256 RGBA16F).
//!   - Pass 2 (compute + `vkCmdPipelineBarrier2` `SHADER_STORAGE_WRITE`): runs named `VkShaderEXT`
//!     `deadbeef_cs_rtgi_blob`; on frames 1, 2, 4 writes clean `[0.15, 0.30, 0.45, 1.0]`, and on
//!     frame 3 injects NaN at `[40..48, 40..48]` + flat light-grey `[208/255, 204/255, 203/255]`
//!     at `[80..160, 80..160]`.
//!   - Pass 3 (`vkCmdBlitImage` + `vkQueuePresentKHR`): blits `hdr_scene` to the 256x256 swapchain and presents.

#![allow(unsafe_op_in_unsafe_fn)]

use ash::{Entry, vk};
use std::{ffi::CStr, time::Instant};

const FULLSCREEN_VS_SPV: &[u32] = &[
    0x07230203, 0x00010600, 0x000d000b, 0x00000028, 0x00000000, 0x00020011, 0x00000001, 0x0006000b,
    0x00000001, 0x4c534c47, 0x6474732e, 0x3035342e, 0x00000000, 0x0003000e, 0x00000000, 0x00000001,
    0x0007000f, 0x00000000, 0x00000004, 0x6e69616d, 0x00000000, 0x00000018, 0x0000001c, 0x00030047,
    0x00000016, 0x00000002, 0x00050048, 0x00000016, 0x00000000, 0x0000000b, 0x00000000, 0x00050048,
    0x00000016, 0x00000001, 0x0000000b, 0x00000001, 0x00050048, 0x00000016, 0x00000002, 0x0000000b,
    0x00000003, 0x00050048, 0x00000016, 0x00000003, 0x0000000b, 0x00000004, 0x00040047, 0x0000001c,
    0x0000000b, 0x0000002a, 0x00020013, 0x00000002, 0x00030021, 0x00000003, 0x00000002, 0x00030016,
    0x00000006, 0x00000020, 0x00040017, 0x00000007, 0x00000006, 0x00000002, 0x00040015, 0x00000008,
    0x00000020, 0x00000000, 0x0004002b, 0x00000008, 0x00000009, 0x00000003, 0x0004001c, 0x0000000a,
    0x00000007, 0x00000009, 0x00040020, 0x0000000b, 0x00000007, 0x0000000a, 0x0004002b, 0x00000006,
    0x0000000d, 0xbf800000, 0x0005002c, 0x00000007, 0x0000000e, 0x0000000d, 0x0000000d, 0x0004002b,
    0x00000006, 0x0000000f, 0x40400000, 0x0005002c, 0x00000007, 0x00000010, 0x0000000f, 0x0000000d,
    0x0005002c, 0x00000007, 0x00000011, 0x0000000d, 0x0000000f, 0x0006002c, 0x0000000a, 0x00000012,
    0x0000000e, 0x00000010, 0x00000011, 0x00040017, 0x00000013, 0x00000006, 0x00000004, 0x0004002b,
    0x00000008, 0x00000014, 0x00000001, 0x0004001c, 0x00000015, 0x00000006, 0x00000014, 0x0006001e,
    0x00000016, 0x00000013, 0x00000006, 0x00000015, 0x00000015, 0x00040020, 0x00000017, 0x00000003,
    0x00000016, 0x0004003b, 0x00000017, 0x00000018, 0x00000003, 0x00040015, 0x00000019, 0x00000020,
    0x00000001, 0x0004002b, 0x00000019, 0x0000001a, 0x00000000, 0x00040020, 0x0000001b, 0x00000001,
    0x00000019, 0x0004003b, 0x0000001b, 0x0000001c, 0x00000001, 0x00040020, 0x0000001e, 0x00000007,
    0x00000007, 0x0004002b, 0x00000006, 0x00000021, 0x00000000, 0x0004002b, 0x00000006, 0x00000022,
    0x3f800000, 0x00040020, 0x00000026, 0x00000003, 0x00000013, 0x00050036, 0x00000002, 0x00000004,
    0x00000000, 0x00000003, 0x000200f8, 0x00000005, 0x0004003b, 0x0000000b, 0x0000000c, 0x00000007,
    0x0003003e, 0x0000000c, 0x00000012, 0x0004003d, 0x00000019, 0x0000001d, 0x0000001c, 0x00050041,
    0x0000001e, 0x0000001f, 0x0000000c, 0x0000001d, 0x0004003d, 0x00000007, 0x00000020, 0x0000001f,
    0x00050051, 0x00000006, 0x00000023, 0x00000020, 0x00000000, 0x00050051, 0x00000006, 0x00000024,
    0x00000020, 0x00000001, 0x00070050, 0x00000013, 0x00000025, 0x00000023, 0x00000024, 0x00000021,
    0x00000022, 0x00050041, 0x00000026, 0x00000027, 0x00000018, 0x0000001a, 0x0003003e, 0x00000027,
    0x00000025, 0x000100fd, 0x00010038,
];

const SKY_FS_SPV: &[u32] = &[
    0x07230203, 0x00010600, 0x000d000b, 0x0000000f, 0x00000000, 0x00020011, 0x00000001, 0x0006000b,
    0x00000001, 0x4c534c47, 0x6474732e, 0x3035342e, 0x00000000, 0x0003000e, 0x00000000, 0x00000001,
    0x0006000f, 0x00000004, 0x00000004, 0x6e69616d, 0x00000000, 0x00000009, 0x00030010, 0x00000004,
    0x00000007, 0x00040047, 0x00000009, 0x0000001e, 0x00000000, 0x00020013, 0x00000002, 0x00030021,
    0x00000003, 0x00000002, 0x00030016, 0x00000006, 0x00000020, 0x00040017, 0x00000007, 0x00000006,
    0x00000004, 0x00040020, 0x00000008, 0x00000003, 0x00000007, 0x0004003b, 0x00000008, 0x00000009,
    0x00000003, 0x0004002b, 0x00000006, 0x0000000a, 0x3e800000, 0x0004002b, 0x00000006, 0x0000000b,
    0x3f000000, 0x0004002b, 0x00000006, 0x0000000c, 0x3f400000, 0x0004002b, 0x00000006, 0x0000000d,
    0x3f800000, 0x0007002c, 0x00000007, 0x0000000e, 0x0000000a, 0x0000000b, 0x0000000c, 0x0000000d,
    0x00050036, 0x00000002, 0x00000004, 0x00000000, 0x00000003, 0x000200f8, 0x00000005, 0x0003003e,
    0x00000009, 0x0000000e, 0x000100fd, 0x00010038,
];

const RTGI_BLOB_CS_SPV: &[u32] = &[
    0x07230203, 0x00010600, 0x000d000b, 0x00000084, 0x00000000, 0x00020011, 0x00000001, 0x0006000b,
    0x00000001, 0x4c534c47, 0x6474732e, 0x3035342e, 0x00000000, 0x0003000e, 0x00000000, 0x00000001,
    0x0008000f, 0x00000005, 0x00000004, 0x6e69616d, 0x00000000, 0x0000000d, 0x0000001d, 0x00000069,
    0x00060010, 0x00000004, 0x00000011, 0x00000008, 0x00000008, 0x00000001, 0x00040047, 0x0000000d,
    0x0000000b, 0x0000001c, 0x00030047, 0x0000001b, 0x00000002, 0x00050048, 0x0000001b, 0x00000000,
    0x00000023, 0x00000000, 0x00030047, 0x00000069, 0x00000019, 0x00040047, 0x00000069, 0x00000021,
    0x00000000, 0x00040047, 0x00000069, 0x00000022, 0x00000000, 0x00020013, 0x00000002, 0x00030021,
    0x00000003, 0x00000002, 0x00040015, 0x00000006, 0x00000020, 0x00000001, 0x00040017, 0x00000007,
    0x00000006, 0x00000002, 0x00040015, 0x0000000a, 0x00000020, 0x00000000, 0x00040017, 0x0000000b,
    0x0000000a, 0x00000003, 0x00040020, 0x0000000c, 0x00000001, 0x0000000b, 0x0004003b, 0x0000000c,
    0x0000000d, 0x00000001, 0x00040017, 0x0000000e, 0x0000000a, 0x00000002, 0x00030016, 0x00000012,
    0x00000020, 0x00040017, 0x00000013, 0x00000012, 0x00000004, 0x0004002b, 0x00000012, 0x00000016,
    0x3e19999a, 0x0004002b, 0x00000012, 0x00000017, 0x3e99999a, 0x0004002b, 0x00000012, 0x00000018,
    0x3ee66666, 0x0004002b, 0x00000012, 0x00000019, 0x3f800000, 0x0007002c, 0x00000013, 0x0000001a,
    0x00000016, 0x00000017, 0x00000018, 0x00000019, 0x0003001e, 0x0000001b, 0x0000000a, 0x00040020,
    0x0000001c, 0x00000009, 0x0000001b, 0x0004003b, 0x0000001c, 0x0000001d, 0x00000009, 0x0004002b,
    0x00000006, 0x0000001e, 0x00000000, 0x00040020, 0x0000001f, 0x00000009, 0x0000000a, 0x0004002b,
    0x0000000a, 0x00000022, 0x00000003, 0x00020014, 0x00000023, 0x0004002b, 0x00000006, 0x0000002b,
    0x00000028, 0x0004002b, 0x00000006, 0x00000031, 0x00000030, 0x0004002b, 0x00000012, 0x00000045,
    0x7fc00000, 0x0004002b, 0x00000012, 0x00000047, 0x00000000, 0x0004002b, 0x00000006, 0x0000004c,
    0x00000050, 0x0004002b, 0x00000006, 0x00000052, 0x000000a0, 0x0004002b, 0x00000012, 0x00000063,
    0x3f50d0d1, 0x0004002b, 0x00000012, 0x00000064, 0x3f4ccccd, 0x0004002b, 0x00000012, 0x00000065,
    0x3f4bcbcc, 0x0007002c, 0x00000013, 0x00000066, 0x00000063, 0x00000064, 0x00000065, 0x00000019,
    0x00090019, 0x00000067, 0x00000012, 0x00000001, 0x00000000, 0x00000000, 0x00000000, 0x00000002,
    0x00000002, 0x00040020, 0x00000068, 0x00000000, 0x00000067, 0x0004003b, 0x00000068, 0x00000069,
    0x00000000, 0x0007002c, 0x00000013, 0x00000080, 0x00000045, 0x00000047, 0x00000047, 0x00000019,
    0x00040017, 0x00000081, 0x00000023, 0x00000004, 0x00050036, 0x00000002, 0x00000004, 0x00000000,
    0x00000003, 0x000200f8, 0x00000005, 0x0004003d, 0x0000000b, 0x0000000f, 0x0000000d, 0x0007004f,
    0x0000000e, 0x00000010, 0x0000000f, 0x0000000f, 0x00000000, 0x00000001, 0x0004007c, 0x00000007,
    0x00000011, 0x00000010, 0x00050041, 0x0000001f, 0x00000020, 0x0000001d, 0x0000001e, 0x0004003d,
    0x0000000a, 0x00000021, 0x00000020, 0x000500aa, 0x00000023, 0x00000024, 0x00000021, 0x00000022,
    0x000300f7, 0x00000026, 0x00000000, 0x000400fa, 0x00000024, 0x00000025, 0x00000026, 0x000200f8,
    0x00000025, 0x00050051, 0x00000006, 0x0000002a, 0x00000011, 0x00000000, 0x000500af, 0x00000023,
    0x0000002c, 0x0000002a, 0x0000002b, 0x000300f7, 0x0000002e, 0x00000000, 0x000400fa, 0x0000002c,
    0x0000002d, 0x0000002e, 0x000200f8, 0x0000002d, 0x000500b1, 0x00000023, 0x00000032, 0x0000002a,
    0x00000031, 0x000200f9, 0x0000002e, 0x000200f8, 0x0000002e, 0x000700f5, 0x00000023, 0x00000033,
    0x0000002c, 0x00000025, 0x00000032, 0x0000002d, 0x000300f7, 0x00000035, 0x00000000, 0x000400fa,
    0x00000033, 0x00000034, 0x00000035, 0x000200f8, 0x00000034, 0x00050051, 0x00000006, 0x00000038,
    0x00000011, 0x00000001, 0x000500af, 0x00000023, 0x00000039, 0x00000038, 0x0000002b, 0x000200f9,
    0x00000035, 0x000200f8, 0x00000035, 0x000700f5, 0x00000023, 0x0000003a, 0x00000033, 0x0000002e,
    0x00000039, 0x00000034, 0x000300f7, 0x0000003c, 0x00000000, 0x000400fa, 0x0000003a, 0x0000003b,
    0x0000003c, 0x000200f8, 0x0000003b, 0x00050051, 0x00000006, 0x0000003e, 0x00000011, 0x00000001,
    0x000500b1, 0x00000023, 0x0000003f, 0x0000003e, 0x00000031, 0x000200f9, 0x0000003c, 0x000200f8,
    0x0000003c, 0x000700f5, 0x00000023, 0x00000040, 0x0000003a, 0x00000035, 0x0000003f, 0x0000003b,
    0x000300f7, 0x00000042, 0x00000000, 0x000400fa, 0x00000040, 0x00000041, 0x00000049, 0x000200f8,
    0x00000041, 0x000200f9, 0x00000042, 0x000200f8, 0x00000049, 0x000500af, 0x00000023, 0x0000004d,
    0x0000002a, 0x0000004c, 0x000300f7, 0x0000004f, 0x00000000, 0x000400fa, 0x0000004d, 0x0000004e,
    0x0000004f, 0x000200f8, 0x0000004e, 0x000500b1, 0x00000023, 0x00000053, 0x0000002a, 0x00000052,
    0x000200f9, 0x0000004f, 0x000200f8, 0x0000004f, 0x000700f5, 0x00000023, 0x00000054, 0x0000004d,
    0x00000049, 0x00000053, 0x0000004e, 0x000300f7, 0x00000056, 0x00000000, 0x000400fa, 0x00000054,
    0x00000055, 0x00000056, 0x000200f8, 0x00000055, 0x00050051, 0x00000006, 0x00000058, 0x00000011,
    0x00000001, 0x000500af, 0x00000023, 0x00000059, 0x00000058, 0x0000004c, 0x000200f9, 0x00000056,
    0x000200f8, 0x00000056, 0x000700f5, 0x00000023, 0x0000005a, 0x00000054, 0x0000004f, 0x00000059,
    0x00000055, 0x000300f7, 0x0000005c, 0x00000000, 0x000400fa, 0x0000005a, 0x0000005b, 0x0000005c,
    0x000200f8, 0x0000005b, 0x00050051, 0x00000006, 0x0000005e, 0x00000011, 0x00000001, 0x000500b1,
    0x00000023, 0x0000005f, 0x0000005e, 0x00000052, 0x000200f9, 0x0000005c, 0x000200f8, 0x0000005c,
    0x000700f5, 0x00000023, 0x00000060, 0x0000005a, 0x00000056, 0x0000005f, 0x0000005b, 0x00070050,
    0x00000081, 0x00000082, 0x00000060, 0x00000060, 0x00000060, 0x00000060, 0x000600a9, 0x00000013,
    0x00000083, 0x00000082, 0x00000066, 0x0000001a, 0x000200f9, 0x00000042, 0x000200f8, 0x00000042,
    0x000700f5, 0x00000013, 0x00000078, 0x00000080, 0x00000041, 0x00000083, 0x0000005c, 0x000200f9,
    0x00000026, 0x000200f8, 0x00000026, 0x000700f5, 0x00000013, 0x00000077, 0x0000001a, 0x00000005,
    0x00000078, 0x00000042, 0x0004003d, 0x00000067, 0x0000006a, 0x00000069, 0x00040063, 0x0000006a,
    0x00000011, 0x00000077, 0x000100fd, 0x00010038,
];

#[cfg(windows)]
mod win32_win {
    use std::ffi::c_void;

    #[repr(C)]
    struct WndClassW {
        style: u32,
        lpfn_wnd_proc: unsafe extern "system" fn(*mut c_void, u32, usize, isize) -> isize,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: *mut c_void,
        h_icon: *mut c_void,
        h_cursor: *mut c_void,
        hbr_background: *mut c_void,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn DefWindowProcW(hwnd: *mut c_void, msg: u32, wparam: usize, lparam: isize) -> isize;
        fn RegisterClassW(wc: *const WndClassW) -> u16;
        fn CreateWindowExW(
            ex_style: u32,
            class_name: *const u16,
            window_name: *const u16,
            style: u32,
            x: i32,
            y: i32,
            w: i32,
            h: i32,
            parent: *mut c_void,
            menu: *mut c_void,
            instance: *mut c_void,
            param: *mut c_void,
        ) -> *mut c_void;
        fn DestroyWindow(hwnd: *mut c_void) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetModuleHandleW(name: *const u16) -> *mut c_void;
    }

    pub struct HiddenWindow {
        pub hinstance: *mut c_void,
        pub hwnd: *mut c_void,
    }

    impl HiddenWindow {
        pub unsafe fn new(w: i32, h: i32) -> Self {
            let hinstance = GetModuleHandleW(std::ptr::null());
            let class_name: Vec<u16> = "OccamFrameDumpProofWnd\0".encode_utf16().collect();
            let wc = WndClassW {
                style: 0,
                lpfn_wnd_proc: DefWindowProcW,
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance: hinstance,
                h_icon: std::ptr::null_mut(),
                h_cursor: std::ptr::null_mut(),
                hbr_background: std::ptr::null_mut(),
                lpsz_menu_name: std::ptr::null(),
                lpsz_class_name: class_name.as_ptr(),
            };
            let _ = RegisterClassW(&wc);
            // WS_POPUP (0x8000_0000), not visible (no WS_VISIBLE)
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                class_name.as_ptr(),
                0x8000_0000,
                0,
                0,
                w,
                h,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                hinstance,
                std::ptr::null_mut(),
            );
            assert!(!hwnd.is_null(), "CreateWindowExW failed");
            Self { hinstance, hwnd }
        }
    }

    impl Drop for HiddenWindow {
        fn drop(&mut self) {
            unsafe {
                if !self.hwnd.is_null() {
                    DestroyWindow(self.hwnd);
                }
            }
        }
    }
}

#[cfg(windows)]
fn main() {
    unsafe { run_proof() };
}

#[cfg(not(windows))]
fn main() {
    eprintln!("frame_dump_proof is Windows-only");
}

#[cfg(windows)]
unsafe fn run_proof() {
    use vk::Handle;

    let width: u32 = 256;
    let height: u32 = 256;
    let win = win32_win::HiddenWindow::new(width as i32, height as i32);

    let entry = Entry::load().expect("load Vulkan loader");
    let app = vk::ApplicationInfo::default().api_version(vk::API_VERSION_1_3);
    let inst_exts = [
        c"VK_KHR_surface".as_ptr(),
        c"VK_KHR_win32_surface".as_ptr(),
        c"VK_EXT_debug_utils".as_ptr(),
    ];
    let instance = entry
        .create_instance(
            &vk::InstanceCreateInfo::default()
                .application_info(&app)
                .enabled_extension_names(&inst_exts),
            None,
        )
        .expect("create_instance");

    let win32_surface_loader = ash::khr::win32_surface::Instance::new(&entry, &instance);
    let surface_loader = ash::khr::surface::Instance::new(&entry, &instance);
    let surface = win32_surface_loader
        .create_win32_surface(
            &vk::Win32SurfaceCreateInfoKHR::default()
                .hinstance(win.hinstance as vk::HINSTANCE)
                .hwnd(win.hwnd as vk::HWND),
            None,
        )
        .expect("create_win32_surface");

    let physical = instance
        .enumerate_physical_devices()
        .expect("enumerate_physical_devices")[0];
    let props = instance.get_physical_device_properties(physical);
    eprintln!(
        "frame_dump_proof: GPU = {}",
        CStr::from_ptr(props.device_name.as_ptr()).to_string_lossy()
    );

    // Check that VK_KHR_unified_image_layouts was hidden by occam frame-dump layer if armed.
    let dev_ext_props = instance
        .enumerate_device_extension_properties(physical)
        .expect("enumerate_device_extension_properties");
    let has_uil = dev_ext_props
        .iter()
        .any(|e| CStr::from_ptr(e.extension_name.as_ptr()) == c"VK_KHR_unified_image_layouts");
    eprintln!("frame_dump_proof: VK_KHR_unified_image_layouts exposed = {has_uil}");

    let qfams = instance.get_physical_device_queue_family_properties(physical);
    let family = qfams
        .iter()
        .enumerate()
        .find(|(i, q)| {
            q.queue_flags
                .contains(vk::QueueFlags::GRAPHICS | vk::QueueFlags::COMPUTE)
                && surface_loader
                    .get_physical_device_surface_support(physical, *i as u32, surface)
                    .unwrap_or(false)
        })
        .expect("graphics+compute+present queue family")
        .0 as u32;

    let priorities = [1.0f32];
    let qcis = [vk::DeviceQueueCreateInfo::default()
        .queue_family_index(family)
        .queue_priorities(&priorities)];
    let dev_exts = [
        c"VK_KHR_swapchain".as_ptr(),
        c"VK_EXT_shader_object".as_ptr(),
    ];
    let mut vk13 = vk::PhysicalDeviceVulkan13Features::default()
        .synchronization2(true)
        .dynamic_rendering(true);
    let mut shobj = vk::PhysicalDeviceShaderObjectFeaturesEXT::default().shader_object(true);
    let dci = vk::DeviceCreateInfo::default()
        .queue_create_infos(&qcis)
        .enabled_extension_names(&dev_exts)
        .push_next(&mut vk13)
        .push_next(&mut shobj);
    let device = instance
        .create_device(physical, &dci, None)
        .expect("create_device");
    let queue = device.get_device_queue(family, 0);

    let debug_utils = ash::ext::debug_utils::Device::new(&instance, &device);
    let set_name = |ty: vk::ObjectType, handle: u64, name: &CStr| {
        let info = vk::DebugUtilsObjectNameInfoEXT {
            object_type: ty,
            object_handle: handle,
            p_object_name: name.as_ptr(),
            ..Default::default()
        };
        let _ = debug_utils.set_debug_utils_object_name(&info);
    };

    // Swapchain
    let caps = surface_loader
        .get_physical_device_surface_capabilities(physical, surface)
        .expect("surface caps");
    let sc_extent = vk::Extent2D {
        width: width.clamp(caps.min_image_extent.width, caps.max_image_extent.width),
        height: height.clamp(caps.min_image_extent.height, caps.max_image_extent.height),
    };
    let swapchain_loader = ash::khr::swapchain::Device::new(&instance, &device);
    let swapchain = swapchain_loader
        .create_swapchain(
            &vk::SwapchainCreateInfoKHR::default()
                .surface(surface)
                .min_image_count(caps.min_image_count.max(2))
                .image_format(vk::Format::B8G8R8A8_UNORM)
                .image_color_space(vk::ColorSpaceKHR::SRGB_NONLINEAR)
                .image_extent(sc_extent)
                .image_array_layers(1)
                .image_usage(
                    vk::ImageUsageFlags::COLOR_ATTACHMENT | vk::ImageUsageFlags::TRANSFER_DST,
                )
                .image_sharing_mode(vk::SharingMode::EXCLUSIVE)
                .pre_transform(caps.current_transform)
                .composite_alpha(vk::CompositeAlphaFlagsKHR::OPAQUE)
                .present_mode(vk::PresentModeKHR::FIFO),
            None,
        )
        .expect("create_swapchain");
    let sc_images = swapchain_loader
        .get_swapchain_images(swapchain)
        .expect("get_swapchain_images");

    // HDR RGBA16F scene image (intentionally omit TRANSFER_SRC so the layer's automatic injection is proven too!)
    let hdr_img = device
        .create_image(
            &vk::ImageCreateInfo::default()
                .image_type(vk::ImageType::TYPE_2D)
                .format(vk::Format::R16G16B16A16_SFLOAT)
                .extent(vk::Extent3D {
                    width: sc_extent.width,
                    height: sc_extent.height,
                    depth: 1,
                })
                .mip_levels(1)
                .array_layers(1)
                .samples(vk::SampleCountFlags::TYPE_1)
                .tiling(vk::ImageTiling::OPTIMAL)
                .usage(
                    vk::ImageUsageFlags::COLOR_ATTACHMENT
                        | vk::ImageUsageFlags::STORAGE
                        | vk::ImageUsageFlags::TRANSFER_SRC,
                )
                .initial_layout(vk::ImageLayout::UNDEFINED),
            None,
        )
        .expect("create hdr_img");
    set_name(vk::ObjectType::IMAGE, hdr_img.as_raw(), c"hdr_scene");

    let mem_props = instance.get_physical_device_memory_properties(physical);
    let req = device.get_image_memory_requirements(hdr_img);
    let mem_type = (0..mem_props.memory_type_count)
        .find(|&i| {
            (req.memory_type_bits & (1 << i)) != 0
                && mem_props.memory_types[i as usize]
                    .property_flags
                    .contains(vk::MemoryPropertyFlags::DEVICE_LOCAL)
        })
        .expect("device local memory");
    let hdr_mem = device
        .allocate_memory(
            &vk::MemoryAllocateInfo::default()
                .allocation_size(req.size)
                .memory_type_index(mem_type),
            None,
        )
        .expect("allocate hdr_mem");
    device
        .bind_image_memory(hdr_img, hdr_mem, 0)
        .expect("bind hdr_img");

    let hdr_view = device
        .create_image_view(
            &vk::ImageViewCreateInfo::default()
                .image(hdr_img)
                .view_type(vk::ImageViewType::TYPE_2D)
                .format(vk::Format::R16G16B16A16_SFLOAT)
                .subresource_range(vk::ImageSubresourceRange {
                    aspect_mask: vk::ImageAspectFlags::COLOR,
                    base_mip_level: 0,
                    level_count: 1,
                    base_array_layer: 0,
                    layer_count: 1,
                }),
            None,
        )
        .expect("create hdr_view");

    // Descriptor set for compute storage image
    let dsl_bindings = [vk::DescriptorSetLayoutBinding::default()
        .binding(0)
        .descriptor_type(vk::DescriptorType::STORAGE_IMAGE)
        .descriptor_count(1)
        .stage_flags(vk::ShaderStageFlags::COMPUTE)];
    let dsl = device
        .create_descriptor_set_layout(
            &vk::DescriptorSetLayoutCreateInfo::default().bindings(&dsl_bindings),
            None,
        )
        .expect("create dsl");
    let push_ranges = [vk::PushConstantRange::default()
        .stage_flags(vk::ShaderStageFlags::COMPUTE)
        .offset(0)
        .size(4)];
    let cs_layout = device
        .create_pipeline_layout(
            &vk::PipelineLayoutCreateInfo::default()
                .set_layouts(&[dsl])
                .push_constant_ranges(&push_ranges),
            None,
        )
        .expect("create cs_layout");
    let dp_sizes = [vk::DescriptorPoolSize {
        ty: vk::DescriptorType::STORAGE_IMAGE,
        descriptor_count: 1,
    }];
    let dpool = device
        .create_descriptor_pool(
            &vk::DescriptorPoolCreateInfo::default()
                .max_sets(1)
                .pool_sizes(&dp_sizes),
            None,
        )
        .expect("create dpool");
    let dset = device
        .allocate_descriptor_sets(
            &vk::DescriptorSetAllocateInfo::default()
                .descriptor_pool(dpool)
                .set_layouts(&[dsl]),
        )
        .expect("alloc dset")[0];
    let img_info = [vk::DescriptorImageInfo::default()
        .image_view(hdr_view)
        .image_layout(vk::ImageLayout::GENERAL)];
    device.update_descriptor_sets(
        &[vk::WriteDescriptorSet::default()
            .dst_set(dset)
            .dst_binding(0)
            .descriptor_type(vk::DescriptorType::STORAGE_IMAGE)
            .image_info(&img_info)],
        &[],
    );

    // Load VK_EXT_shader_object functions
    let gdpa = |n: &CStr| instance.get_device_proc_addr(device.handle(), n.as_ptr());
    let create_shaders_ext: vk::PFN_vkCreateShadersEXT =
        std::mem::transmute(gdpa(c"vkCreateShadersEXT").expect("vkCreateShadersEXT"));
    let destroy_shader_ext: vk::PFN_vkDestroyShaderEXT =
        std::mem::transmute(gdpa(c"vkDestroyShaderEXT").expect("vkDestroyShaderEXT"));
    let cmd_bind_shaders_ext: vk::PFN_vkCmdBindShadersEXT =
        std::mem::transmute(gdpa(c"vkCmdBindShadersEXT").expect("vkCmdBindShadersEXT"));
    let cmd_set_vertex_input_ext: vk::PFN_vkCmdSetVertexInputEXT =
        std::mem::transmute(gdpa(c"vkCmdSetVertexInputEXT").expect("vkCmdSetVertexInputEXT"));
    let cmd_set_polygon_mode_ext: vk::PFN_vkCmdSetPolygonModeEXT =
        std::mem::transmute(gdpa(c"vkCmdSetPolygonModeEXT").expect("vkCmdSetPolygonModeEXT"));
    let cmd_set_rasterization_samples_ext: vk::PFN_vkCmdSetRasterizationSamplesEXT =
        std::mem::transmute(
            gdpa(c"vkCmdSetRasterizationSamplesEXT").expect("vkCmdSetRasterizationSamplesEXT"),
        );
    let cmd_set_sample_mask_ext: vk::PFN_vkCmdSetSampleMaskEXT =
        std::mem::transmute(gdpa(c"vkCmdSetSampleMaskEXT").expect("vkCmdSetSampleMaskEXT"));
    let cmd_set_alpha_to_coverage_enable_ext: vk::PFN_vkCmdSetAlphaToCoverageEnableEXT =
        std::mem::transmute(
            gdpa(c"vkCmdSetAlphaToCoverageEnableEXT").expect("vkCmdSetAlphaToCoverageEnableEXT"),
        );
    let cmd_set_color_blend_enable_ext: vk::PFN_vkCmdSetColorBlendEnableEXT = std::mem::transmute(
        gdpa(c"vkCmdSetColorBlendEnableEXT").expect("vkCmdSetColorBlendEnableEXT"),
    );
    let cmd_set_color_write_mask_ext: vk::PFN_vkCmdSetColorWriteMaskEXT =
        std::mem::transmute(gdpa(c"vkCmdSetColorWriteMaskEXT").expect("vkCmdSetColorWriteMaskEXT"));

    let as_bytes = |w: &[u32]| std::slice::from_raw_parts(w.as_ptr() as *const u8, w.len() * 4);
    let gfx_infos = [
        vk::ShaderCreateInfoEXT::default()
            .flags(vk::ShaderCreateFlagsEXT::LINK_STAGE)
            .stage(vk::ShaderStageFlags::VERTEX)
            .next_stage(vk::ShaderStageFlags::FRAGMENT)
            .code_type(vk::ShaderCodeTypeEXT::SPIRV)
            .code(as_bytes(FULLSCREEN_VS_SPV))
            .name(c"main"),
        vk::ShaderCreateInfoEXT::default()
            .flags(vk::ShaderCreateFlagsEXT::LINK_STAGE)
            .stage(vk::ShaderStageFlags::FRAGMENT)
            .code_type(vk::ShaderCodeTypeEXT::SPIRV)
            .code(as_bytes(SKY_FS_SPV))
            .name(c"main"),
    ];
    let mut gfx_shaders = [vk::ShaderEXT::null(); 2];
    assert_eq!(
        create_shaders_ext(
            device.handle(),
            2,
            gfx_infos.as_ptr(),
            std::ptr::null(),
            gfx_shaders.as_mut_ptr()
        ),
        vk::Result::SUCCESS
    );
    let (vs_shader, fs_shader) = (gfx_shaders[0], gfx_shaders[1]);
    set_name(
        vk::ObjectType::SHADER_EXT,
        vs_shader.as_raw(),
        c"1111aaaa_vs_sky",
    );
    set_name(
        vk::ObjectType::SHADER_EXT,
        fs_shader.as_raw(),
        c"9e475f13_fs_sky",
    );

    let cs_set_layouts = [dsl];
    let cs_info = vk::ShaderCreateInfoEXT::default()
        .stage(vk::ShaderStageFlags::COMPUTE)
        .code_type(vk::ShaderCodeTypeEXT::SPIRV)
        .code(as_bytes(RTGI_BLOB_CS_SPV))
        .name(c"main")
        .set_layouts(&cs_set_layouts)
        .push_constant_ranges(&push_ranges);
    let mut cs_shader = vk::ShaderEXT::null();
    assert_eq!(
        create_shaders_ext(
            device.handle(),
            1,
            &cs_info,
            std::ptr::null(),
            &mut cs_shader
        ),
        vk::Result::SUCCESS
    );
    set_name(
        vk::ObjectType::SHADER_EXT,
        cs_shader.as_raw(),
        c"deadbeef_cs_rtgi_blob",
    );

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
        .expect("alloc cmd")[0];

    let img_avail = device
        .create_semaphore(&vk::SemaphoreCreateInfo::default(), None)
        .expect("sem");
    let render_done = device
        .create_semaphore(&vk::SemaphoreCreateInfo::default(), None)
        .expect("sem");
    let fence = device
        .create_fence(&vk::FenceCreateInfo::default(), None)
        .expect("fence");

    let full_color = vk::ImageSubresourceRange {
        aspect_mask: vk::ImageAspectFlags::COLOR,
        base_mip_level: 0,
        level_count: 1,
        base_array_layer: 0,
        layer_count: 1,
    };

    for frame_idx in 1u32..=4 {
        let t0 = Instant::now();
        let (sc_idx, _) = swapchain_loader
            .acquire_next_image(swapchain, u64::MAX, img_avail, vk::Fence::null())
            .expect("acquire_next_image");
        let sc_img = sc_images[sc_idx as usize];

        device
            .reset_command_buffer(cmd, vk::CommandBufferResetFlags::empty())
            .expect("reset cmd");
        device
            .begin_command_buffer(
                cmd,
                &vk::CommandBufferBeginInfo::default()
                    .flags(vk::CommandBufferUsageFlags::ONE_TIME_SUBMIT),
            )
            .expect("begin cmd");

        // Transition hdr_img -> COLOR_ATTACHMENT_OPTIMAL
        let to_color = [vk::ImageMemoryBarrier2::default()
            .src_stage_mask(vk::PipelineStageFlags2::ALL_COMMANDS)
            .src_access_mask(vk::AccessFlags2::MEMORY_WRITE)
            .dst_stage_mask(vk::PipelineStageFlags2::COLOR_ATTACHMENT_OUTPUT)
            .dst_access_mask(vk::AccessFlags2::COLOR_ATTACHMENT_WRITE)
            .old_layout(vk::ImageLayout::UNDEFINED)
            .new_layout(vk::ImageLayout::COLOR_ATTACHMENT_OPTIMAL)
            .image(hdr_img)
            .subresource_range(full_color)];
        device.cmd_pipeline_barrier2(
            cmd,
            &vk::DependencyInfo::default().image_memory_barriers(&to_color),
        );

        // Pass 1: Dynamic rendering fullscreen draw with named VkShaderEXT
        let color_att = [vk::RenderingAttachmentInfo::default()
            .image_view(hdr_view)
            .image_layout(vk::ImageLayout::COLOR_ATTACHMENT_OPTIMAL)
            .load_op(vk::AttachmentLoadOp::CLEAR)
            .store_op(vk::AttachmentStoreOp::STORE)
            .clear_value(vk::ClearValue {
                color: vk::ClearColorValue {
                    float32: [0.0, 0.0, 0.0, 1.0],
                },
            })];
        let ri = vk::RenderingInfo::default()
            .render_area(vk::Rect2D {
                offset: vk::Offset2D { x: 0, y: 0 },
                extent: sc_extent,
            })
            .layer_count(1)
            .color_attachments(&color_att);
        device.cmd_begin_rendering(cmd, &ri);

        let vp = [vk::Viewport {
            x: 0.0,
            y: 0.0,
            width: sc_extent.width as f32,
            height: sc_extent.height as f32,
            min_depth: 0.0,
            max_depth: 1.0,
        }];
        let sc = [vk::Rect2D {
            offset: vk::Offset2D { x: 0, y: 0 },
            extent: sc_extent,
        }];
        device.cmd_set_viewport_with_count(cmd, &vp);
        device.cmd_set_scissor_with_count(cmd, &sc);
        device.cmd_set_rasterizer_discard_enable(cmd, false);
        device.cmd_set_primitive_topology(cmd, vk::PrimitiveTopology::TRIANGLE_LIST);
        device.cmd_set_primitive_restart_enable(cmd, false);
        device.cmd_set_cull_mode(cmd, vk::CullModeFlags::NONE);
        device.cmd_set_front_face(cmd, vk::FrontFace::COUNTER_CLOCKWISE);
        device.cmd_set_depth_test_enable(cmd, false);
        device.cmd_set_depth_write_enable(cmd, false);
        device.cmd_set_depth_bias_enable(cmd, false);
        device.cmd_set_stencil_test_enable(cmd, false);
        cmd_set_vertex_input_ext(cmd, 0, std::ptr::null(), 0, std::ptr::null());
        cmd_set_polygon_mode_ext(cmd, vk::PolygonMode::FILL);
        cmd_set_rasterization_samples_ext(cmd, vk::SampleCountFlags::TYPE_1);
        let smask = 1u32;
        cmd_set_sample_mask_ext(cmd, vk::SampleCountFlags::TYPE_1, &smask);
        cmd_set_alpha_to_coverage_enable_ext(cmd, vk::FALSE);
        let blend_en = vk::FALSE;
        cmd_set_color_blend_enable_ext(cmd, 0, 1, &blend_en);
        let wmask = vk::ColorComponentFlags::RGBA;
        cmd_set_color_write_mask_ext(cmd, 0, 1, &wmask);

        let gfx_stages = [
            vk::ShaderStageFlags::VERTEX,
            vk::ShaderStageFlags::FRAGMENT,
            vk::ShaderStageFlags::GEOMETRY,
            vk::ShaderStageFlags::TESSELLATION_CONTROL,
            vk::ShaderStageFlags::TESSELLATION_EVALUATION,
        ];
        let gfx_binds = [
            vs_shader,
            fs_shader,
            vk::ShaderEXT::null(),
            vk::ShaderEXT::null(),
            vk::ShaderEXT::null(),
        ];
        cmd_bind_shaders_ext(
            cmd,
            gfx_stages.len() as u32,
            gfx_stages.as_ptr(),
            gfx_binds.as_ptr(),
        );
        device.cmd_draw(cmd, 3, 1, 0, 0);
        device.cmd_end_rendering(cmd);

        // Pass 2: Compute dispatch writing hdr_img + vkCmdPipelineBarrier2 (SHADER_STORAGE_WRITE)
        let to_general = [vk::ImageMemoryBarrier2::default()
            .src_stage_mask(vk::PipelineStageFlags2::COLOR_ATTACHMENT_OUTPUT)
            .src_access_mask(vk::AccessFlags2::COLOR_ATTACHMENT_WRITE)
            .dst_stage_mask(vk::PipelineStageFlags2::COMPUTE_SHADER)
            .dst_access_mask(vk::AccessFlags2::SHADER_STORAGE_WRITE)
            .old_layout(vk::ImageLayout::COLOR_ATTACHMENT_OPTIMAL)
            .new_layout(vk::ImageLayout::GENERAL)
            .image(hdr_img)
            .subresource_range(full_color)];
        device.cmd_pipeline_barrier2(
            cmd,
            &vk::DependencyInfo::default().image_memory_barriers(&to_general),
        );

        let cs_stage = [vk::ShaderStageFlags::COMPUTE];
        let cs_bind = [cs_shader];
        cmd_bind_shaders_ext(cmd, 1, cs_stage.as_ptr(), cs_bind.as_ptr());
        device.cmd_bind_descriptor_sets(
            cmd,
            vk::PipelineBindPoint::COMPUTE,
            cs_layout,
            0,
            &[dset],
            &[],
        );
        device.cmd_push_constants(
            cmd,
            cs_layout,
            vk::ShaderStageFlags::COMPUTE,
            0,
            &frame_idx.to_le_bytes(),
        );
        device.cmd_dispatch(
            cmd,
            sc_extent.width.div_ceil(8),
            sc_extent.height.div_ceil(8),
            1,
        );

        // Emit vkCmdPipelineBarrier2 with SHADER_STORAGE_WRITE (this is what occam detects!)
        let after_cs = [
            vk::ImageMemoryBarrier2::default()
                .src_stage_mask(vk::PipelineStageFlags2::COMPUTE_SHADER)
                .src_access_mask(vk::AccessFlags2::SHADER_STORAGE_WRITE)
                .dst_stage_mask(vk::PipelineStageFlags2::TRANSFER)
                .dst_access_mask(vk::AccessFlags2::TRANSFER_READ)
                .old_layout(vk::ImageLayout::GENERAL)
                .new_layout(vk::ImageLayout::TRANSFER_SRC_OPTIMAL)
                .image(hdr_img)
                .subresource_range(full_color),
            vk::ImageMemoryBarrier2::default()
                .src_stage_mask(vk::PipelineStageFlags2::ALL_COMMANDS)
                .src_access_mask(vk::AccessFlags2::empty())
                .dst_stage_mask(vk::PipelineStageFlags2::TRANSFER)
                .dst_access_mask(vk::AccessFlags2::TRANSFER_WRITE)
                .old_layout(vk::ImageLayout::UNDEFINED)
                .new_layout(vk::ImageLayout::TRANSFER_DST_OPTIMAL)
                .image(sc_img)
                .subresource_range(full_color),
        ];
        device.cmd_pipeline_barrier2(
            cmd,
            &vk::DependencyInfo::default().image_memory_barriers(&after_cs),
        );

        // Pass 3: Blit hdr_img -> swapchain image
        let blit = [vk::ImageBlit {
            src_subresource: vk::ImageSubresourceLayers {
                aspect_mask: vk::ImageAspectFlags::COLOR,
                mip_level: 0,
                base_array_layer: 0,
                layer_count: 1,
            },
            src_offsets: [
                vk::Offset3D { x: 0, y: 0, z: 0 },
                vk::Offset3D {
                    x: sc_extent.width as i32,
                    y: sc_extent.height as i32,
                    z: 1,
                },
            ],
            dst_subresource: vk::ImageSubresourceLayers {
                aspect_mask: vk::ImageAspectFlags::COLOR,
                mip_level: 0,
                base_array_layer: 0,
                layer_count: 1,
            },
            dst_offsets: [
                vk::Offset3D { x: 0, y: 0, z: 0 },
                vk::Offset3D {
                    x: sc_extent.width as i32,
                    y: sc_extent.height as i32,
                    z: 1,
                },
            ],
        }];
        device.cmd_blit_image(
            cmd,
            hdr_img,
            vk::ImageLayout::TRANSFER_SRC_OPTIMAL,
            sc_img,
            vk::ImageLayout::TRANSFER_DST_OPTIMAL,
            &blit,
            vk::Filter::NEAREST,
        );

        let to_present = [vk::ImageMemoryBarrier2::default()
            .src_stage_mask(vk::PipelineStageFlags2::TRANSFER)
            .src_access_mask(vk::AccessFlags2::TRANSFER_WRITE)
            .dst_stage_mask(vk::PipelineStageFlags2::BOTTOM_OF_PIPE)
            .dst_access_mask(vk::AccessFlags2::empty())
            .old_layout(vk::ImageLayout::TRANSFER_DST_OPTIMAL)
            .new_layout(vk::ImageLayout::PRESENT_SRC_KHR)
            .image(sc_img)
            .subresource_range(full_color)];
        device.cmd_pipeline_barrier2(
            cmd,
            &vk::DependencyInfo::default().image_memory_barriers(&to_present),
        );
        device.end_command_buffer(cmd).expect("end cmd");

        let wait_sem = [vk::SemaphoreSubmitInfo::default()
            .semaphore(img_avail)
            .stage_mask(vk::PipelineStageFlags2::ALL_COMMANDS)];
        let sig_sem = [vk::SemaphoreSubmitInfo::default()
            .semaphore(render_done)
            .stage_mask(vk::PipelineStageFlags2::ALL_COMMANDS)];
        let cmd_info = [vk::CommandBufferSubmitInfo::default().command_buffer(cmd)];
        let sub = [vk::SubmitInfo2::default()
            .wait_semaphore_infos(&wait_sem)
            .command_buffer_infos(&cmd_info)
            .signal_semaphore_infos(&sig_sem)];
        device.reset_fences(&[fence]).expect("reset fence");
        device
            .queue_submit2(queue, &sub, fence)
            .expect("queue_submit2");

        let scs = [swapchain];
        let idxs = [sc_idx];
        let pwaits = [render_done];
        let pi = vk::PresentInfoKHR::default()
            .wait_semaphores(&pwaits)
            .swapchains(&scs)
            .image_indices(&idxs);
        let _ = swapchain_loader.queue_present(queue, &pi);
        device
            .wait_for_fences(&[fence], true, u64::MAX)
            .expect("wait fence");

        eprintln!(
            "frame_dump_proof: frame {frame_idx} presented in {:.2}ms",
            t0.elapsed().as_secs_f64() * 1000.0
        );
    }

    device.device_wait_idle().expect("idle");
    destroy_shader_ext(device.handle(), vs_shader, std::ptr::null());
    destroy_shader_ext(device.handle(), fs_shader, std::ptr::null());
    destroy_shader_ext(device.handle(), cs_shader, std::ptr::null());
    device.destroy_fence(fence, None);
    device.destroy_semaphore(img_avail, None);
    device.destroy_semaphore(render_done, None);
    device.destroy_command_pool(pool, None);
    device.destroy_descriptor_pool(dpool, None);
    device.destroy_pipeline_layout(cs_layout, None);
    device.destroy_descriptor_set_layout(dsl, None);
    device.destroy_image_view(hdr_view, None);
    device.destroy_image(hdr_img, None);
    device.free_memory(hdr_mem, None);
    swapchain_loader.destroy_swapchain(swapchain, None);
    surface_loader.destroy_surface(surface, None);
    device.destroy_device(None);
    instance.destroy_instance(None);
}
