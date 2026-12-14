//! Cross-process atomic arming/disarming control for `occam_vk_layer.dll`.
//!
//! Allows `occam record --delay-ms <MS>` to launch a long-booting Vulkan application with
//! the layer completely dormant (a single relaxed atomic load per Vulkan call, zero mutexes,
//! zero allocations, zero JSONL writes), then arm recording instantaneously across the
//! launcher and any child processes once `delay_ms` elapses, and disarm cleanly when
//! `--duration-ms` expires.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering};

use anyhow::Result;

/// Environment variable holding the shared-memory control block name (Windows `Local\...`).
pub const LAYER_CTL_ENV: &str = "OCCAM_TIMELINE_CTL";
/// Optional fallback environment variable holding the QPC tick at which recording becomes armed.
pub const LAYER_START_QPC_ENV: &str = "OCCAM_TIMELINE_START_QPC";

const LAYER_CTL_MAGIC: u64 = 0x4F43_4341_4D54_4C31; // "OCCAMTL1"

/// Layer is loaded but dormant (zero event recording / minimal hot-path overhead).
pub const LAYER_STATE_DORMANT: u32 = 0;
/// Layer is armed and actively recording timeline / fault-guard events.
pub const LAYER_STATE_ARMED: u32 = 1;
/// Layer has been disarmed after the measurement window ended.
pub const LAYER_STATE_DISARMED: u32 = 2;

#[repr(C)]
struct LayerControlBlock {
    magic: u64,
    state: AtomicU32,
    reserved: u32,
    arm_qpc: AtomicI64,
    disarm_qpc: AtomicI64,
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::ffi::{OsStr, c_void};
    use std::os::windows::ffi::OsStrExt;

    const INVALID_HANDLE_VALUE: isize = -1;
    const PAGE_READWRITE: u32 = 0x04;
    const FILE_MAP_ALL_ACCESS: u32 = 0x000F_001F;
    const FILE_MAP_READ: u32 = 0x0004;

    unsafe extern "system" {
        fn CreateFileMappingW(
            h_file: isize,
            lp_attributes: *const c_void,
            fl_protect: u32,
            dw_maximum_size_high: u32,
            dw_maximum_size_low: u32,
            lp_name: *const u16,
        ) -> isize;
        fn OpenFileMappingW(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            lp_name: *const u16,
        ) -> isize;
        fn MapViewOfFile(
            h_file_mapping_object: isize,
            dw_desired_access: u32,
            dw_file_offset_high: u32,
            dw_file_offset_low: u32,
            dw_number_of_bytes_to_map: usize,
        ) -> *mut c_void;
        fn UnmapViewOfFile(lp_base_address: *const c_void) -> i32;
        fn CloseHandle(h_object: isize) -> i32;
    }

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    pub struct SharedWriter {
        name: String,
        handle: isize,
        ptr: *mut LayerControlBlock,
    }

    unsafe impl Send for SharedWriter {}
    unsafe impl Sync for SharedWriter {}

    impl SharedWriter {
        pub fn create(name: String, initial_state: u32, arm_qpc: i64) -> Result<Self> {
            let wide = to_wide(&name);
            let size = std::mem::size_of::<LayerControlBlock>();
            let handle = unsafe {
                CreateFileMappingW(
                    INVALID_HANDLE_VALUE,
                    std::ptr::null(),
                    PAGE_READWRITE,
                    0,
                    size as u32,
                    wide.as_ptr(),
                )
            };
            if handle == 0 {
                anyhow::bail!(
                    "CreateFileMappingW({name}) failed: {}",
                    std::io::Error::last_os_error()
                );
            }
            let view = unsafe { MapViewOfFile(handle, FILE_MAP_ALL_ACCESS, 0, 0, size) };
            if view.is_null() {
                let err = std::io::Error::last_os_error();
                unsafe {
                    let _ = CloseHandle(handle);
                }
                anyhow::bail!("MapViewOfFile({name}) failed: {err}");
            }
            let ptr = view.cast::<LayerControlBlock>();
            unsafe {
                ptr.write(LayerControlBlock {
                    magic: LAYER_CTL_MAGIC,
                    state: AtomicU32::new(initial_state),
                    reserved: 0,
                    arm_qpc: AtomicI64::new(arm_qpc),
                    disarm_qpc: AtomicI64::new(0),
                });
            }
            Ok(Self { name, handle, ptr })
        }

        pub fn name(&self) -> &str {
            &self.name
        }

        pub fn arm(&self) {
            unsafe {
                (*self.ptr)
                    .arm_qpc
                    .store(occam_timeline::qpc_now(), Ordering::Relaxed);
                (*self.ptr)
                    .state
                    .store(LAYER_STATE_ARMED, Ordering::Release);
            }
        }

        pub fn disarm(&self) {
            unsafe {
                (*self.ptr)
                    .disarm_qpc
                    .store(occam_timeline::qpc_now(), Ordering::Relaxed);
                (*self.ptr)
                    .state
                    .store(LAYER_STATE_DISARMED, Ordering::Release);
            }
        }

        pub fn state(&self) -> u32 {
            unsafe { (*self.ptr).state.load(Ordering::Acquire) }
        }
    }

    impl Drop for SharedWriter {
        fn drop(&mut self) {
            unsafe {
                if !self.ptr.is_null() {
                    let _ = UnmapViewOfFile(self.ptr.cast());
                }
                if self.handle != 0 {
                    let _ = CloseHandle(self.handle);
                }
            }
        }
    }

    pub struct SharedReader {
        handle: isize,
        ptr: *const LayerControlBlock,
    }

    unsafe impl Send for SharedReader {}
    unsafe impl Sync for SharedReader {}

    impl SharedReader {
        pub fn open(name: &str) -> Option<Self> {
            let wide = to_wide(name);
            let size = std::mem::size_of::<LayerControlBlock>();
            let handle = unsafe { OpenFileMappingW(FILE_MAP_READ, 0, wide.as_ptr()) };
            if handle == 0 {
                return None;
            }
            let view = unsafe { MapViewOfFile(handle, FILE_MAP_READ, 0, 0, size) };
            if view.is_null() {
                unsafe {
                    let _ = CloseHandle(handle);
                }
                return None;
            }
            let ptr = view.cast::<LayerControlBlock>() as *const LayerControlBlock;
            let magic = unsafe { (*ptr).magic };
            if magic != LAYER_CTL_MAGIC {
                unsafe {
                    let _ = UnmapViewOfFile(view);
                    let _ = CloseHandle(handle);
                }
                return None;
            }
            Some(Self { handle, ptr })
        }

        #[inline(always)]
        pub fn state(&self) -> u32 {
            unsafe { (*self.ptr).state.load(Ordering::Relaxed) }
        }
    }

    impl Drop for SharedReader {
        fn drop(&mut self) {
            unsafe {
                if !self.ptr.is_null() {
                    let _ = UnmapViewOfFile(self.ptr.cast());
                }
                if self.handle != 0 {
                    let _ = CloseHandle(self.handle);
                }
            }
        }
    }
}

#[cfg(not(windows))]
mod win {
    use super::*;

    pub struct SharedWriter {
        name: String,
        state: AtomicU32,
    }

    impl SharedWriter {
        pub fn create(name: String, initial_state: u32, _arm_qpc: i64) -> Result<Self> {
            Ok(Self {
                name,
                state: AtomicU32::new(initial_state),
            })
        }
        pub fn name(&self) -> &str {
            &self.name
        }
        pub fn arm(&self) {
            self.state.store(LAYER_STATE_ARMED, Ordering::Release);
        }
        pub fn disarm(&self) {
            self.state.store(LAYER_STATE_DISARMED, Ordering::Release);
        }
        pub fn state(&self) -> u32 {
            self.state.load(Ordering::Acquire)
        }
    }

    pub struct SharedReader;

    impl SharedReader {
        pub fn open(_name: &str) -> Option<Self> {
            None
        }
        #[inline(always)]
        pub fn state(&self) -> u32 {
            LAYER_STATE_DISARMED
        }
    }
}

/// Controller held by `occam record` to arm/disarm `occam_vk_layer.dll` across processes.
pub struct LayerControlWriter {
    inner: win::SharedWriter,
}

impl LayerControlWriter {
    /// Create a named shared-memory control block with the given initial state.
    pub fn create(name: String, initial_state: u32, arm_qpc: i64) -> Result<Self> {
        Ok(Self {
            inner: win::SharedWriter::create(name, initial_state, arm_qpc)?,
        })
    }

    /// Create a uniquely named control block for this recording session.
    pub fn create_unique(nonce: u64, initial_state: u32, arm_qpc: i64) -> Result<Self> {
        let name = format!(
            "Local\\occam_tl_ctl_{}_{:08x}",
            std::process::id(),
            nonce & 0xFFFF_FFFF
        );
        Self::create(name, initial_state, arm_qpc)
    }

    pub fn name(&self) -> &str {
        self.inner.name()
    }

    pub fn arm(&self) {
        self.inner.arm();
    }

    pub fn disarm(&self) {
        self.inner.disarm();
    }

    pub fn state(&self) -> u32 {
        self.inner.state()
    }
}

enum ReaderInner {
    AlwaysArmed,
    AlwaysDisarmed,
    SharedMem(win::SharedReader),
    StartQpc {
        start_qpc: i64,
        armed_latch: AtomicBool,
    },
}

/// Lock-free reader used on the Vulkan layer hot path (`~0.5 ns` per check).
pub struct LayerControlReader {
    inner: ReaderInner,
}

impl LayerControlReader {
    /// Initialize from `OCCAM_TIMELINE_CTL` / `OCCAM_TIMELINE_START_QPC`.
    /// When neither is set, returns `AlwaysArmed` so existing `OCCAM_FAULT_GUARD=1` usage is unchanged.
    pub fn from_env() -> Self {
        let start_qpc_env = std::env::var(LAYER_START_QPC_ENV)
            .ok()
            .and_then(|v| v.trim().parse::<i64>().ok())
            .filter(|&v| v > 0);

        if let Ok(ctl_name) = std::env::var(LAYER_CTL_ENV) {
            let trimmed = ctl_name.trim();
            if !trimmed.is_empty() {
                if let Some(reader) = win::SharedReader::open(trimmed) {
                    return Self {
                        inner: ReaderInner::SharedMem(reader),
                    };
                }
                if let Some(qpc) = start_qpc_env {
                    return Self::from_start_qpc(qpc);
                }
                return Self {
                    inner: ReaderInner::AlwaysDisarmed,
                };
            }
        }

        if let Some(qpc) = start_qpc_env {
            return Self::from_start_qpc(qpc);
        }

        Self {
            inner: ReaderInner::AlwaysArmed,
        }
    }

    pub fn open_named(name: &str) -> Option<Self> {
        win::SharedReader::open(name).map(|r| Self {
            inner: ReaderInner::SharedMem(r),
        })
    }

    pub fn from_start_qpc(start_qpc: i64) -> Self {
        Self {
            inner: ReaderInner::StartQpc {
                start_qpc,
                armed_latch: AtomicBool::new(false),
            },
        }
    }

    #[inline(always)]
    pub fn is_armed(&self) -> bool {
        match &self.inner {
            ReaderInner::AlwaysArmed => true,
            ReaderInner::AlwaysDisarmed => false,
            ReaderInner::SharedMem(r) => r.state() == LAYER_STATE_ARMED,
            ReaderInner::StartQpc {
                start_qpc,
                armed_latch,
            } => {
                if armed_latch.load(Ordering::Relaxed) {
                    true
                } else if occam_timeline::qpc_now() >= *start_qpc {
                    armed_latch.store(true, Ordering::Relaxed);
                    true
                } else {
                    false
                }
            }
        }
    }
}

/// Process-global cached control reader for `occam_vk_layer.dll` and `FlightRecorder`.
#[inline(always)]
pub fn global_reader() -> &'static LayerControlReader {
    static READER: OnceLock<LayerControlReader> = OnceLock::new();
    READER.get_or_init(LayerControlReader::from_env)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn shared_memory_control_transitions_dormant_armed_disarmed() {
        let name = format!(
            "Local\\occam_tl_ctl_test_{}_{}",
            std::process::id(),
            occam_timeline::qpc_now() & 0xFFFF_FFFF
        );
        let writer = LayerControlWriter::create(name.clone(), LAYER_STATE_DORMANT, 0)
            .expect("create shared control");
        let reader = LayerControlReader::open_named(&name).expect("open shared control");

        assert_eq!(writer.state(), LAYER_STATE_DORMANT);
        assert!(!reader.is_armed(), "must start dormant");

        writer.arm();
        assert_eq!(writer.state(), LAYER_STATE_ARMED);
        assert!(reader.is_armed(), "must observe armed immediately");

        writer.disarm();
        assert_eq!(writer.state(), LAYER_STATE_DISARMED);
        assert!(!reader.is_armed(), "must observe disarmed immediately");
    }

    #[test]
    fn start_qpc_threshold_arms_when_reached() {
        let now = occam_timeline::qpc_now();
        let past = LayerControlReader::from_start_qpc(now - 1);
        assert!(past.is_armed());
        let far_future = LayerControlReader::from_start_qpc(now + 10_000_000_000);
        assert!(!far_future.is_armed());
    }
}
