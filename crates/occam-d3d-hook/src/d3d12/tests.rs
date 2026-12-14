//! A deliberately base-only fence checks that wrapping does not require Fence1,
//! that every facet has one IUnknown identity, and that the last Release destroys
//! the real object rather than leaving a registry-owned reference behind.
use super::*;
use crate::vtables::d12_fence::Fence12Methods;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU32},
};
use windows::Win32::{
    Foundation::{E_NOINTERFACE, S_OK},
    Graphics::Direct3D12::*,
};
#[repr(C)]
struct BaseFence {
    table: *const ID3D12Fence1_Vtbl,
    refs: AtomicU32,
    destroyed: Arc<AtomicBool>,
}
static TABLE: ID3D12Fence1_Vtbl = crate::vtables::d12_fence::vtable::<BaseFence>();
impl Drop for BaseFence {
    fn drop(&mut self) {
        self.destroyed.store(true, Ordering::SeqCst);
    }
}
unsafe impl Fence12Methods for BaseFence {
    fn inner(&self) -> *mut c_void {
        panic!("mock operation outside this test's contract")
    }
    unsafe fn QueryInterface(&self, iid: *const GUID, out: *mut *mut c_void) -> HRESULT {
        if out.is_null() || iid.is_null() {
            return E_POINTER;
        }
        unsafe {
            *out = core::ptr::null_mut();
        }
        if unsafe { *iid } == IUnknown::IID || unsafe { *iid } == ID3D12Fence::IID {
            unsafe {
                self.AddRef();
                *out = (self as *const Self).cast_mut().cast();
            }
            S_OK
        } else {
            E_NOINTERFACE
        }
    }
    unsafe fn AddRef(&self) -> u32 {
        self.refs.fetch_add(1, Ordering::SeqCst) + 1
    }
    unsafe fn Release(&self) -> u32 {
        let n = self.refs.fetch_sub(1, Ordering::SeqCst) - 1;
        if n == 0 {
            drop(unsafe { Box::from_raw((self as *const Self).cast_mut()) });
        }
        n
    }
    unsafe fn GetCompletedValue(&self) -> u64 {
        7
    }
}
#[test]
fn base_interface_identity_and_final_release() {
    unsafe {
        let destroyed = Arc::new(AtomicBool::new(false));
        let mut out = Box::into_raw(Box::new(BaseFence {
            table: &TABLE,
            refs: AtomicU32::new(1),
            destroyed: destroyed.clone(),
        }))
        .cast::<c_void>();
        let key = out as usize;
        wrap_output(S_OK, &ID3D12Fence::IID, &mut out);
        assert!(is_wrapped(out));
        let wrapped_id = id(out);
        assert_ne!(wrapped_id, 0);
        assert_eq!(id(out), wrapped_id);
        let fence = ID3D12Fence::from_raw(out);
        assert_eq!(fence.GetCompletedValue(), 7);
        assert!(fence.cast::<ID3D12Fence1>().is_err());
        let a = fence.cast::<IUnknown>().unwrap();
        let b = fence.cast::<IUnknown>().unwrap();
        assert_eq!(a.as_raw(), b.as_raw());
        drop(fence);
        drop(a);
        assert!(!destroyed.load(Ordering::SeqCst));
        drop(b);
        assert!(destroyed.load(Ordering::SeqCst));
        assert!(!with(|r| r.identities.contains_key(&key)));
        assert_eq!(id(out), 0, "last Release invalidates the cached pointer ID");
    }
}

type CreateDevice = unsafe extern "system" fn(
    *mut c_void,
    windows::Win32::Graphics::Direct3D::D3D_FEATURE_LEVEL,
    *const GUID,
    *mut *mut c_void,
) -> HRESULT;

/// The count `AddRef` gives back, the reference it took given back.
unsafe fn count(object: *mut c_void) -> u32 {
    let n = unsafe { crate::faces::add_ref(object) };
    unsafe { crate::faces::release(object) };
    n
}

/// What a game sees of counts and lifetimes on a WARP device `create` makes: each count a child's creation and
/// release leave on the device, whether a child's `GetDevice` answers with the device the game holds, and what a heap
/// a placed resource lives in says after the game's last release of it, and after that.
unsafe fn lifetimes(create: CreateDevice) -> Vec<u32> {
    use windows::Win32::Graphics::Direct3D::D3D_FEATURE_LEVEL_11_0;
    use windows::Win32::Graphics::Dxgi::Common::DXGI_SAMPLE_DESC;
    use windows::Win32::Graphics::Dxgi::{IDXGIAdapter, IDXGIFactory4};
    type Factory = unsafe extern "system" fn(u32, *const GUID, *mut *mut c_void) -> HRESULT;
    let mut seen = Vec::new();
    unsafe {
        let factory_fn =
            crate::system::export::<Factory>(crate::system::system().dxgi, c"CreateDXGIFactory2")
                .unwrap();
        let mut raw = core::ptr::null_mut();
        factory_fn(0, &IDXGIFactory4::IID, &mut raw).ok().unwrap();
        let factory = IDXGIFactory4::from_raw(raw);
        let adapter: IDXGIAdapter = factory.EnumWarpAdapter().unwrap();
        create(
            adapter.as_raw(),
            D3D_FEATURE_LEVEL_11_0,
            &ID3D12Device::IID,
            &mut raw,
        )
        .ok()
        .unwrap();
        let device = ID3D12Device::from_raw(raw);
        seen.push(count(device.as_raw()));
        let allocator: ID3D12CommandAllocator = device
            .CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT)
            .unwrap();
        seen.push(count(device.as_raw()));
        let mut parent: Option<ID3D12Device> = None;
        allocator.GetDevice(&mut parent).unwrap();
        seen.push((parent.as_ref().unwrap().as_raw() == device.as_raw()) as u32);
        seen.push(count(device.as_raw()));
        drop(parent);
        let mut heap: Option<ID3D12Heap> = None;
        device
            .CreateHeap(
                &D3D12_HEAP_DESC {
                    SizeInBytes: 65536,
                    Properties: D3D12_HEAP_PROPERTIES {
                        Type: D3D12_HEAP_TYPE_DEFAULT,
                        ..Default::default()
                    },
                    Flags: D3D12_HEAP_FLAG_ALLOW_ONLY_BUFFERS,
                    ..Default::default()
                },
                &mut heap,
            )
            .unwrap();
        let heap = heap.unwrap();
        let mut resource: Option<ID3D12Resource> = None;
        device
            .CreatePlacedResource(
                &heap,
                0,
                &D3D12_RESOURCE_DESC {
                    Dimension: D3D12_RESOURCE_DIMENSION_BUFFER,
                    Width: 65536,
                    Height: 1,
                    DepthOrArraySize: 1,
                    MipLevels: 1,
                    SampleDesc: DXGI_SAMPLE_DESC {
                        Count: 1,
                        Quality: 0,
                    },
                    Layout: D3D12_TEXTURE_LAYOUT_ROW_MAJOR,
                    ..Default::default()
                },
                D3D12_RESOURCE_STATE_COMMON,
                None,
                &mut resource,
            )
            .unwrap();
        let resource = resource.unwrap();
        seen.push(count(device.as_raw()));
        // The game's last reference to the heap goes; the resource placed in it keeps it, and it stays usable.
        let heap = heap.into_raw();
        seen.push(crate::faces::release(heap));
        seen.push(crate::faces::add_ref(heap));
        let desc = ID3D12Heap::from_raw_borrowed(&heap).unwrap().GetDesc();
        seen.push((desc.SizeInBytes == 65536) as u32);
        seen.push(crate::faces::release(heap));
        seen.push((resource.GetGPUVirtualAddress() != 0) as u32);
        drop(resource);
        seen.push(count(device.as_raw()));
        drop(allocator);
        seen.push(count(device.as_raw()));
        seen.push(crate::faces::release(device.into_raw()));
    }
    seen
}

fn system_create() -> CreateDevice {
    unsafe {
        crate::system::export::<CreateDevice>(crate::system::system_d3d12(), c"D3D12CreateDevice")
    }
    .unwrap()
}

/// What occam's `D3D12CreateDevice` does: the system's, its device wrapped. (The export itself, linked into the test
/// executable, would bring the stand-ins' export names with it.)
unsafe extern "system" fn occam_create(
    adapter: *mut c_void,
    level: windows::Win32::Graphics::Direct3D::D3D_FEATURE_LEVEL,
    iid: *const GUID,
    out: *mut *mut c_void,
) -> HRESULT {
    let hr = unsafe { system_create()(adapter, level, iid, out) };
    unsafe { wrap_output(hr, iid, out) };
    hr
}

/// Through occam, the counts and lifetimes a game sees are the runtime's own.
#[test]
fn counts_and_lifetimes_are_the_runtimes() {
    let native = unsafe { lifetimes(system_create()) };
    let ours = unsafe { lifetimes(occam_create) };
    assert_eq!(ours, native, "through occam, against the runtime alone");
    crate::faces::bury();
}

/// A swap chain on a removed device says why it was removed, for the log. In a process of its own: a process has one
/// device per adapter, and other tests use WARP's.
#[test]
fn a_swap_chain_tells_why_its_device_was_removed() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "d3d12::tests::removal_probe",
            "--ignored",
            "--nocapture",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
}

#[test]
#[ignore = "WARP subprocess fixture that removes the device, run by a_swap_chain_tells_why_its_device_was_removed"]
fn removal_probe() {
    use windows::Win32::Graphics::Direct3D::D3D_FEATURE_LEVEL_11_0;
    use windows::Win32::Graphics::Dxgi::Common::{DXGI_FORMAT_R8G8B8A8_UNORM, DXGI_SAMPLE_DESC};
    use windows::Win32::Graphics::Dxgi::*;
    unsafe {
        let mut raw = core::ptr::null_mut();
        crate::CreateDXGIFactory2(0, &IDXGIFactory4::IID, &mut raw)
            .ok()
            .unwrap();
        let factory = IDXGIFactory4::from_raw(raw);
        let adapter: IDXGIAdapter = factory.EnumWarpAdapter().unwrap();
        occam_create(
            adapter.as_raw(),
            D3D_FEATURE_LEVEL_11_0,
            &ID3D12Device::IID,
            &mut raw,
        )
        .ok()
        .unwrap();
        let device = ID3D12Device::from_raw(raw);
        let queue: ID3D12CommandQueue = device
            .CreateCommandQueue(&D3D12_COMMAND_QUEUE_DESC {
                Type: D3D12_COMMAND_LIST_TYPE_DIRECT,
                ..Default::default()
            })
            .unwrap();
        let chain = factory
            .CreateSwapChainForComposition(
                &queue,
                &DXGI_SWAP_CHAIN_DESC1 {
                    Width: 64,
                    Height: 64,
                    Format: DXGI_FORMAT_R8G8B8A8_UNORM,
                    SampleDesc: DXGI_SAMPLE_DESC {
                        Count: 1,
                        Quality: 0,
                    },
                    BufferUsage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
                    BufferCount: 2,
                    SwapEffect: DXGI_SWAP_EFFECT_FLIP_DISCARD,
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        let ours = &*(chain.as_raw() as *const crate::dxgi::SwapChain);
        assert_eq!(ours.removal(), Some(S_OK), "a device not removed");
        device.cast::<ID3D12Device5>().unwrap().RemoveDevice();
        assert_eq!(chain.Present(0, DXGI_PRESENT(0)), DXGI_ERROR_DEVICE_REMOVED);
        assert_eq!(
            ours.removal(),
            Some(DXGI_ERROR_DEVICE_REMOVED),
            "removed by RemoveDevice"
        );
        drop((chain, queue, device, adapter, factory));
    }
    crate::faces::bury();
}

/// A direct list made while a capture is armed records its passes. In a process of its own: arming the capture changes
/// what every other test's lists do.
#[test]
fn a_list_made_while_armed_is_instrumented() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "d3d12::tests::armed_list_probe",
            "--ignored",
            "--nocapture",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
}

#[test]
#[ignore = "WARP subprocess fixture that arms a capture, run by a_list_made_while_armed_is_instrumented"]
fn armed_list_probe() {
    use windows::Win32::Graphics::Direct3D::D3D_FEATURE_LEVEL_11_0;
    use windows::Win32::Graphics::Dxgi::*;
    unsafe {
        let mut raw = core::ptr::null_mut();
        crate::CreateDXGIFactory2(0, &IDXGIFactory4::IID, &mut raw)
            .ok()
            .unwrap();
        let factory = IDXGIFactory4::from_raw(raw);
        let adapter: IDXGIAdapter = factory.EnumWarpAdapter().unwrap();
        occam_create(
            adapter.as_raw(),
            D3D_FEATURE_LEVEL_11_0,
            &ID3D12Device::IID,
            &mut raw,
        )
        .ok()
        .unwrap();
        let device = ID3D12Device::from_raw(raw);
        let allocator: ID3D12CommandAllocator = device
            .CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT)
            .unwrap();
        passes::ARMED.store(true, Ordering::Release);
        let list: ID3D12GraphicsCommandList = device
            .CreateCommandList(0, D3D12_COMMAND_LIST_TYPE_DIRECT, &allocator, None)
            .unwrap();
        passes::ARMED.store(false, Ordering::Release);
        let data = data(list.as_raw()).expect("a wrapped list");
        assert!(
            data.pass.lock().unwrap().is_some(),
            "the new list records its passes"
        );
        drop((list, allocator, device, adapter, factory));
    }
}

/// An armed submission makes its copies on the real device without holding the journal's state: a translation layer
/// that took the real device's methods over may call a wrapped object, which takes the state, from them. The probe's
/// device does, on the same thread, so under the state it would wait for itself; in a process of its own, which a
/// deadlock fails by the time it takes.
#[test]
fn an_armed_submission_calls_the_real_device_without_the_journal_state() {
    let mut probe = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "d3d12::tests::taken_over_device_probe",
            "--ignored",
            "--nocapture",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let started = std::time::Instant::now();
    while probe.try_wait().unwrap().is_none() {
        if started.elapsed() > std::time::Duration::from_secs(60) {
            probe.kill().unwrap();
            panic!("the submission waited for the journal state it held: deadlocked");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let output = probe.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
}

/// A real device's methods taken over: its vtable pointer swapped for a copy of the table with some methods of the
/// probe's, as a translation layer adopting the device does. Dropped, the device has its own table again.
struct TakenOver {
    object: *mut *const usize,
    original: *const usize,
    _table: Vec<usize>,
}

impl Drop for TakenOver {
    fn drop(&mut self) {
        unsafe { *self.object = self.original };
    }
}

/// Takes over the methods of `device`'s real device at each (offset in its table, replacement), keeping the method
/// replaced in the static given with it.
unsafe fn take_over(
    device: &ID3D12Device,
    methods: &[(usize, usize, &std::sync::atomic::AtomicUsize)],
) -> TakenOver {
    let real = real::<ID3D12Device>(id(device.as_raw())).expect("a real device");
    let object = real.as_raw() as *mut *const usize;
    let original = unsafe { *object };
    let entries = if real.cast::<ID3D12Device10>().is_ok() {
        size_of::<ID3D12Device10_Vtbl>()
    } else {
        size_of::<ID3D12Device_Vtbl>()
    } / size_of::<usize>();
    let mut table = unsafe { std::slice::from_raw_parts(original, entries) }.to_vec();
    for &(offset, method, kept) in methods {
        let at = offset / size_of::<usize>();
        kept.store(table[at], Ordering::SeqCst);
        table[at] = method;
    }
    unsafe { *object = table.as_ptr() };
    TakenOver {
        object,
        original,
        _table: table,
    }
}

/// The real device's CreateCommandAllocator and CreateCommandList before the probe took them over.
static ALLOCATOR: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static LIST: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
/// How often they were called while taken over.
static TAKEN: AtomicU32 = AtomicU32::new(0);

/// What a translation layer's method might do: call a wrapped object, which takes the journal state.
fn through_a_wrapped_object() {
    TAKEN.fetch_add(1, Ordering::SeqCst);
    journal::owner_device(0);
}

unsafe extern "system" fn taken_allocator(
    this: *mut c_void,
    kind: D3D12_COMMAND_LIST_TYPE,
    iid: *const GUID,
    out: *mut *mut c_void,
) -> HRESULT {
    through_a_wrapped_object();
    let real: unsafe extern "system" fn(
        *mut c_void,
        D3D12_COMMAND_LIST_TYPE,
        *const GUID,
        *mut *mut c_void,
    ) -> HRESULT = unsafe { std::mem::transmute(ALLOCATOR.load(Ordering::SeqCst)) };
    unsafe { real(this, kind, iid, out) }
}

unsafe extern "system" fn taken_list(
    this: *mut c_void,
    mask: u32,
    kind: D3D12_COMMAND_LIST_TYPE,
    allocator: *mut c_void,
    pso: *mut c_void,
    iid: *const GUID,
    out: *mut *mut c_void,
) -> HRESULT {
    through_a_wrapped_object();
    type Real = unsafe extern "system" fn(
        *mut c_void,
        u32,
        D3D12_COMMAND_LIST_TYPE,
        *mut c_void,
        *mut c_void,
        *const GUID,
        *mut *mut c_void,
    ) -> HRESULT;
    let real: Real = unsafe { std::mem::transmute(LIST.load(Ordering::SeqCst)) };
    unsafe { real(this, mask, kind, allocator, pso, iid, out) }
}

#[test]
#[ignore = "WARP subprocess fixture that takes the real device's methods over, run by an_armed_submission_calls_the_real_device_without_the_journal_state"]
fn taken_over_device_probe() {
    use windows::Win32::Graphics::Direct3D::D3D_FEATURE_LEVEL_11_0;
    use windows::Win32::Graphics::Dxgi::Common::{DXGI_FORMAT_R8G8B8A8_UNORM, DXGI_SAMPLE_DESC};
    use windows::Win32::Graphics::Dxgi::*;
    let root = std::env::temp_dir().join(format!("occam-taken-over-{}", std::process::id()));
    unsafe {
        let mut raw = core::ptr::null_mut();
        crate::CreateDXGIFactory2(0, &IDXGIFactory4::IID, &mut raw)
            .ok()
            .unwrap();
        let factory = IDXGIFactory4::from_raw(raw);
        let adapter: IDXGIAdapter = factory.EnumWarpAdapter().unwrap();
        occam_create(
            adapter.as_raw(),
            D3D_FEATURE_LEVEL_11_0,
            &ID3D12Device::IID,
            &mut raw,
        )
        .ok()
        .unwrap();
        let device = ID3D12Device::from_raw(raw);
        let queue: ID3D12CommandQueue = device
            .CreateCommandQueue(&D3D12_COMMAND_QUEUE_DESC {
                Type: D3D12_COMMAND_LIST_TYPE_DIRECT,
                ..Default::default()
            })
            .unwrap();
        let allocator: ID3D12CommandAllocator = device
            .CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT)
            .unwrap();
        let bundles: ID3D12CommandAllocator = device
            .CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_BUNDLE)
            .unwrap();
        let bundle: ID3D12GraphicsCommandList = device
            .CreateCommandList(0, D3D12_COMMAND_LIST_TYPE_BUNDLE, &bundles, None)
            .unwrap();
        bundle.Close().unwrap();
        let mut target: Option<ID3D12Resource> = None;
        device
            .CreateCommittedResource(
                &D3D12_HEAP_PROPERTIES {
                    Type: D3D12_HEAP_TYPE_DEFAULT,
                    ..Default::default()
                },
                D3D12_HEAP_FLAG_NONE,
                &D3D12_RESOURCE_DESC {
                    Dimension: D3D12_RESOURCE_DIMENSION_TEXTURE2D,
                    Width: 64,
                    Height: 64,
                    DepthOrArraySize: 1,
                    MipLevels: 1,
                    Format: DXGI_FORMAT_R8G8B8A8_UNORM,
                    SampleDesc: DXGI_SAMPLE_DESC {
                        Count: 1,
                        Quality: 0,
                    },
                    Flags: D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET,
                    ..Default::default()
                },
                D3D12_RESOURCE_STATE_RENDER_TARGET,
                None,
                &mut target,
            )
            .unwrap();
        let target = target.unwrap();
        let heap: ID3D12DescriptorHeap = device
            .CreateDescriptorHeap(&D3D12_DESCRIPTOR_HEAP_DESC {
                Type: D3D12_DESCRIPTOR_HEAP_TYPE_RTV,
                NumDescriptors: 1,
                ..Default::default()
            })
            .unwrap();
        let view = heap.GetCPUDescriptorHandleForHeapStart();
        device.CreateRenderTargetView(&target, None, view);

        // A list made while the frame is armed draws to the target (an empty bundle counts as a draw) and leaves its
        // pass open at Close: the submission copies the target's first use, and the pass's end in a list of its own.
        journal::arm_now(&root, 1);
        let list: ID3D12GraphicsCommandList = device
            .CreateCommandList(0, D3D12_COMMAND_LIST_TYPE_DIRECT, &allocator, None)
            .unwrap();
        list.OMSetRenderTargets(1, Some(&view), false, None);
        list.ExecuteBundle(&bundle);
        list.Close().unwrap();

        // The real device's methods taken over, as a translation layer adopting it does.
        let taken_over = take_over(
            &device,
            &[
                (
                    std::mem::offset_of!(ID3D12Device_Vtbl, CreateCommandAllocator),
                    taken_allocator as *const () as usize,
                    &ALLOCATOR,
                ),
                (
                    std::mem::offset_of!(ID3D12Device_Vtbl, CreateCommandList),
                    taken_list as *const () as usize,
                    &LIST,
                ),
            ],
        );
        queue.ExecuteCommandLists(&[Some(list.cast().unwrap())]);
        let taken = TAKEN.load(Ordering::SeqCst);
        drop(taken_over);
        assert!(
            taken > 0,
            "the submission made its copies on the real device"
        );

        let fence: ID3D12Fence = device.CreateFence(0, D3D12_FENCE_FLAG_NONE).unwrap();
        queue.Signal(&fence, 1).unwrap();
        while fence.GetCompletedValue() < 1 {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        drop((
            fence, list, heap, target, bundle, bundles, allocator, queue, device, adapter, factory,
        ));
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// Between two frames of a series, lists are instrumented throughout: the Present that closes a frame writes it
/// before it arms the next, and the lists other threads reset meanwhile are the next frame's. The probe sees it from
/// the real device's GetAdapterLuid, which that Present asks in between (for the capture's adapter). In a process of
/// its own: arming changes what every other test's lists do.
#[test]
fn lists_reset_between_two_frames_of_a_series_are_instrumented() {
    let root = std::env::temp_dir().join(format!("occam-series-{}", std::process::id()));
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "d3d12::tests::series_probe",
            "--ignored",
            "--nocapture",
        ])
        .env("OCCAM_DIR", &root)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&root);
    assert!(
        output.status.success(),
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
}

/// The real device's GetAdapterLuid before the probe took it over, and what `instrumenting` said in it.
static LUID: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static ASKED: AtomicU32 = AtomicU32::new(0);
static INSTRUMENTING: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn taken_luid(
    this: *mut c_void,
    out: *mut windows::Win32::Foundation::LUID,
) {
    ASKED.fetch_add(1, Ordering::SeqCst);
    INSTRUMENTING.store(passes::instrumenting(), Ordering::SeqCst);
    let real: unsafe extern "system" fn(*mut c_void, *mut windows::Win32::Foundation::LUID) =
        unsafe { std::mem::transmute(LUID.load(Ordering::SeqCst)) };
    unsafe { real(this, out) }
}

#[test]
#[ignore = "WARP subprocess fixture that captures a series, run by lists_reset_between_two_frames_of_a_series_are_instrumented"]
fn series_probe() {
    use windows::Win32::Graphics::Direct3D::D3D_FEATURE_LEVEL_11_0;
    use windows::Win32::Graphics::Dxgi::*;
    let root = crate::log::folder().expect("OCCAM_DIR");
    unsafe {
        let mut raw = core::ptr::null_mut();
        crate::CreateDXGIFactory2(0, &IDXGIFactory4::IID, &mut raw)
            .ok()
            .unwrap();
        let factory = IDXGIFactory4::from_raw(raw);
        let adapter: IDXGIAdapter = factory.EnumWarpAdapter().unwrap();
        occam_create(
            adapter.as_raw(),
            D3D_FEATURE_LEVEL_11_0,
            &ID3D12Device::IID,
            &mut raw,
        )
        .ok()
        .unwrap();
        let device = ID3D12Device::from_raw(raw);
        journal::arm_now(&root, 2);
        let taken_over = take_over(
            &device,
            &[(
                std::mem::offset_of!(ID3D12Device_Vtbl, GetAdapterLuid),
                taken_luid as *const () as usize,
                &LUID,
            )],
        );
        // Closes the first frame and arms the second.
        journal::present(1, None);
        drop(taken_over);
        assert!(
            ASKED.load(Ordering::SeqCst) > 0,
            "the Present asked for the adapter"
        );
        assert!(
            INSTRUMENTING.load(Ordering::SeqCst),
            "lists reset while the first frame was written are instrumented"
        );
        assert!(
            passes::ARMED.load(Ordering::Acquire),
            "the second frame is armed"
        );
        assert!(
            !passes::EARLY.load(Ordering::Acquire),
            "and instruments lists itself"
        );
        drop((device, adapter, factory));
    }
}
