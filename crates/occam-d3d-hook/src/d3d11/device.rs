//! The device and its contexts.
//!
//! Each wrapper is a face of its real object ([`crate::faces`]): its count is the object's, and it is freed when the
//! object is destroyed. The immediate context lives inside the device, as the real one lives as long as its device.
//!
//! The device is also its own DXGI device (`IDXGIDevice` to `IDXGIDevice4`), as in DXVK: the usual way to a swap chain
//! is device -> IDXGIDevice -> GetAdapter -> GetParent (the factory) -> CreateSwapChain, and every object on that path
//! has to be occam's for the swap chain to be. The DXGI device lives inside the device like the immediate context.

use core::ffi::c_void;
use core::mem::ManuallyDrop;

use windows::Win32::Foundation::{E_NOINTERFACE, E_POINTER, RECT, S_OK};
use windows::Win32::Graphics::Direct3D11::*;
use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT;
use windows::Win32::Graphics::Dxgi::{
    IDXGIDevice, IDXGIDevice1, IDXGIDevice2, IDXGIDevice3, IDXGIDevice4, IDXGIDevice4_Vtbl,
    IDXGIObject,
};
use windows::core::{BOOL, GUID, HRESULT, IUnknown, Interface};

use crate::com::answer_query;
use crate::d3d11::capture::{self, ops, tiled};
use crate::d3d11::shaders::{self, Stage};
use crate::d3d11::{children, overrides};
use crate::d3d11::{recorder, registry};
use crate::faces::{self, Kind, unowned};
use crate::log::log;
use crate::vtables::context::{ContextMethods, real as real_context};
use crate::vtables::device::{DeviceMethods, real};
use crate::vtables::dxgi_device::{DxgiDeviceMethods, real as real_dxgi_device};

#[repr(C)]
pub struct Device {
    vtbl: *const ID3D11Device5_Vtbl,
    /// The real device, without a reference of occam's.
    inner: ManuallyDrop<ID3D11Device5>,
    immediate: Context,
    dxgi: DxgiDevice,
}

/// The device's `IDXGIDevice4` face.
#[repr(C)]
pub struct DxgiDevice {
    vtbl: *const IDXGIDevice4_Vtbl,
    inner: ManuallyDrop<IDXGIDevice4>,
    device: *const Device,
}

#[repr(C)]
pub struct Context {
    vtbl: *const ID3D11DeviceContext4_Vtbl,
    /// The real context, without a reference of occam's.
    inner: ManuallyDrop<ID3D11DeviceContext4>,
    /// Its device's wrapper, alive while the context is: a context holds its device.
    device: *const Device,
    deferred: bool,
    /// occam's number for the context, in captures.
    id: u32,
    coverage: capture::coverage::Coverage,
    recorder: Option<recorder::Recorder>,
    reconstructed: bool,
    rebuild_error: std::sync::Mutex<Option<windows::core::Error>>,
}

static DEVICE_VTBL: ID3D11Device5_Vtbl = crate::vtables::device::vtable::<Device>();
static CONTEXT_VTBL: ID3D11DeviceContext4_Vtbl = crate::vtables::context::vtable::<Context>();
static DXGI_DEVICE_VTBL: IDXGIDevice4_Vtbl = crate::vtables::dxgi_device::vtable::<DxgiDevice>();

const DXGI_DEVICE_IIDS: [GUID; 6] = [
    IDXGIObject::IID,
    IDXGIDevice::IID,
    IDXGIDevice1::IID,
    IDXGIDevice2::IID,
    IDXGIDevice3::IID,
    IDXGIDevice4::IID,
];

const DEVICE_IIDS: [GUID; 7] = [
    IUnknown::IID,
    ID3D11Device::IID,
    ID3D11Device1::IID,
    ID3D11Device2::IID,
    ID3D11Device3::IID,
    ID3D11Device4::IID,
    ID3D11Device5::IID,
];

const CONTEXT_IIDS: [GUID; 7] = [
    IUnknown::IID,
    ID3D11DeviceChild::IID,
    ID3D11DeviceContext::IID,
    ID3D11DeviceContext1::IID,
    ID3D11DeviceContext2::IID,
    ID3D11DeviceContext3::IID,
    ID3D11DeviceContext4::IID,
];

impl Context {
    fn capturing(&self) -> bool {
        capture::armed() && self.recorder.is_none()
    }

    unsafe fn rebuild(&self, plan: &recorder::Plan) -> windows::core::Result<ID3D11CommandList> {
        let device = unsafe { &*self.device };
        let mut inner = None;
        unsafe { device.inner.CreateDeferredContext3(0, Some(&mut inner)) }?;
        let wrapper = device
            .wrap_context(inner.unwrap().cast()?, None, true)
            .map_err(|_| windows::core::Error::from(E_NOINTERFACE))?;
        let context = unsafe { ID3D11DeviceContext4::from_raw(wrapper.cast()) };
        if let Err(e) = unsafe { plan.replay(context.as_raw()) } {
            capture::discard_pending(unsafe { (*wrapper).id });
            return Err(e);
        }
        if let Some(e) = unsafe { &*wrapper }
            .rebuild_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            capture::discard_pending(unsafe { (*wrapper).id });
            return Err(e);
        }
        let mut list = None;
        unsafe { context.FinishCommandList(false, Some(&mut list)) }?;
        let list = list.unwrap();
        capture::list_recorded_before(list.as_raw(), plan.frame < crate::dxgi::frame());
        Ok(list)
    }

    /// Runs the real draw or dispatch, with the overrides that hold for it if any are loaded.
    fn run(&self, compute: bool, real: impl FnOnce()) {
        if !self.reconstructed && overrides::active() {
            unsafe {
                overrides::around(
                    &self.inner,
                    compute,
                    |rule| {
                        if let Some(r) = &self.recorder {
                            r.gap("live override changed the recorded command list");
                        }
                        if self.capturing() {
                            capture::rule_applied(self.ctx(), rule);
                        }
                    },
                    real,
                )
            }
        } else {
            real()
        }
        if self.capturing() {
            capture::after_draw(self.ctx());
        }
    }

    /// Records a draw or dispatch if a capture is running.
    fn draw(&self, call: &'static str, args: &[i64]) {
        if self.capturing() {
            capture::on_draw(self.ctx(), call, args);
        }
    }

    /// Targets about to be bound on this context, if a capture is running (see [`capture::targets_changing`]).
    unsafe fn targets_changing(&self, count: u32, rtvs: *const *mut c_void, dsv: *mut c_void) {
        if self.capturing() {
            let rtvs = if rtvs.is_null() || count == 0 {
                &[][..]
            } else {
                unsafe { core::slice::from_raw_parts(rtvs, count.min(8) as usize) }
            };
            unsafe { capture::targets_changing(self.ctx(), rtvs, dsv) };
        }
    }

    /// An update: recorded while a capture runs, else only noted on the resource's registry entry.
    #[allow(clippy::too_many_arguments)]
    unsafe fn update(
        &self,
        call: &'static str,
        dst: *mut c_void,
        sub: u32,
        region: *const D3D11_BOX,
        data: *const c_void,
        row: u32,
        depth: u32,
        flags: u32,
    ) {
        if dst.is_null() || data.is_null() {
            return;
        }
        // Emulated command lists add the destination offset to UpdateSubresource's source pointer.
        // Record those bytes, including when the application already compensated for that runtime behavior.
        // UpdateSubresource1 and native command lists use the supplied pointer without this offset.
        let mut data = data;
        if self.deferred && call == "UpdateSubresource" && !region.is_null() {
            let mut threading = D3D11_FEATURE_DATA_THREADING::default();
            let emulated = unsafe { self.inner.GetDevice() }.is_ok_and(|device| {
                unsafe {
                    device.CheckFeatureSupport(
                        D3D11_FEATURE_THREADING,
                        (&mut threading as *mut D3D11_FEATURE_DATA_THREADING).cast(),
                        size_of_val(&threading) as u32,
                    )
                }
                .is_ok()
                    && !threading.DriverCommandLists.as_bool()
            });
            if emulated
                && let Some(resource) = unsafe { ID3D11Resource::from_raw_borrowed(&dst) }
                && let Some(dims) = registry::dims_of(resource)
                && let Some(offset) =
                    registry::source_offset(&dims, unsafe { &*region }, row, depth)
            {
                data = data.wrapping_byte_add(offset);
            }
        }
        if let Some(r) = &self.recorder {
            unsafe { r.update(dst, sub, region, data, row, depth, flags) };
        }
        if self.capturing() {
            unsafe { ops::update(self.ctx(), call, dst, sub, region, data, row, depth, flags) };
        } else if let Some(r) = unsafe { ID3D11Resource::from_raw_borrowed(&dst) } {
            let region = if region.is_null() {
                None
            } else {
                Some(unsafe { &*region })
            };
            unsafe { registry::updated(r, sub, region, data, row, depth, false) };
        }
    }

    /// This context as the capture's ops name it.
    fn ctx(&self) -> ops::Ctx<'_> {
        ops::Ctx {
            c: &self.inner,
            id: self.id,
            deferred: self.deferred,
        }
    }

    /// Records an indirect draw or dispatch if a capture is running: its arguments are the buffer's id and offset.
    unsafe fn draw_indirect(&self, call: &'static str, buffer: *mut c_void, offset: u32) {
        if self.capturing() {
            unsafe { capture::on_indirect(self.ctx(), call, buffer, offset) };
        }
    }
}

impl Device {
    /// Wraps a device the real runtime created. Takes over the caller's reference to `device` and returns the
    /// wrapper with one reference, or gives `device` back if it is not an `ID3D11Device5`.
    pub fn wrap(device: ID3D11Device) -> Result<*mut Device, ID3D11Device> {
        let Ok(inner) = device.cast::<ID3D11Device5>() else {
            log!("device is not an ID3D11Device5: left unwrapped");
            return Err(device);
        };
        let immediate = match unsafe { inner.GetImmediateContext3() }
            .and_then(|c| c.cast::<ID3D11DeviceContext4>())
        {
            Ok(c) => c,
            Err(e) => {
                log!(
                    "immediate context is not an ID3D11DeviceContext4 ({e}): device left unwrapped"
                );
                return Err(device);
            }
        };
        let dxgi = match inner.cast::<IDXGIDevice4>() {
            Ok(d) => d,
            Err(e) => {
                log!("device is not an IDXGIDevice4 ({e}): left unwrapped");
                return Err(device);
            }
        };
        // The caller's reference is the game's, through the wrapper; these are occam's, and given back.
        let (inner, immediate, dxgi) = (unowned(inner), unowned(immediate), unowned(dxgi));
        let wrapper = Box::into_raw(Box::new(Device {
            vtbl: &DEVICE_VTBL,
            inner,
            dxgi: DxgiDevice {
                vtbl: &DXGI_DEVICE_VTBL,
                inner: dxgi,
                device: core::ptr::null(),
            },
            immediate: Context {
                vtbl: &CONTEXT_VTBL,
                inner: immediate,
                device: core::ptr::null(),
                deferred: false,
                id: capture::next_context_id(),
                coverage: Default::default(),
                recorder: None,
                reconstructed: false,
                rebuild_error: Default::default(),
            },
        }));
        unsafe {
            (*wrapper).immediate.device = wrapper;
            (*wrapper).dxgi.device = wrapper;
        }
        let address = wrapper as usize;
        let real = unsafe { (*wrapper).inner.as_raw() };
        unsafe {
            faces::register(
                Kind::Device,
                address,
                &[real, (*wrapper).dxgi.inner.as_raw()],
            )
        };
        unsafe {
            faces::watch(real, move || {
                log!("device {address:#x} destroyed");
                faces::forget(address);
                faces::later(Box::from_raw(address as *mut Device));
            })
        };
        log!("wrapped device {:p} as {wrapper:p}", device.as_raw());
        core::mem::forget(device);
        Ok(wrapper)
    }

    /// Wraps a deferred context this device made; the caller's reference to `real` is the wrapper's.
    fn wrap_context(
        &self,
        real: ID3D11DeviceContext,
        recorder: Option<recorder::Recorder>,
        reconstructed: bool,
    ) -> Result<*mut Context, ID3D11DeviceContext> {
        let inner = match real.cast::<ID3D11DeviceContext4>() {
            Ok(c) => unowned(c),
            Err(e) => {
                log!("deferred context is not an ID3D11DeviceContext4 ({e}): left unwrapped");
                return Err(real);
            }
        };
        let id = capture::next_context_id();
        let wrapper = Box::into_raw(Box::new(Context {
            vtbl: &CONTEXT_VTBL,
            inner,
            device: self,
            deferred: true,
            id,
            coverage: Default::default(),
            recorder,
            reconstructed,
            rebuild_error: Default::default(),
        }));
        let address = wrapper as usize;
        unsafe {
            faces::watch(real.as_raw(), move || {
                faces::later(tiled::context_destroyed(id));
                faces::later(Box::from_raw(address as *mut Context));
            })
        };
        core::mem::forget(real);
        Ok(wrapper)
    }

    /// If `object` is one of our devices (either face), the real device under it; otherwise `object` unchanged.
    pub fn unwrap_raw(object: *mut c_void) -> *mut c_void {
        match Self::from_raw(object) {
            Some(device) => device.inner.as_raw(),
            None => object,
        }
    }

    /// `object` as one of our devices, if it is one: its `ID3D11Device` face or its `IDXGIDevice` face.
    pub fn from_raw<'a>(object: *mut c_void) -> Option<&'a Device> {
        if object.is_null() {
            return None;
        }
        let vtbl = unsafe { *(object as *const *const c_void) };
        if core::ptr::eq(vtbl, (&DEVICE_VTBL as *const ID3D11Device5_Vtbl).cast()) {
            return Some(unsafe { &*(object as *const Device) });
        }
        if core::ptr::eq(vtbl, (&DXGI_DEVICE_VTBL as *const IDXGIDevice4_Vtbl).cast()) {
            return Some(unsafe { &*(*(object as *const DxgiDevice)).device });
        }
        None
    }

    pub fn immediate(&self) -> &Context {
        &self.immediate
    }

    pub fn immediate_raw(&self) -> *mut c_void {
        &self.immediate as *const Context as *mut c_void
    }

    /// Hands out the immediate context with a reference.
    unsafe fn give_immediate(&self, out: *mut *mut c_void) {
        if out.is_null() {
            return;
        }
        unsafe {
            self.immediate.AddRef();
            *out = self.immediate_raw();
        }
    }

    /// Replaces the real deferred context the runtime wrote to `out` with a wrapper.
    unsafe fn wrap_deferred(&self, hr: HRESULT, out: *mut *mut c_void) -> HRESULT {
        if hr.is_err() || out.is_null() || unsafe { (*out).is_null() } {
            return hr;
        }
        let real = unsafe { ID3D11DeviceContext::from_raw(*out) };
        unsafe {
            *out = match self.wrap_context(real, Some(Default::default()), false) {
                Ok(wrapper) => wrapper.cast(),
                Err(real) => real.into_raw(),
            }
        };
        hr
    }
}

unsafe impl DeviceMethods for Device {
    fn inner(&self) -> *mut c_void {
        self.inner.as_raw()
    }

    unsafe fn QueryInterface(&self, iid: *const GUID, out: *mut *mut c_void) -> HRESULT {
        if !iid.is_null() && !out.is_null() && DXGI_DEVICE_IIDS.contains(unsafe { &*iid }) {
            unsafe {
                self.AddRef();
                *out = &self.dxgi as *const DxgiDevice as *mut c_void;
            }
            return S_OK;
        }
        unsafe {
            answer_query(
                "device",
                self as *const _ as _,
                self.inner(),
                &DEVICE_IIDS,
                iid,
                out,
                || {
                    self.AddRef();
                },
            )
        }
    }

    unsafe fn AddRef(&self) -> u32 {
        unsafe { faces::add_ref(self.inner()) }
    }

    unsafe fn Release(&self) -> u32 {
        unsafe { faces::release(self.inner()) }
    }

    /// Each object the device makes answers `GetDevice` with this wrapper ([`children`]).
    unsafe fn made(&self, object: *mut c_void) {
        unsafe { children::adopt(object) };
    }

    unsafe fn GetImmediateContext(&self, a0: *mut *mut c_void) {
        unsafe { self.give_immediate(a0) }
    }

    unsafe fn GetImmediateContext1(&self, a0: *mut *mut c_void) {
        unsafe { self.give_immediate(a0) }
    }

    unsafe fn GetImmediateContext2(&self, a0: *mut *mut c_void) {
        unsafe { self.give_immediate(a0) }
    }

    unsafe fn GetImmediateContext3(&self, a0: *mut *mut c_void) {
        unsafe { self.give_immediate(a0) }
    }

    unsafe fn CreateVertexShader(
        &self,
        a0: *const c_void,
        a1: usize,
        a2: *mut c_void,
        a3: *mut *mut c_void,
    ) -> HRESULT {
        let hr = unsafe { real::CreateVertexShader(self.inner(), a0, a1, a2, a3) };
        unsafe { shaders::created(Stage::Vertex, a0, a1, hr, a3) };
        hr
    }

    unsafe fn CreateHullShader(
        &self,
        a0: *const c_void,
        a1: usize,
        a2: *mut c_void,
        a3: *mut *mut c_void,
    ) -> HRESULT {
        let hr = unsafe { real::CreateHullShader(self.inner(), a0, a1, a2, a3) };
        unsafe { shaders::created(Stage::Hull, a0, a1, hr, a3) };
        hr
    }

    unsafe fn CreateDomainShader(
        &self,
        a0: *const c_void,
        a1: usize,
        a2: *mut c_void,
        a3: *mut *mut c_void,
    ) -> HRESULT {
        let hr = unsafe { real::CreateDomainShader(self.inner(), a0, a1, a2, a3) };
        unsafe { shaders::created(Stage::Domain, a0, a1, hr, a3) };
        hr
    }

    unsafe fn CreateGeometryShader(
        &self,
        a0: *const c_void,
        a1: usize,
        a2: *mut c_void,
        a3: *mut *mut c_void,
    ) -> HRESULT {
        let hr = unsafe { real::CreateGeometryShader(self.inner(), a0, a1, a2, a3) };
        unsafe { shaders::created(Stage::Geometry, a0, a1, hr, a3) };
        hr
    }

    unsafe fn CreateGeometryShaderWithStreamOutput(
        &self,
        a0: *const c_void,
        a1: usize,
        a2: *const D3D11_SO_DECLARATION_ENTRY,
        a3: u32,
        a4: *const u32,
        a5: u32,
        a6: u32,
        a7: *mut c_void,
        a8: *mut *mut c_void,
    ) -> HRESULT {
        let hr = unsafe {
            real::CreateGeometryShaderWithStreamOutput(
                self.inner(),
                a0,
                a1,
                a2,
                a3,
                a4,
                a5,
                a6,
                a7,
                a8,
            )
        };
        unsafe { shaders::created(Stage::Geometry, a0, a1, hr, a8) };
        hr
    }

    unsafe fn CreatePixelShader(
        &self,
        a0: *const c_void,
        a1: usize,
        a2: *mut c_void,
        a3: *mut *mut c_void,
    ) -> HRESULT {
        let hr = unsafe { real::CreatePixelShader(self.inner(), a0, a1, a2, a3) };
        unsafe { shaders::created(Stage::Pixel, a0, a1, hr, a3) };
        hr
    }

    unsafe fn CreateComputeShader(
        &self,
        a0: *const c_void,
        a1: usize,
        a2: *mut c_void,
        a3: *mut *mut c_void,
    ) -> HRESULT {
        let hr = unsafe { real::CreateComputeShader(self.inner(), a0, a1, a2, a3) };
        unsafe { shaders::created(Stage::Compute, a0, a1, hr, a3) };
        hr
    }

    unsafe fn CreateBuffer(
        &self,
        a0: *const D3D11_BUFFER_DESC,
        a1: *const D3D11_SUBRESOURCE_DATA,
        a2: *mut *mut c_void,
    ) -> HRESULT {
        let hr = unsafe { real::CreateBuffer(self.inner(), a0, a1, a2) };
        unsafe { registry::created(hr, a2, a1) };
        hr
    }

    unsafe fn CreateTexture1D(
        &self,
        a0: *const D3D11_TEXTURE1D_DESC,
        a1: *const D3D11_SUBRESOURCE_DATA,
        a2: *mut *mut c_void,
    ) -> HRESULT {
        let hr = unsafe { real::CreateTexture1D(self.inner(), a0, a1, a2) };
        unsafe { registry::created(hr, a2, a1) };
        hr
    }

    unsafe fn CreateTexture2D(
        &self,
        a0: *const D3D11_TEXTURE2D_DESC,
        a1: *const D3D11_SUBRESOURCE_DATA,
        a2: *mut *mut c_void,
    ) -> HRESULT {
        let hr = unsafe { real::CreateTexture2D(self.inner(), a0, a1, a2) };
        unsafe { registry::created(hr, a2, a1) };
        hr
    }

    unsafe fn CreateTexture3D(
        &self,
        a0: *const D3D11_TEXTURE3D_DESC,
        a1: *const D3D11_SUBRESOURCE_DATA,
        a2: *mut *mut c_void,
    ) -> HRESULT {
        let hr = unsafe { real::CreateTexture3D(self.inner(), a0, a1, a2) };
        unsafe { registry::created(hr, a2, a1) };
        hr
    }

    unsafe fn CreateTexture2D1(
        &self,
        a0: *const D3D11_TEXTURE2D_DESC1,
        a1: *const D3D11_SUBRESOURCE_DATA,
        a2: *mut *mut c_void,
    ) -> HRESULT {
        let hr = unsafe { real::CreateTexture2D1(self.inner(), a0, a1, a2) };
        unsafe { registry::created(hr, a2, a1) };
        hr
    }

    unsafe fn CreateTexture3D1(
        &self,
        a0: *const D3D11_TEXTURE3D_DESC1,
        a1: *const D3D11_SUBRESOURCE_DATA,
        a2: *mut *mut c_void,
    ) -> HRESULT {
        let hr = unsafe { real::CreateTexture3D1(self.inner(), a0, a1, a2) };
        unsafe { registry::created(hr, a2, a1) };
        hr
    }

    unsafe fn WriteToSubresource(
        &self,
        dst: *mut c_void,
        sub: u32,
        region: *const D3D11_BOX,
        data: *const c_void,
        row: u32,
        depth: u32,
    ) {
        // The runtime requires this texture to be mapped with a null output pointer. Map already copied its
        // initial contents while it was still legal to issue GPU work; record only the caller's bytes here.
        let empty = !region.is_null()
            && unsafe {
                let b = &*region;
                b.left >= b.right || b.top >= b.bottom || b.front >= b.back
            };
        if !empty {
            if capture::armed() {
                ops::default_write_start(dst);
            }
            unsafe {
                self.immediate()
                    .update("WriteToSubresource", dst, sub, region, data, row, depth, 0)
            };
        }
        unsafe { real::WriteToSubresource(self.inner(), dst, sub, region, data, row, depth) };
    }

    unsafe fn CreateInputLayout(
        &self,
        a0: *const D3D11_INPUT_ELEMENT_DESC,
        a1: u32,
        a2: *const c_void,
        a3: usize,
        a4: *mut *mut c_void,
    ) -> HRESULT {
        let hr = unsafe { real::CreateInputLayout(self.inner(), a0, a1, a2, a3, a4) };
        unsafe { capture::input_layout_created(hr, a0, a1, a2, a3, a4) };
        hr
    }

    unsafe fn CreateDeferredContext(&self, a0: u32, a1: *mut *mut c_void) -> HRESULT {
        unsafe { self.wrap_deferred(real::CreateDeferredContext(self.inner(), a0, a1), a1) }
    }

    unsafe fn CreateDeferredContext1(&self, a0: u32, a1: *mut *mut c_void) -> HRESULT {
        unsafe { self.wrap_deferred(real::CreateDeferredContext1(self.inner(), a0, a1), a1) }
    }

    unsafe fn CreateDeferredContext2(&self, a0: u32, a1: *mut *mut c_void) -> HRESULT {
        unsafe { self.wrap_deferred(real::CreateDeferredContext2(self.inner(), a0, a1), a1) }
    }

    unsafe fn CreateDeferredContext3(&self, a0: u32, a1: *mut *mut c_void) -> HRESULT {
        unsafe { self.wrap_deferred(real::CreateDeferredContext3(self.inner(), a0, a1), a1) }
    }
}

unsafe impl DxgiDeviceMethods for DxgiDevice {
    fn inner(&self) -> *mut c_void {
        self.inner.as_raw()
    }

    unsafe fn QueryInterface(&self, iid: *const GUID, out: *mut *mut c_void) -> HRESULT {
        unsafe { (*self.device).QueryInterface(iid, out) }
    }

    unsafe fn AddRef(&self) -> u32 {
        unsafe { (*self.device).AddRef() }
    }

    unsafe fn Release(&self) -> u32 {
        unsafe { (*self.device).Release() }
    }

    unsafe fn GetAdapter(&self, a0: *mut *mut c_void) -> HRESULT {
        if a0.is_null() {
            return E_POINTER;
        }
        unsafe {
            let hr = real_dxgi_device::GetAdapter(self.inner(), a0);
            crate::dxgi::give(hr, &windows::Win32::Graphics::Dxgi::IDXGIAdapter::IID, a0)
        }
    }

    /// The parent of a DXGI device is its adapter.
    unsafe fn GetParent(&self, a0: *const GUID, a1: *mut *mut c_void) -> HRESULT {
        unsafe { crate::dxgi::give(real_dxgi_device::GetParent(self.inner(), a0, a1), a0, a1) }
    }
}

unsafe impl ContextMethods for Context {
    fn recorder(&self) -> Option<&recorder::Recorder> {
        self.recorder.as_ref()
    }
    fn before_command(&self) {
        if self.deferred {
            self.coverage.command();
        }
    }

    fn inner(&self) -> *mut c_void {
        self.inner.as_raw()
    }

    unsafe fn QueryInterface(&self, iid: *const GUID, out: *mut *mut c_void) -> HRESULT {
        let kind = if self.deferred {
            "deferred context"
        } else {
            "immediate context"
        };
        unsafe {
            answer_query(
                kind,
                self as *const _ as _,
                self.inner(),
                &CONTEXT_IIDS,
                iid,
                out,
                || {
                    self.AddRef();
                },
            )
        }
    }

    unsafe fn AddRef(&self) -> u32 {
        unsafe { faces::add_ref(self.inner()) }
    }

    unsafe fn Release(&self) -> u32 {
        unsafe { faces::release(self.inner()) }
    }

    unsafe fn Draw(&self, a0: u32, a1: u32) {
        self.draw("Draw", &[a0.into(), a1.into()]);
        self.run(false, || unsafe {
            real_context::Draw(self.inner(), a0, a1)
        })
    }

    unsafe fn DrawIndexed(&self, a0: u32, a1: u32, a2: i32) {
        self.draw("DrawIndexed", &[a0.into(), a1.into(), a2.into()]);
        self.run(false, || unsafe {
            real_context::DrawIndexed(self.inner(), a0, a1, a2)
        })
    }

    unsafe fn DrawInstanced(&self, a0: u32, a1: u32, a2: u32, a3: u32) {
        self.draw(
            "DrawInstanced",
            &[a0.into(), a1.into(), a2.into(), a3.into()],
        );
        self.run(false, || unsafe {
            real_context::DrawInstanced(self.inner(), a0, a1, a2, a3)
        })
    }

    unsafe fn DrawIndexedInstanced(&self, a0: u32, a1: u32, a2: u32, a3: i32, a4: u32) {
        self.draw(
            "DrawIndexedInstanced",
            &[a0.into(), a1.into(), a2.into(), a3.into(), a4.into()],
        );
        self.run(false, || unsafe {
            real_context::DrawIndexedInstanced(self.inner(), a0, a1, a2, a3, a4)
        })
    }

    unsafe fn DrawAuto(&self) {
        self.draw("DrawAuto", &[]);
        self.run(false, || unsafe { real_context::DrawAuto(self.inner()) })
    }

    unsafe fn DrawInstancedIndirect(&self, a0: *mut c_void, a1: u32) {
        unsafe {
            self.draw_indirect("DrawInstancedIndirect", a0, a1);
            self.run(false, || {
                real_context::DrawInstancedIndirect(self.inner(), a0, a1)
            })
        }
    }

    unsafe fn DrawIndexedInstancedIndirect(&self, a0: *mut c_void, a1: u32) {
        unsafe {
            self.draw_indirect("DrawIndexedInstancedIndirect", a0, a1);
            self.run(false, || {
                real_context::DrawIndexedInstancedIndirect(self.inner(), a0, a1)
            })
        }
    }

    unsafe fn Dispatch(&self, a0: u32, a1: u32, a2: u32) {
        self.draw("Dispatch", &[a0.into(), a1.into(), a2.into()]);
        self.run(true, || unsafe {
            real_context::Dispatch(self.inner(), a0, a1, a2)
        })
    }

    unsafe fn DispatchIndirect(&self, a0: *mut c_void, a1: u32) {
        unsafe {
            self.draw_indirect("DispatchIndirect", a0, a1);
            self.run(true, || {
                real_context::DispatchIndirect(self.inner(), a0, a1)
            })
        }
    }

    unsafe fn Map(
        &self,
        a0: *mut c_void,
        a1: u32,
        a2: D3D11_MAP,
        a3: u32,
        a4: *mut D3D11_MAPPED_SUBRESOURCE,
    ) -> HRESULT {
        if let Some(r) = &self.recorder {
            let hr = unsafe { real_context::Map(self.inner(), a0, a1, a2, a3, a4) };
            if hr.is_ok() {
                unsafe { r.mapped(a0, a1, a2, a3, a4) };
            }
            hr
        } else {
            unsafe {
                ops::map(self.ctx(), a0, a1, a2, a4, || {
                    real_context::Map(self.inner(), a0, a1, a2, a3, a4)
                })
            }
        }
    }

    unsafe fn Unmap(&self, a0: *mut c_void, a1: u32) {
        if let Some(r) = &self.recorder {
            unsafe {
                r.unmap(a0, a1);
                real_context::Unmap(self.inner(), a0, a1)
            };
        } else {
            unsafe {
                ops::unmap(&self.inner, a0, a1, || {
                    real_context::Unmap(self.inner(), a0, a1)
                })
            };
        }
    }

    unsafe fn UpdateSubresource(
        &self,
        a0: *mut c_void,
        a1: u32,
        a2: *const D3D11_BOX,
        a3: *const c_void,
        a4: u32,
        a5: u32,
    ) {
        unsafe {
            self.update("UpdateSubresource", a0, a1, a2, a3, a4, a5, 0);
            real_context::UpdateSubresource(self.inner(), a0, a1, a2, a3, a4, a5)
        }
    }

    unsafe fn UpdateSubresource1(
        &self,
        a0: *mut c_void,
        a1: u32,
        a2: *const D3D11_BOX,
        a3: *const c_void,
        a4: u32,
        a5: u32,
        a6: u32,
    ) {
        unsafe {
            self.update("UpdateSubresource1", a0, a1, a2, a3, a4, a5, a6);
            real_context::UpdateSubresource1(self.inner(), a0, a1, a2, a3, a4, a5, a6)
        }
    }

    unsafe fn CopyResource(&self, a0: *mut c_void, a1: *mut c_void) {
        if self.capturing() {
            ops::copy_resource(self.ctx(), a0, a1);
        }
        unsafe { real_context::CopyResource(self.inner(), a0, a1) }
    }

    unsafe fn CopySubresourceRegion(
        &self,
        a0: *mut c_void,
        a1: u32,
        a2: u32,
        a3: u32,
        a4: u32,
        a5: *mut c_void,
        a6: u32,
        a7: *const D3D11_BOX,
    ) {
        if self.capturing() {
            let call = "CopySubresourceRegion";
            ops::copy_region(self.ctx(), call, a0, a1, [a2, a3, a4], a5, a6, a7, 0);
        }
        unsafe { real_context::CopySubresourceRegion(self.inner(), a0, a1, a2, a3, a4, a5, a6, a7) }
    }

    unsafe fn CopySubresourceRegion1(
        &self,
        a0: *mut c_void,
        a1: u32,
        a2: u32,
        a3: u32,
        a4: u32,
        a5: *mut c_void,
        a6: u32,
        a7: *const D3D11_BOX,
        a8: u32,
    ) {
        if self.capturing() {
            let call = "CopySubresourceRegion1";
            ops::copy_region(self.ctx(), call, a0, a1, [a2, a3, a4], a5, a6, a7, a8);
        }
        unsafe {
            real_context::CopySubresourceRegion1(self.inner(), a0, a1, a2, a3, a4, a5, a6, a7, a8)
        }
    }

    unsafe fn ClearRenderTargetView(&self, a0: *mut c_void, a1: *const f32) {
        if self.capturing() {
            ops::clear_rtv(self.ctx(), a0, a1);
        }
        unsafe { real_context::ClearRenderTargetView(self.inner(), a0, a1) }
        if self.capturing() {
            capture::after_clear(self.ctx());
        }
    }

    unsafe fn ClearDepthStencilView(&self, a0: *mut c_void, a1: u32, a2: f32, a3: u8) {
        if self.capturing() {
            ops::clear_dsv(self.ctx(), a0, a1, a2, a3);
        }
        unsafe { real_context::ClearDepthStencilView(self.inner(), a0, a1, a2, a3) }
        if self.capturing() {
            capture::after_clear(self.ctx());
        }
    }

    unsafe fn ClearUnorderedAccessViewUint(&self, a0: *mut c_void, a1: *const u32) {
        if self.capturing() {
            let values = if a1.is_null() {
                [0u32; 4]
            } else {
                unsafe { *(a1 as *const [u32; 4]) }
            };
            let call = "ClearUnorderedAccessViewUint";
            ops::clear_uav(self.ctx(), call, a0, values.to_vec().into());
        }
        unsafe { real_context::ClearUnorderedAccessViewUint(self.inner(), a0, a1) }
        if self.capturing() {
            capture::after_clear(self.ctx());
        }
    }

    unsafe fn ClearUnorderedAccessViewFloat(&self, a0: *mut c_void, a1: *const f32) {
        if self.capturing() {
            let values = if a1.is_null() {
                [0f32; 4]
            } else {
                unsafe { *(a1 as *const [f32; 4]) }
            };
            let call = "ClearUnorderedAccessViewFloat";
            ops::clear_uav(self.ctx(), call, a0, values.to_vec().into());
        }
        unsafe { real_context::ClearUnorderedAccessViewFloat(self.inner(), a0, a1) }
        if self.capturing() {
            capture::after_clear(self.ctx());
        }
    }

    unsafe fn ClearView(&self, a0: *mut c_void, a1: *const f32, a2: *const RECT, a3: u32) {
        if self.capturing() {
            ops::clear_view(self.ctx(), a0, a1, a2, a3);
        }
        unsafe { real_context::ClearView(self.inner(), a0, a1, a2, a3) }
        if self.capturing() {
            capture::after_clear(self.ctx());
        }
    }

    unsafe fn ResolveSubresource(
        &self,
        a0: *mut c_void,
        a1: u32,
        a2: *mut c_void,
        a3: u32,
        a4: DXGI_FORMAT,
    ) {
        if self.capturing() {
            ops::resolve(self.ctx(), a0, a1, a2, a3, a4.0);
        }
        unsafe { real_context::ResolveSubresource(self.inner(), a0, a1, a2, a3, a4) }
    }

    unsafe fn GenerateMips(&self, a0: *mut c_void) {
        if self.capturing() {
            ops::generate_mips(self.ctx(), a0);
        }
        unsafe { real_context::GenerateMips(self.inner(), a0) }
    }

    unsafe fn CopyStructureCount(&self, a0: *mut c_void, a1: u32, a2: *mut c_void) {
        if self.capturing() {
            ops::copy_structure_count(self.ctx(), a0, a1, a2);
        }
        unsafe { real_context::CopyStructureCount(self.inner(), a0, a1, a2) }
    }

    unsafe fn DiscardResource(&self, a0: *mut c_void) {
        if self.capturing() {
            ops::discard(self.ctx(), "DiscardResource", a0);
        }
        unsafe { real_context::DiscardResource(self.inner(), a0) }
    }

    unsafe fn DiscardView(&self, a0: *mut c_void) {
        if self.capturing() {
            ops::discard(self.ctx(), "DiscardView", a0);
        }
        unsafe { real_context::DiscardView(self.inner(), a0) }
    }

    unsafe fn DiscardView1(&self, a0: *mut c_void, a1: *const RECT, a2: u32) {
        if self.capturing() {
            ops::discard(self.ctx(), "DiscardView1", a0);
        }
        unsafe { real_context::DiscardView1(self.inner(), a0, a1, a2) }
    }

    unsafe fn CSSetUnorderedAccessViews(
        &self,
        a0: u32,
        a1: u32,
        a2: *const *mut c_void,
        a3: *const u32,
    ) {
        if self.capturing() {
            let call = "CSSetUnorderedAccessViews";
            ops::uav_counters(self.ctx(), call, a0, a2, a3, a1);
        }
        unsafe { real_context::CSSetUnorderedAccessViews(self.inner(), a0, a1, a2, a3) }
    }

    unsafe fn OMSetRenderTargets(&self, a0: u32, a1: *const *mut c_void, a2: *mut c_void) {
        unsafe { self.targets_changing(a0, a1, a2) };
        unsafe { real_context::OMSetRenderTargets(self.inner(), a0, a1, a2) }
    }

    unsafe fn OMSetRenderTargetsAndUnorderedAccessViews(
        &self,
        a0: u32,
        a1: *const *mut c_void,
        a2: *mut c_void,
        a3: u32,
        a4: u32,
        a5: *const *mut c_void,
        a6: *const u32,
    ) {
        if a0 != D3D11_KEEP_RENDER_TARGETS_AND_DEPTH_STENCIL {
            unsafe { self.targets_changing(a0, a1, a2) };
        }
        if self.capturing() && a4 != D3D11_KEEP_UNORDERED_ACCESS_VIEWS {
            let call = "OMSetRenderTargetsAndUnorderedAccessViews";
            ops::uav_counters(self.ctx(), call, a3, a5, a6, a4);
        }
        unsafe {
            real_context::OMSetRenderTargetsAndUnorderedAccessViews(
                self.inner(),
                a0,
                a1,
                a2,
                a3,
                a4,
                a5,
                a6,
            )
        }
    }

    unsafe fn ClearState(&self) {
        unsafe { self.targets_changing(0, core::ptr::null(), core::ptr::null_mut()) };
        unsafe { real_context::ClearState(self.inner()) }
    }

    unsafe fn UpdateTileMappings(
        &self,
        a0: *mut c_void,
        a1: u32,
        a2: *const D3D11_TILED_RESOURCE_COORDINATE,
        a3: *const D3D11_TILE_REGION_SIZE,
        a4: *mut c_void,
        a5: u32,
        a6: *const u32,
        a7: *const u32,
        a8: *const u32,
        a9: u32,
    ) -> HRESULT {
        tiled::before(self.ctx(), &[a0, a4]);
        let hr = unsafe {
            real_context::UpdateTileMappings(self.inner(), a0, a1, a2, a3, a4, a5, a6, a7, a8, a9)
        };
        if hr.is_ok() {
            unsafe {
                let dst = tiled::id(a0);
                let pool = tiled::id(a4);
                let number = |v: &u32| serde_json::json!(v);
                let args = serde_json::json!({
                    "dst": dst, "regions": a1, "starts": tiled::array(a2, a1, tiled::coordinate),
                    "sizes": tiled::array(a3, a1, tiled::size), "pool": pool, "ranges": a5,
                    "range_flags": tiled::array(a6, a5, number), "offsets": tiled::array(a7, a5, number),
                    "counts": tiled::array(a8, a5, number), "flags": a9,
                });
                if self.capturing() {
                    tiled::event(
                        self.ctx(),
                        "tile_map",
                        "UpdateTileMappings",
                        args.clone(),
                        &[pool],
                        &[dst],
                        None,
                    );
                }
                tiled::changed(self.ctx(), "tile_map", args, a0, a4);
            }
        }
        hr
    }
    unsafe fn CopyTileMappings(
        &self,
        a0: *mut c_void,
        a1: *const D3D11_TILED_RESOURCE_COORDINATE,
        a2: *mut c_void,
        a3: *const D3D11_TILED_RESOURCE_COORDINATE,
        a4: *const D3D11_TILE_REGION_SIZE,
        a5: u32,
    ) -> HRESULT {
        tiled::before(self.ctx(), &[a0, a2]);
        let hr = unsafe { real_context::CopyTileMappings(self.inner(), a0, a1, a2, a3, a4, a5) };
        if hr.is_ok() {
            unsafe {
                let dst = tiled::id(a0);
                let src = tiled::id(a2);
                let args = serde_json::json!({
                    "dst": dst, "dst_at": tiled::coord(a1), "src": src, "src_at": tiled::coord(a3),
                    "size": tiled::region(a4), "flags": a5,
                });
                if self.capturing() {
                    tiled::event(
                        self.ctx(),
                        "tile_copy_map",
                        "CopyTileMappings",
                        args.clone(),
                        &[src],
                        &[dst],
                        None,
                    );
                }
                tiled::changed(self.ctx(), "tile_copy_map", args, a0, a2);
            }
        }
        hr
    }
    unsafe fn CopyTiles(
        &self,
        a0: *mut c_void,
        a1: *const D3D11_TILED_RESOURCE_COORDINATE,
        a2: *const D3D11_TILE_REGION_SIZE,
        a3: *mut c_void,
        a4: u64,
        a5: u32,
    ) {
        if self.capturing() {
            unsafe {
                let resource = tiled::id(a0);
                let buffer = tiled::id(a3);
                let (src, dst) = if a5
                    & D3D11_TILE_COPY_SWIZZLED_TILED_RESOURCE_TO_LINEAR_BUFFER.0 as u32
                    != 0
                {
                    (resource, buffer)
                } else {
                    (buffer, resource)
                };
                tiled::event(
                    self.ctx(),
                    "tile_copy",
                    "CopyTiles",
                    serde_json::json!({
                        "resource": resource, "at": tiled::coord(a1), "size": tiled::region(a2),
                        "buffer": buffer, "offset": a4, "flags": a5,
                    }),
                    &[src],
                    &[dst],
                    None,
                );
            }
        }
        unsafe { real_context::CopyTiles(self.inner(), a0, a1, a2, a3, a4, a5) };
    }
    unsafe fn UpdateTiles(
        &self,
        a0: *mut c_void,
        a1: *const D3D11_TILED_RESOURCE_COORDINATE,
        a2: *const D3D11_TILE_REGION_SIZE,
        a3: *const c_void,
        a4: u32,
    ) {
        if let Some(r) = &self.recorder {
            unsafe { r.tiles(a0, a1, a2, a3, a4) };
        }
        if self.capturing() {
            unsafe {
                let dst = tiled::id(a0);
                tiled::event(
                    self.ctx(),
                    "tile_update",
                    "UpdateTiles",
                    serde_json::json!({"dst": dst, "at": tiled::coord(a1), "size": tiled::region(a2), "flags": a4}),
                    &[],
                    &[dst],
                    tiled::data(a3, a2),
                );
            }
        }
        if self.reconstructed {
            // This runtime retains a deferred UpdateTiles CPU pointer beyond ExecuteCommandList.
            // A GPU buffer instead gives the command stream ownership of its source data.
            let result = (|| -> windows::core::Result<()> {
                let data = unsafe { tiled::data(a3, a2) }.ok_or_else(|| {
                    windows::core::Error::from(windows::Win32::Foundation::E_INVALIDARG)
                })?;
                let bytes = u32::try_from(data.len()).map_err(|_| {
                    windows::core::Error::from(windows::Win32::Foundation::E_INVALIDARG)
                })?;
                let mut buffer = None;
                let device = unsafe { self.inner.GetDevice() }?;
                unsafe {
                    device.CreateBuffer(
                        &D3D11_BUFFER_DESC {
                            ByteWidth: bytes,
                            Usage: D3D11_USAGE_DEFAULT,
                            ..Default::default()
                        },
                        Some(&D3D11_SUBRESOURCE_DATA {
                            pSysMem: data.as_ptr().cast(),
                            ..Default::default()
                        }),
                        Some(&mut buffer),
                    )
                }?;
                unsafe {
                    real_context::CopyTiles(
                        self.inner(),
                        a0,
                        a1,
                        a2,
                        buffer.as_ref().unwrap().as_raw(),
                        0,
                        a4 | D3D11_TILE_COPY_LINEAR_BUFFER_TO_SWIZZLED_TILED_RESOURCE.0 as u32,
                    )
                };
                Ok(())
            })();
            if let Err(e) = result {
                *self.rebuild_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(e);
            }
        } else {
            unsafe { real_context::UpdateTiles(self.inner(), a0, a1, a2, a3, a4) };
        }
    }
    unsafe fn ResizeTilePool(&self, a0: *mut c_void, a1: u64) -> HRESULT {
        tiled::before(self.ctx(), &[a0]);
        let hr = unsafe { real_context::ResizeTilePool(self.inner(), a0, a1) };
        if self.capturing() && hr.is_ok() {
            let pool = tiled::id(a0);
            tiled::event(
                self.ctx(),
                "tile_resize",
                "ResizeTilePool",
                serde_json::json!({"pool": pool, "bytes": a1}),
                &[],
                &[pool],
                None,
            );
        }
        if hr.is_ok() {
            tiled::resized(a0, a1);
        }
        hr
    }
    unsafe fn TiledResourceBarrier(&self, a0: *mut c_void, a1: *mut c_void) {
        if self.capturing() {
            let before = tiled::id(a0);
            let after = tiled::id(a1);
            tiled::event(
                self.ctx(),
                "tile_barrier",
                "TiledResourceBarrier",
                serde_json::json!({"before": before, "after": after}),
                &[before],
                &[after],
                None,
            );
        }
        unsafe { real_context::TiledResourceBarrier(self.inner(), a0, a1) };
    }

    unsafe fn FinishCommandList(&self, a0: BOOL, a1: *mut *mut c_void) -> HRESULT {
        let hr = unsafe { real_context::FinishCommandList(self.inner(), a0, a1) };
        if hr.is_ok() && !a1.is_null() {
            unsafe { crate::d3d11::children::adopt(*a1) };
        }
        if hr.is_ok() {
            let complete = self.coverage.finish();
            if let Some(r) = &self.recorder {
                unsafe {
                    r.finish(
                        if a1.is_null() {
                            core::ptr::null_mut()
                        } else {
                            *a1
                        },
                        a0.as_bool(),
                    )
                };
            }
            unsafe {
                tiled::finish(
                    self.id,
                    if a1.is_null() {
                        core::ptr::null_mut()
                    } else {
                        *a1
                    },
                )
            };
            if self.capturing() && !a1.is_null() {
                capture::on_finish_list(self.id, unsafe { *a1 }, complete);
            }
        }
        hr
    }

    unsafe fn ExecuteCommandList(&self, a0: *mut c_void, a1: BOOL) {
        let replacement = if self.capturing() {
            if let Some(plan) = unsafe { recorder::plan(a0) } {
                if plan.gaps.is_empty() {
                    match unsafe { self.rebuild(&plan) } {
                        Ok(list) => Some(list),
                        Err(error) => {
                            capture::recorder_gap(format!(
                                "command list reconstruction failed: {error}"
                            ));
                            None
                        }
                    }
                } else {
                    for reason in &plan.gaps {
                        capture::recorder_gap((*reason).into());
                    }
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        let list = replacement.as_ref().map_or(a0, Interface::as_raw);
        if self.capturing() {
            capture::on_execute_list(self.ctx(), list);
        }
        unsafe {
            tiled::execute(self.ctx(), list);
            real_context::ExecuteCommandList(self.inner(), list, a1)
        };
    }

    unsafe fn GetDevice(&self, a0: *mut *mut c_void) {
        if a0.is_null() {
            return;
        }
        unsafe {
            (*self.device).AddRef();
            *a0 = self.device as *mut c_void;
        }
    }
}
