//! Reading a resource back: a GPU copy into a staging resource on some context, mapped later on the immediate context
//! and packed into the canonical layout (`occam_d3d_capture::layout`). A multisampled texture's samples are drawn into
//! one-sample images first ([`crate::samples`]); depth textures are copied through their typeless format.

use occam_d3d_capture::format;
use occam_d3d_capture::layout::{self, Sub};
use windows::Win32::Graphics::Direct3D11::*;
use windows::Win32::Graphics::Dxgi::Common::*;
use windows::core::Interface;

/// A copy of a resource waiting to be read.
#[derive(Clone)]
pub struct Readback {
    staging: ID3D11Resource,
    /// The contents' subresources in the canonical layout.
    pub subs: Vec<Sub>,
    /// The staging resource's subresources, in the same order and of the same bytes: `subs`, but for a multisampled
    /// texture's, whose samples are each an array slice of their own.
    staged: Vec<Sub>,
    buffer: bool,
}

impl Readback {
    /// Which copy this is: the same for every clone of it (a copy recorded in a command list is one copy however
    /// often the list runs).
    pub fn copy_id(&self) -> usize {
        self.staging.as_raw() as usize
    }
}

/// The typeless format a depth format's texture can be copied through.
fn copyable(f: u32) -> u32 {
    match f {
        20 => 19,
        40 => 39,
        45 => 44,
        55 => 53,
        other => other,
    }
}

/// A resource's subresources in the canonical layout, from its description.
pub fn subs(resource: &ID3D11Resource) -> Result<Vec<Sub>, String> {
    let no_layout =
        |f: DXGI_FORMAT| format!("format {} has no readable layout", format::name(f.0 as u32));
    unsafe {
        if let Ok(b) = resource.cast::<ID3D11Buffer>() {
            let mut d = D3D11_BUFFER_DESC::default();
            b.GetDesc(&mut d);
            return Ok(layout::buffer(d.ByteWidth));
        }
        if let Ok(t) = resource.cast::<ID3D11Texture2D>() {
            let mut d = D3D11_TEXTURE2D_DESC::default();
            t.GetDesc(&mut d);
            if d.SampleDesc.Count > 1 {
                return layout::multisampled(
                    d.Format.0 as u32,
                    d.Width,
                    d.Height,
                    d.ArraySize,
                    d.SampleDesc.Count,
                )
                .ok_or_else(|| no_layout(d.Format));
            }
            return layout::texture(
                d.Format.0 as u32,
                d.Width,
                d.Height,
                1,
                d.MipLevels,
                d.ArraySize,
            )
            .ok_or_else(|| no_layout(d.Format));
        }
        if let Ok(t) = resource.cast::<ID3D11Texture3D>() {
            let mut d = D3D11_TEXTURE3D_DESC::default();
            t.GetDesc(&mut d);
            return layout::texture(
                d.Format.0 as u32,
                d.Width,
                d.Height,
                d.Depth,
                d.MipLevels,
                1,
            )
            .ok_or_else(|| no_layout(d.Format));
        }
        if let Ok(t) = resource.cast::<ID3D11Texture1D>() {
            let mut d = D3D11_TEXTURE1D_DESC::default();
            t.GetDesc(&mut d);
            return layout::texture(d.Format.0 as u32, d.Width, 1, 1, d.MipLevels, d.ArraySize)
                .ok_or_else(|| no_layout(d.Format));
        }
    }
    Err("not a buffer or texture".into())
}

/// The bytes a readback of `resource` holds: its subresources in the canonical layout.
pub fn bytes(resource: &ID3D11Resource) -> Result<u64, String> {
    Ok(subs(resource)?.iter().map(|s| s.size).sum())
}

/// Records a copy of `resource` into a new staging resource on `c`, whatever predicate `c` has set.
///
/// # Safety
/// `c` must be a context of the device that made `resource`.
pub unsafe fn issue(
    c: &ID3D11DeviceContext,
    resource: &ID3D11Resource,
) -> Result<Readback, String> {
    unsafe { crate::predication::unpredicated(c, || issue_now(c, resource)) }
}

/// Copies one fully resident texture subresource into a staging texture containing only that mip.
/// Packed tiled mips use ordinary copies: CopyTiles cannot read their implementation-defined layout.
///
/// # Safety
/// The entire source subresource must be mapped on this context's device.
pub unsafe fn issue_subresource(
    c: &ID3D11DeviceContext,
    resource: &ID3D11Resource,
    index: u32,
) -> Result<Readback, String> {
    let mut sub = *subs(resource)?
        .get(index as usize)
        .ok_or("subresource out of range")?;
    let device = unsafe { c.GetDevice() }.map_err(|e| e.to_string())?;
    let staging: ID3D11Resource = if let Ok(texture) = resource.cast::<ID3D11Texture2D>() {
        let mut source = D3D11_TEXTURE2D_DESC::default();
        unsafe { texture.GetDesc(&mut source) };
        if source.SampleDesc.Count != 1 {
            return Err("single-subresource staging does not resolve multisampling".into());
        }
        let block = format::layout(source.Format.0 as u32).ok_or("format has no block layout")?;
        let desc = D3D11_TEXTURE2D_DESC {
            // A BC staging allocation needs complete blocks even for a 2x2 or 1x1 source mip.
            // The readback keeps `sub`'s logical dimensions, rows and row bytes.
            Width: sub.width.div_ceil(block.block_width) * block.block_width,
            Height: sub.height.div_ceil(block.block_height) * block.block_height,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT(copyable(source.Format.0 as u32) as i32),
            SampleDesc: source.SampleDesc,
            Usage: D3D11_USAGE_STAGING,
            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
            ..Default::default()
        };
        let mut staging = None;
        unsafe { device.CreateTexture2D(&desc, None, Some(&mut staging)) }
            .map_err(|e| e.to_string())?;
        staging
            .ok_or("no staging mip")?
            .cast()
            .map_err(|e| e.to_string())?
    } else if let Ok(texture) = resource.cast::<ID3D11Texture3D>() {
        let mut source = D3D11_TEXTURE3D_DESC::default();
        unsafe { texture.GetDesc(&mut source) };
        let block = format::layout(source.Format.0 as u32).ok_or("format has no block layout")?;
        let desc = D3D11_TEXTURE3D_DESC {
            Width: sub.width.div_ceil(block.block_width) * block.block_width,
            Height: sub.height.div_ceil(block.block_height) * block.block_height,
            Depth: sub.depth,
            MipLevels: 1,
            Format: DXGI_FORMAT(copyable(source.Format.0 as u32) as i32),
            Usage: D3D11_USAGE_STAGING,
            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
            ..Default::default()
        };
        let mut staging = None;
        unsafe { device.CreateTexture3D(&desc, None, Some(&mut staging)) }
            .map_err(|e| e.to_string())?;
        staging
            .ok_or("no staging mip")?
            .cast()
            .map_err(|e| e.to_string())?
    } else {
        return Err("single-subresource staging requires a 2D or 3D texture".into());
    };
    unsafe {
        crate::predication::unpredicated(c, || {
            c.CopySubresourceRegion(&staging, 0, 0, 0, 0, resource, index, None);
        })
    };
    sub.index = 0;
    sub.mip = 0;
    sub.slice = 0;
    sub.offset = 0;
    Ok(Readback {
        staging,
        subs: vec![sub],
        staged: vec![sub],
        buffer: false,
    })
}

/// Copies only the supplied, mapped, non-packed tiles, in canonical 64 KiB layout.
///
/// # Safety
/// Every coordinate must name a mapped non-packed tile on this context's device.
pub unsafe fn issue_tiles(
    c: &ID3D11DeviceContext2,
    resource: &ID3D11Resource,
    coordinates: &[[u32; 4]],
) -> Result<Readback, String> {
    let bytes = u32::try_from(coordinates.len())
        .ok()
        .and_then(|n| n.checked_mul(65536))
        .filter(|&n| n != 0)
        .ok_or("tile staging size out of range")?;
    let device = unsafe { c.GetDevice() }.map_err(|e| e.to_string())?;
    let desc = D3D11_BUFFER_DESC {
        ByteWidth: bytes,
        Usage: D3D11_USAGE_STAGING,
        CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
        ..Default::default()
    };
    let mut buffer = None;
    unsafe { device.CreateBuffer(&desc, None, Some(&mut buffer)) }.map_err(|e| e.to_string())?;
    let buffer = buffer.ok_or("no tile staging buffer")?;
    unsafe {
        crate::predication::unpredicated(c, || {
            for (i, &[x, y, z, sub]) in coordinates.iter().enumerate() {
                let at = D3D11_TILED_RESOURCE_COORDINATE {
                    X: x,
                    Y: y,
                    Z: z,
                    Subresource: sub,
                };
                let size = D3D11_TILE_REGION_SIZE {
                    NumTiles: 1,
                    ..Default::default()
                };
                c.CopyTiles(
                    resource,
                    &at,
                    &size,
                    &buffer,
                    i as u64 * 65536,
                    D3D11_TILE_COPY_SWIZZLED_TILED_RESOURCE_TO_LINEAR_BUFFER.0 as u32,
                );
            }
        })
    };
    Ok(Readback {
        staging: buffer.cast().map_err(|e| e.to_string())?,
        subs: layout::buffer(bytes),
        staged: layout::buffer(bytes),
        buffer: true,
    })
}

unsafe fn issue_now(
    c: &ID3D11DeviceContext,
    resource: &ID3D11Resource,
) -> Result<Readback, String> {
    let device = unsafe { c.GetDevice() }.map_err(|e| format!("no device: {e}"))?;
    let subs = subs(resource)?;
    if let Ok(b) = resource.cast::<ID3D11Buffer>() {
        let mut d = D3D11_BUFFER_DESC::default();
        unsafe { b.GetDesc(&mut d) };
        let sd = D3D11_BUFFER_DESC {
            ByteWidth: d.ByteWidth,
            Usage: D3D11_USAGE_STAGING,
            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
            ..Default::default()
        };
        let mut s = None;
        unsafe { device.CreateBuffer(&sd, None, Some(&mut s)) }
            .map_err(|e| format!("staging buffer: {e}"))?;
        let s = s.ok_or("no staging buffer")?;
        unsafe { c.CopyResource(&s, resource) };
        return Ok(Readback {
            staging: s.cast().expect("a buffer is a resource"),
            staged: subs.clone(),
            subs,
            buffer: true,
        });
    }
    let mut staged = subs.clone();
    let staging: ID3D11Resource = if let Ok(t) = resource.cast::<ID3D11Texture2D>() {
        let mut d = D3D11_TEXTURE2D_DESC::default();
        unsafe { t.GetDesc(&mut d) };
        let mut source: ID3D11Resource = resource.clone();
        if d.SampleDesc.Count > 1 {
            // Its samples, each a one-sample image: an array of the same bytes as the canonical layout.
            let images = unsafe { crate::samples::read(c, &t) }?;
            unsafe { images.GetDesc(&mut d) };
            staged = layout::texture(d.Format.0 as u32, d.Width, d.Height, 1, 1, d.ArraySize)
                .ok_or("the samples' images have no layout")?;
            source = images.cast().expect("a texture is a resource");
        }
        let sd = D3D11_TEXTURE2D_DESC {
            Format: DXGI_FORMAT(copyable(d.Format.0 as u32) as i32),
            Usage: D3D11_USAGE_STAGING,
            BindFlags: 0,
            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
            MiscFlags: 0,
            ..d
        };
        let mut s = None;
        unsafe { device.CreateTexture2D(&sd, None, Some(&mut s)) }.map_err(|e| {
            format!(
                "staging texture of format {}: {e}",
                format::name(sd.Format.0 as u32)
            )
        })?;
        let s = s.ok_or("no staging texture")?;
        unsafe { c.CopyResource(&s, &source) };
        s.cast().expect("a texture is a resource")
    } else if let Ok(t) = resource.cast::<ID3D11Texture3D>() {
        let mut d = D3D11_TEXTURE3D_DESC::default();
        unsafe { t.GetDesc(&mut d) };
        let sd = D3D11_TEXTURE3D_DESC {
            Usage: D3D11_USAGE_STAGING,
            BindFlags: 0,
            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
            MiscFlags: 0,
            ..d
        };
        let mut s = None;
        unsafe { device.CreateTexture3D(&sd, None, Some(&mut s)) }
            .map_err(|e| format!("staging volume: {e}"))?;
        let s = s.ok_or("no staging volume")?;
        unsafe { c.CopyResource(&s, resource) };
        s.cast().expect("a texture is a resource")
    } else if let Ok(t) = resource.cast::<ID3D11Texture1D>() {
        let mut d = D3D11_TEXTURE1D_DESC::default();
        unsafe { t.GetDesc(&mut d) };
        let sd = D3D11_TEXTURE1D_DESC {
            Format: DXGI_FORMAT(copyable(d.Format.0 as u32) as i32),
            Usage: D3D11_USAGE_STAGING,
            BindFlags: 0,
            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
            MiscFlags: 0,
            ..d
        };
        let mut s = None;
        unsafe { device.CreateTexture1D(&sd, None, Some(&mut s)) }
            .map_err(|e| format!("staging 1D: {e}"))?;
        let s = s.ok_or("no staging 1D texture")?;
        unsafe { c.CopyResource(&s, resource) };
        s.cast().expect("a texture is a resource")
    } else {
        return Err("not a buffer or texture".into());
    };
    Ok(Readback {
        staging,
        subs,
        staged,
        buffer: false,
    })
}

impl Readback {
    /// The bytes it holds in the canonical layout. Waits for the GPU.
    ///
    /// # Safety
    /// `immediate` must be the immediate context of the device that made the copy.
    pub unsafe fn read(&self, immediate: &ID3D11DeviceContext) -> Result<Vec<u8>, String> {
        let mut bytes = Vec::with_capacity(layout::total(&self.subs) as usize);
        for sub in &self.staged {
            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            unsafe {
                immediate.Map(
                    &self.staging,
                    sub.index,
                    D3D11_MAP_READ,
                    0,
                    Some(&mut mapped),
                )
            }
            .map_err(|e| format!("map of subresource {}: {e}", sub.index))?;
            let (row, slice) = if self.buffer {
                (sub.row_bytes as usize, sub.slice_bytes() as usize)
            } else {
                (mapped.RowPitch as usize, mapped.DepthPitch as usize)
            };
            unsafe { layout::pack(sub, mapped.pData.cast(), row, slice, &mut bytes) };
            unsafe { immediate.Unmap(&self.staging, sub.index) };
        }
        Ok(bytes)
    }
}
