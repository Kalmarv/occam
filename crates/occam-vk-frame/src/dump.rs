//! Single-frame Vulkan visual debugger (`occam vk frame-dump`) data model,
//! native format decoders, NaN/Inf/pixel stats, tonemapped PNG writer, and query helper.

use anyhow::{Context, Result, bail};
use ash::vk;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fmt::Write as _,
    fs,
    io::BufWriter,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FrameDumpMode {
    /// Capture every rendering pass, clear/copy/blit/resolve, swapchain present,
    /// and coalesced compute storage image writes detected at `vkCmdPipelineBarrier2`.
    Passes,
    /// Capture every single barrier-detected write without coalescing.
    AllWrites,
}

impl FrameDumpMode {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "passes" | "pass" => Ok(Self::Passes),
            "all-writes" | "all_writes" | "all" => Ok(Self::AllWrites),
            other => bail!("invalid frame-dump mode '{other}' (expected 'passes' or 'all-writes')"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passes => "passes",
            Self::AllWrites => "all-writes",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PixelCoord {
    pub x: u32,
    pub y: u32,
}

impl PixelCoord {
    pub fn parse(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        let (xs, ys) = trimmed
            .split_once(',')
            .or_else(|| trimmed.split_once('x'))
            .with_context(|| format!("invalid pixel coordinate '{s}' (expected X,Y)"))?;
        let x: u32 = xs
            .trim()
            .parse()
            .with_context(|| format!("invalid pixel X in '{s}'"))?;
        let y: u32 = ys
            .trim()
            .parse()
            .with_context(|| format!("invalid pixel Y in '{s}'"))?;
        Ok(Self { x, y })
    }
}

/// Parse a comma-separated list of 1-based frame numbers and/or inclusive `A-B` ranges.
/// Example: `"1800"`, `"1201,1326"`, `"1500-1502,1800"`.
pub fn parse_frame_spec(spec: &str) -> Result<Vec<u64>> {
    let mut set = BTreeSet::new();
    for part in spec.split([',', ';', ' ']) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((a, b)) = part.split_once('-') {
            let start: u64 = a
                .trim()
                .parse()
                .with_context(|| format!("invalid frame range start in '{part}'"))?;
            let end: u64 = b
                .trim()
                .parse()
                .with_context(|| format!("invalid frame range end in '{part}'"))?;
            if start == 0 || end < start {
                bail!("invalid 1-based frame range '{part}'");
            }
            if end - start > 64 {
                bail!("frame range '{part}' exceeds 64 frames; narrow your selection");
            }
            for f in start..=end {
                set.insert(f);
            }
        } else {
            let f: u64 = part
                .parse()
                .with_context(|| format!("invalid frame number '{part}'"))?;
            if f == 0 {
                bail!("frame numbers are 1-based (present index >= 1), got 0");
            }
            set.insert(f);
        }
    }
    if set.is_empty() {
        bail!("frame spec '{spec}' selected no frames");
    }
    Ok(set.into_iter().collect())
}

/// Parse a semicolon/whitespace-separated list of `X,Y` coordinates (used for env var passing).
pub fn parse_pixels_env(spec: &str) -> Vec<PixelCoord> {
    spec.split([';', ' '])
        .filter(|s| !s.trim().is_empty())
        .filter_map(|s| PixelCoord::parse(s).ok())
        .collect()
}

pub fn format_pixels_env(pixels: &[PixelCoord]) -> String {
    pixels
        .iter()
        .map(|p| format!("{},{}", p.x, p.y))
        .collect::<Vec<_>>()
        .join(";")
}

pub fn format_frames_env(frames: &[u64]) -> String {
    frames
        .iter()
        .map(|f| f.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

/// Runtime configuration read by `occam_vk_layer.dll` when `OCCAM_FRAME_DUMP=1`.
#[derive(Debug, Clone)]
pub struct FrameDumpConfig {
    pub out_dir: PathBuf,
    pub target_frames: Vec<u64>,
    pub pixels: Vec<PixelCoord>,
    pub dump_pngs: bool,
    pub nan_overlay: bool,
    pub min_extent: u32,
    pub mode: FrameDumpMode,
    pub max_captures_per_frame: usize,
    pub include_depth: bool,
    pub auto_exit: bool,
    pub hide_unified_layouts: bool,
    pub flush_staging_mib: u64,
}

impl FrameDumpConfig {
    pub fn from_env() -> Self {
        let out_dir = std::env::var_os("OCCAM_FRAME_DUMP_OUT")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("occam_frame_dump"));
        let target_frames = std::env::var("OCCAM_FRAME_DUMP_FRAMES")
            .ok()
            .and_then(|s| parse_frame_spec(&s).ok())
            .unwrap_or_else(|| vec![1]);
        let pixels = std::env::var("OCCAM_FRAME_DUMP_PIXELS")
            .ok()
            .map(|s| parse_pixels_env(&s))
            .unwrap_or_default();
        let dump_pngs = env_bool("OCCAM_FRAME_DUMP_PNGS", false);
        let nan_overlay = env_bool("OCCAM_FRAME_DUMP_NAN_OVERLAY", true);
        let min_extent = std::env::var("OCCAM_FRAME_DUMP_MIN_EXTENT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(256);
        let mode = std::env::var("OCCAM_FRAME_DUMP_MODE")
            .ok()
            .and_then(|s| FrameDumpMode::parse(&s).ok())
            .unwrap_or(FrameDumpMode::Passes);
        let max_captures_per_frame = std::env::var("OCCAM_FRAME_DUMP_MAX_CAPTURES")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(512);
        let include_depth = env_bool("OCCAM_FRAME_DUMP_DEPTH", true);
        let auto_exit = env_bool("OCCAM_FRAME_DUMP_AUTO_EXIT", false);
        let hide_unified_layouts = env_bool("OCCAM_FRAME_DUMP_HIDE_UNIFIED_LAYOUTS", true);
        let flush_staging_mib = std::env::var("OCCAM_FRAME_DUMP_FLUSH_MIB")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(512);
        Self {
            out_dir,
            target_frames,
            pixels,
            dump_pngs,
            nan_overlay,
            min_extent,
            mode,
            max_captures_per_frame,
            include_depth,
            auto_exit,
            hide_unified_layouts,
            flush_staging_mib,
        }
    }

    pub fn is_target_frame(&self, frame_1based: u64) -> bool {
        self.target_frames.binary_search(&frame_1based).is_ok()
    }

    pub fn max_target_frame(&self) -> u64 {
        self.target_frames.iter().copied().max().unwrap_or(0)
    }
}

fn env_bool(name: &str, default: bool) -> bool {
    match std::env::var(name) {
        Ok(v) => matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
        Err(_) => default,
    }
}

/// Metadata describing a supported decodable Vulkan format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodableFormatInfo {
    pub vk_format: vk::Format,
    pub name: &'static str,
    /// Bytes per pixel when copied via `vkCmdCopyImageToBuffer` with `copy_aspect`.
    pub bytes_per_pixel: usize,
    pub copy_aspect: vk::ImageAspectFlags,
    pub is_hdr: bool,
    pub is_depth: bool,
    pub is_single_channel: bool,
}

pub fn format_info(fmt: vk::Format) -> Option<DecodableFormatInfo> {
    let color = vk::ImageAspectFlags::COLOR;
    let depth = vk::ImageAspectFlags::DEPTH;
    Some(match fmt {
        vk::Format::R8G8B8A8_UNORM => DecodableFormatInfo {
            vk_format: fmt,
            name: "R8G8B8A8_UNORM",
            bytes_per_pixel: 4,
            copy_aspect: color,
            is_hdr: false,
            is_depth: false,
            is_single_channel: false,
        },
        vk::Format::R8G8B8A8_SRGB => DecodableFormatInfo {
            vk_format: fmt,
            name: "R8G8B8A8_SRGB",
            bytes_per_pixel: 4,
            copy_aspect: color,
            is_hdr: false,
            is_depth: false,
            is_single_channel: false,
        },
        vk::Format::B8G8R8A8_UNORM => DecodableFormatInfo {
            vk_format: fmt,
            name: "B8G8R8A8_UNORM",
            bytes_per_pixel: 4,
            copy_aspect: color,
            is_hdr: false,
            is_depth: false,
            is_single_channel: false,
        },
        vk::Format::B8G8R8A8_SRGB => DecodableFormatInfo {
            vk_format: fmt,
            name: "B8G8R8A8_SRGB",
            bytes_per_pixel: 4,
            copy_aspect: color,
            is_hdr: false,
            is_depth: false,
            is_single_channel: false,
        },
        vk::Format::A2B10G10R10_UNORM_PACK32 => DecodableFormatInfo {
            vk_format: fmt,
            name: "A2B10G10R10_UNORM_PACK32",
            bytes_per_pixel: 4,
            copy_aspect: color,
            is_hdr: false,
            is_depth: false,
            is_single_channel: false,
        },
        vk::Format::A2R10G10B10_UNORM_PACK32 => DecodableFormatInfo {
            vk_format: fmt,
            name: "A2R10G10B10_UNORM_PACK32",
            bytes_per_pixel: 4,
            copy_aspect: color,
            is_hdr: false,
            is_depth: false,
            is_single_channel: false,
        },
        vk::Format::B10G11R11_UFLOAT_PACK32 => DecodableFormatInfo {
            vk_format: fmt,
            name: "B10G11R11_UFLOAT_PACK32",
            bytes_per_pixel: 4,
            copy_aspect: color,
            is_hdr: true,
            is_depth: false,
            is_single_channel: false,
        },
        vk::Format::R16G16B16A16_SFLOAT => DecodableFormatInfo {
            vk_format: fmt,
            name: "R16G16B16A16_SFLOAT",
            bytes_per_pixel: 8,
            copy_aspect: color,
            is_hdr: true,
            is_depth: false,
            is_single_channel: false,
        },
        vk::Format::R16G16B16A16_UNORM => DecodableFormatInfo {
            vk_format: fmt,
            name: "R16G16B16A16_UNORM",
            bytes_per_pixel: 8,
            copy_aspect: color,
            is_hdr: false,
            is_depth: false,
            is_single_channel: false,
        },
        vk::Format::R32G32B32A32_SFLOAT => DecodableFormatInfo {
            vk_format: fmt,
            name: "R32G32B32A32_SFLOAT",
            bytes_per_pixel: 16,
            copy_aspect: color,
            is_hdr: true,
            is_depth: false,
            is_single_channel: false,
        },
        vk::Format::R32G32_SFLOAT => DecodableFormatInfo {
            vk_format: fmt,
            name: "R32G32_SFLOAT",
            bytes_per_pixel: 8,
            copy_aspect: color,
            is_hdr: true,
            is_depth: false,
            is_single_channel: false,
        },
        vk::Format::R16G16_SFLOAT => DecodableFormatInfo {
            vk_format: fmt,
            name: "R16G16_SFLOAT",
            bytes_per_pixel: 4,
            copy_aspect: color,
            is_hdr: true,
            is_depth: false,
            is_single_channel: false,
        },
        vk::Format::R32_SFLOAT => DecodableFormatInfo {
            vk_format: fmt,
            name: "R32_SFLOAT",
            bytes_per_pixel: 4,
            copy_aspect: color,
            is_hdr: true,
            is_depth: false,
            is_single_channel: true,
        },
        vk::Format::R16_SFLOAT => DecodableFormatInfo {
            vk_format: fmt,
            name: "R16_SFLOAT",
            bytes_per_pixel: 2,
            copy_aspect: color,
            is_hdr: true,
            is_depth: false,
            is_single_channel: true,
        },
        vk::Format::R16_UNORM => DecodableFormatInfo {
            vk_format: fmt,
            name: "R16_UNORM",
            bytes_per_pixel: 2,
            copy_aspect: color,
            is_hdr: false,
            is_depth: false,
            is_single_channel: true,
        },
        vk::Format::R8_UNORM => DecodableFormatInfo {
            vk_format: fmt,
            name: "R8_UNORM",
            bytes_per_pixel: 1,
            copy_aspect: color,
            is_hdr: false,
            is_depth: false,
            is_single_channel: true,
        },
        vk::Format::D32_SFLOAT => DecodableFormatInfo {
            vk_format: fmt,
            name: "D32_SFLOAT",
            bytes_per_pixel: 4,
            copy_aspect: depth,
            is_hdr: false,
            is_depth: true,
            is_single_channel: true,
        },
        vk::Format::D32_SFLOAT_S8_UINT => DecodableFormatInfo {
            vk_format: fmt,
            name: "D32_SFLOAT_S8_UINT",
            bytes_per_pixel: 4,
            copy_aspect: depth,
            is_hdr: false,
            is_depth: true,
            is_single_channel: true,
        },
        vk::Format::D24_UNORM_S8_UINT => DecodableFormatInfo {
            vk_format: fmt,
            name: "D24_UNORM_S8_UINT",
            bytes_per_pixel: 4,
            copy_aspect: depth,
            is_hdr: false,
            is_depth: true,
            is_single_channel: true,
        },
        vk::Format::D16_UNORM => DecodableFormatInfo {
            vk_format: fmt,
            name: "D16_UNORM",
            bytes_per_pixel: 2,
            copy_aspect: depth,
            is_hdr: false,
            is_depth: true,
            is_single_channel: true,
        },
        _ => return None,
    })
}

/// Exact IEEE 754 binary16 -> `f32` decoder (preserves NaN, +/-Inf, subnormals, signed zero).
#[inline]
pub fn decode_f16(bits: u16) -> f32 {
    let sign = ((bits & 0x8000) as u32) << 16;
    let exp = (bits >> 10) & 0x1f;
    let mant = (bits & 0x03ff) as u32;
    let out_bits = if exp == 0 {
        if mant == 0 {
            sign
        } else {
            // Subnormal: normalize mantissa
            let mut m = mant;
            let mut e: i32 = -14;
            while (m & 0x0400) == 0 {
                m <<= 1;
                e -= 1;
            }
            m &= 0x03ff;
            let f_exp = ((e + 127) as u32) << 23;
            sign | f_exp | (m << 13)
        }
    } else if exp == 0x1f {
        if mant == 0 {
            sign | 0x7f80_0000
        } else {
            // Preserve quiet/signaling NaN payload
            sign | 0x7fc0_0000 | (mant << 13)
        }
    } else {
        let f_exp = ((exp as u32) + (127 - 15)) << 23;
        sign | f_exp | (mant << 13)
    };
    f32::from_bits(out_bits)
}

/// Exact 11-bit unsigned float (5-bit exp bias 15, 6-bit mantissa) -> `f32`.
#[inline]
pub fn decode_ufloat11(bits: u32) -> f32 {
    let exp = (bits >> 6) & 0x1f;
    let mant = bits & 0x3f;
    if exp == 0 {
        if mant == 0 {
            0.0
        } else {
            // Subnormal: mant * 2^(-14 - 6) = mant * 2^-20
            (mant as f32) * (1.0 / 1_048_576.0)
        }
    } else if exp == 0x1f {
        if mant == 0 {
            f32::INFINITY
        } else {
            f32::NAN
        }
    } else {
        let f_exp = (exp + (127 - 15)) << 23;
        f32::from_bits(f_exp | (mant << 17))
    }
}

/// Exact 10-bit unsigned float (5-bit exp bias 15, 5-bit mantissa) -> `f32`.
#[inline]
pub fn decode_ufloat10(bits: u32) -> f32 {
    let exp = (bits >> 5) & 0x1f;
    let mant = bits & 0x1f;
    if exp == 0 {
        if mant == 0 {
            0.0
        } else {
            // Subnormal: mant * 2^(-14 - 5) = mant * 2^-19
            (mant as f32) * (1.0 / 524_288.0)
        }
    } else if exp == 0x1f {
        if mant == 0 {
            f32::INFINITY
        } else {
            f32::NAN
        }
    } else {
        let f_exp = (exp + (127 - 15)) << 23;
        f32::from_bits(f_exp | (mant << 18))
    }
}

/// Decode a single tightly packed texel slice into `[r, g, b, a]`.
/// For SRGB formats, returns display-space normalized `[byte / 255.0]` so framebuffer
/// byte values (e.g. `[208, 204, 203]`) match visually without double-gamma.
/// For depth / single-channel formats, returns `[v, v, v, 1.0]` for depth and `[v, 0, 0, 1]` for R-only.
#[inline]
pub fn decode_texel(fmt: vk::Format, bytes: &[u8]) -> [f32; 4] {
    match fmt {
        vk::Format::R8G8B8A8_UNORM | vk::Format::R8G8B8A8_SRGB => [
            bytes[0] as f32 / 255.0,
            bytes[1] as f32 / 255.0,
            bytes[2] as f32 / 255.0,
            bytes[3] as f32 / 255.0,
        ],
        vk::Format::B8G8R8A8_UNORM | vk::Format::B8G8R8A8_SRGB => [
            bytes[2] as f32 / 255.0,
            bytes[1] as f32 / 255.0,
            bytes[0] as f32 / 255.0,
            bytes[3] as f32 / 255.0,
        ],
        vk::Format::A2B10G10R10_UNORM_PACK32 => {
            let v = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            let r = (v & 0x3ff) as f32 / 1023.0;
            let g = ((v >> 10) & 0x3ff) as f32 / 1023.0;
            let b = ((v >> 20) & 0x3ff) as f32 / 1023.0;
            let a = ((v >> 30) & 0x3) as f32 / 3.0;
            [r, g, b, a]
        }
        vk::Format::A2R10G10B10_UNORM_PACK32 => {
            let v = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            let b = (v & 0x3ff) as f32 / 1023.0;
            let g = ((v >> 10) & 0x3ff) as f32 / 1023.0;
            let r = ((v >> 20) & 0x3ff) as f32 / 1023.0;
            let a = ((v >> 30) & 0x3) as f32 / 3.0;
            [r, g, b, a]
        }
        vk::Format::B10G11R11_UFLOAT_PACK32 => {
            let v = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            let r = decode_ufloat11(v & 0x7ff);
            let g = decode_ufloat11((v >> 11) & 0x7ff);
            let b = decode_ufloat10((v >> 22) & 0x3ff);
            [r, g, b, 1.0]
        }
        vk::Format::R16G16B16A16_SFLOAT => {
            let r = decode_f16(u16::from_le_bytes([bytes[0], bytes[1]]));
            let g = decode_f16(u16::from_le_bytes([bytes[2], bytes[3]]));
            let b = decode_f16(u16::from_le_bytes([bytes[4], bytes[5]]));
            let a = decode_f16(u16::from_le_bytes([bytes[6], bytes[7]]));
            [r, g, b, a]
        }
        vk::Format::R16G16B16A16_UNORM => {
            let r = u16::from_le_bytes([bytes[0], bytes[1]]) as f32 / 65535.0;
            let g = u16::from_le_bytes([bytes[2], bytes[3]]) as f32 / 65535.0;
            let b = u16::from_le_bytes([bytes[4], bytes[5]]) as f32 / 65535.0;
            let a = u16::from_le_bytes([bytes[6], bytes[7]]) as f32 / 65535.0;
            [r, g, b, a]
        }
        vk::Format::R32G32B32A32_SFLOAT => {
            let r = f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            let g = f32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
            let b = f32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
            let a = f32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
            [r, g, b, a]
        }
        vk::Format::R32G32_SFLOAT => {
            let r = f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            let g = f32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
            [r, g, 0.0, 1.0]
        }
        vk::Format::R16G16_SFLOAT => {
            let r = decode_f16(u16::from_le_bytes([bytes[0], bytes[1]]));
            let g = decode_f16(u16::from_le_bytes([bytes[2], bytes[3]]));
            [r, g, 0.0, 1.0]
        }
        vk::Format::R32_SFLOAT => {
            let r = f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            [r, 0.0, 0.0, 1.0]
        }
        vk::Format::R16_SFLOAT => {
            let r = decode_f16(u16::from_le_bytes([bytes[0], bytes[1]]));
            [r, 0.0, 0.0, 1.0]
        }
        vk::Format::R16_UNORM => {
            let r = u16::from_le_bytes([bytes[0], bytes[1]]) as f32 / 65535.0;
            [r, 0.0, 0.0, 1.0]
        }
        vk::Format::R8_UNORM => [bytes[0] as f32 / 255.0, 0.0, 0.0, 1.0],
        vk::Format::D32_SFLOAT | vk::Format::D32_SFLOAT_S8_UINT => {
            let d = f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            [d, d, d, 1.0]
        }
        vk::Format::D24_UNORM_S8_UINT => {
            let raw = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            let d = (raw & 0x00ff_ffff) as f32 / 16_777_215.0;
            [d, d, d, 1.0]
        }
        vk::Format::D16_UNORM => {
            let d = u16::from_le_bytes([bytes[0], bytes[1]]) as f32 / 65535.0;
            [d, d, d, 1.0]
        }
        _ => [0.0, 0.0, 0.0, 1.0],
    }
}

/// Scale a swapchain-space pixel coordinate `(X, Y)` proportionally into `target_extent`.
pub fn scale_pixel_coord(
    requested: PixelCoord,
    swapchain_extent: Option<[u32; 2]>,
    target_extent: [u32; 2],
) -> PixelCoord {
    let [tw, th] = target_extent;
    if tw == 0 || th == 0 {
        return PixelCoord { x: 0, y: 0 };
    }
    let (sx, sy) = match swapchain_extent {
        Some([sw, sh]) if sw > 0 && sh > 0 && (sw != tw || sh != th) => {
            let x = ((requested.x as u64 * tw as u64) / sw as u64) as u32;
            let y = ((requested.y as u64 * th as u64) / sh as u64) as u32;
            (x, y)
        }
        _ => (requested.x, requested.y),
    };
    PixelCoord {
        x: sx.min(tw - 1),
        y: sy.min(th - 1),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageStats {
    pub width: u32,
    pub height: u32,
    pub total_pixels: u64,
    pub nonzero_pct: f64,
    pub nan_count: u64,
    pub inf_count: u64,
    pub neg_count: u64,
    pub min_rgb: [f32; 3],
    pub max_rgb: [f32; 3],
    pub mean_rgb: [f32; 3],
    pub first_nan_xy: Option<[u32; 2]>,
    pub first_inf_xy: Option<[u32; 2]>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PixelSample {
    pub requested_xy: [u32; 2],
    pub sampled_xy: [u32; 2],
    /// Finite channel values (`None` when channel is NaN or +/-Inf so JSON stays valid).
    pub rgba: [Option<f32>; 4],
    /// Human/greppable formatted channels (`"NaN"`, `"+Inf"`, `"-Inf"`, or `"{:.4}"`).
    pub rgba_display: [String; 4],
    /// Exact raw texel bytes as lowercase hex.
    pub raw_hex: String,
    pub has_nan: bool,
    pub has_inf: bool,
}

fn fmt_channel(v: f32) -> String {
    if v.is_nan() {
        "NaN".to_string()
    } else if v.is_infinite() {
        if v.is_sign_positive() {
            "+Inf".to_string()
        } else {
            "-Inf".to_string()
        }
    } else {
        format!("{v:.4}")
    }
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2 + 2);
    s.push_str("0x");
    for &b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Analyze tightly packed image bytes (width * height * bpp) and compute stats + pixel samples.
pub fn analyze_image(
    fmt: vk::Format,
    width: u32,
    height: u32,
    bytes: &[u8],
    pixels: &[PixelCoord],
    swapchain_extent: Option<[u32; 2]>,
) -> Result<(ImageStats, Vec<PixelSample>)> {
    let info = format_info(fmt)
        .with_context(|| format!("unsupported Vulkan image format for decode: {fmt:?}"))?;
    let bpp = info.bytes_per_pixel;
    let total_pixels = (width as u64) * (height as u64);
    let expected_bytes = (total_pixels as usize)
        .checked_mul(bpp)
        .context("image byte size overflow")?;
    if bytes.len() < expected_bytes {
        bail!(
            "staging buffer too short for {} {}x{}: got {} bytes, need {}",
            info.name,
            width,
            height,
            bytes.len(),
            expected_bytes
        );
    }

    let mut nonzero_count: u64 = 0;
    let mut nan_count: u64 = 0;
    let mut inf_count: u64 = 0;
    let mut neg_count: u64 = 0;
    let mut first_nan_xy: Option<[u32; 2]> = None;
    let mut first_inf_xy: Option<[u32; 2]> = None;

    let mut min_rgb = [f32::INFINITY; 3];
    let mut max_rgb = [f32::NEG_INFINITY; 3];
    let mut sum_rgb = [0.0f64; 3];
    let mut finite_rgb_count = [0u64; 3];

    for y in 0..height {
        let row_base = (y as usize) * (width as usize) * bpp;
        for x in 0..width {
            let off = row_base + (x as usize) * bpp;
            let px = decode_texel(fmt, &bytes[off..off + bpp]);

            let has_nan = px[0].is_nan() || px[1].is_nan() || px[2].is_nan() || px[3].is_nan();
            let has_inf = px[0].is_infinite()
                || px[1].is_infinite()
                || px[2].is_infinite()
                || px[3].is_infinite();
            if has_nan {
                nan_count += 1;
                if first_nan_xy.is_none() {
                    first_nan_xy = Some([x, y]);
                }
            }
            if has_inf {
                inf_count += 1;
                if first_inf_xy.is_none() {
                    first_inf_xy = Some([x, y]);
                }
            }

            let mut is_neg = false;
            let mut is_nonzero = has_nan || has_inf;
            for c in 0..3 {
                let v = px[c];
                if v.is_finite() {
                    if v != 0.0 {
                        is_nonzero = true;
                    }
                    if v < 0.0 {
                        is_neg = true;
                    }
                    if v < min_rgb[c] {
                        min_rgb[c] = v;
                    }
                    if v > max_rgb[c] {
                        max_rgb[c] = v;
                    }
                    sum_rgb[c] += v as f64;
                    finite_rgb_count[c] += 1;
                }
            }
            if is_neg {
                neg_count += 1;
            }
            if is_nonzero {
                nonzero_count += 1;
            }
        }
    }

    let mut mean_rgb = [0.0f32; 3];
    for c in 0..3 {
        if finite_rgb_count[c] > 0 {
            mean_rgb[c] = (sum_rgb[c] / finite_rgb_count[c] as f64) as f32;
        } else {
            min_rgb[c] = 0.0;
            max_rgb[c] = 0.0;
        }
    }

    let nonzero_pct = if total_pixels > 0 {
        (nonzero_count as f64 * 100.0) / total_pixels as f64
    } else {
        0.0
    };

    let stats = ImageStats {
        width,
        height,
        total_pixels,
        nonzero_pct,
        nan_count,
        inf_count,
        neg_count,
        min_rgb,
        max_rgb,
        mean_rgb,
        first_nan_xy,
        first_inf_xy,
    };

    let mut samples = Vec::with_capacity(pixels.len());
    for &req in pixels {
        let sc = scale_pixel_coord(req, swapchain_extent, [width, height]);
        let off = ((sc.y as usize) * (width as usize) + (sc.x as usize)) * bpp;
        let slice = &bytes[off..off + bpp];
        let px = decode_texel(fmt, slice);
        let has_nan = px.iter().any(|v| v.is_nan());
        let has_inf = px.iter().any(|v| v.is_infinite());
        samples.push(PixelSample {
            requested_xy: [req.x, req.y],
            sampled_xy: [sc.x, sc.y],
            rgba: [
                px[0].is_finite().then_some(px[0]),
                px[1].is_finite().then_some(px[1]),
                px[2].is_finite().then_some(px[2]),
                px[3].is_finite().then_some(px[3]),
            ],
            rgba_display: [
                fmt_channel(px[0]),
                fmt_channel(px[1]),
                fmt_channel(px[2]),
                fmt_channel(px[3]),
            ],
            raw_hex: bytes_to_hex(slice),
            has_nan,
            has_inf,
        });
    }

    Ok((stats, samples))
}

#[inline]
fn tonemap_channel_to_u8(v: f32, is_hdr: bool) -> u8 {
    let clamped = if is_hdr {
        let pos = v.max(0.0);
        let mapped = pos / (1.0 + pos); // Reinhard
        mapped.powf(1.0 / 2.2)
    } else {
        v.clamp(0.0, 1.0)
    };
    (clamped.clamp(0.0, 1.0) * 255.0 + 0.5) as u8
}

/// Write a tonemapped 8-bit RGB PNG (sRGB/UNORM direct, Reinhard+gamma for HDR SFLOAT/UFLOAT,
/// grayscale for depth/R-only, optional bright magenta NaN / cyan Inf overlay).
pub fn write_png(
    path: &Path,
    fmt: vk::Format,
    width: u32,
    height: u32,
    bytes: &[u8],
    nan_overlay: bool,
) -> Result<()> {
    let info = format_info(fmt)
        .with_context(|| format!("unsupported format for PNG export: {fmt:?}"))?;
    let bpp = info.bytes_per_pixel;
    let total_pixels = (width as usize) * (height as usize);
    if bytes.len() < total_pixels * bpp {
        bail!("staging buffer too short for PNG export");
    }

    let mut rgb = vec![0u8; total_pixels * 3];
    for i in 0..total_pixels {
        let px = decode_texel(fmt, &bytes[i * bpp..(i + 1) * bpp]);
        let has_nan = px[0].is_nan() || px[1].is_nan() || px[2].is_nan() || px[3].is_nan();
        let has_inf = px[0].is_infinite()
            || px[1].is_infinite()
            || px[2].is_infinite()
            || px[3].is_infinite();
        let out = &mut rgb[i * 3..i * 3 + 3];
        if nan_overlay && has_nan {
            out[0] = 255;
            out[1] = 0;
            out[2] = 255;
        } else if nan_overlay && has_inf {
            out[0] = 0;
            out[1] = 255;
            out[2] = 255;
        } else if info.is_single_channel {
            let g = tonemap_channel_to_u8(px[0], info.is_hdr);
            out[0] = g;
            out[1] = g;
            out[2] = g;
        } else {
            out[0] = tonemap_channel_to_u8(px[0], info.is_hdr);
            out[1] = tonemap_channel_to_u8(px[1], info.is_hdr);
            out[2] = tonemap_channel_to_u8(px[2], info.is_hdr);
        }
    }

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file = fs::File::create(path)
        .with_context(|| format!("failed to create PNG {}", path.display()))?;
    let w = BufWriter::new(file);
    let mut encoder = png::Encoder::new(w, width, height);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.set_compression(png::Compression::Fast);
    let mut writer = encoder.write_header()?;
    writer.write_image_data(&rgb)?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PassKind {
    DynamicRendering,
    RenderPass,
    ComputeBarrier,
    ClearColor,
    ClearDepth,
    CopyImage,
    BlitImage,
    ResolveImage,
    Present,
}

impl PassKind {
    pub fn short_tag(self) -> &'static str {
        match self {
            Self::DynamicRendering => "gfx",
            Self::RenderPass => "rp",
            Self::ComputeBarrier => "cs",
            Self::ClearColor => "clr",
            Self::ClearDepth => "clrd",
            Self::CopyImage => "copy",
            Self::BlitImage => "blit",
            Self::ResolveImage => "rslv",
            Self::Present => "pres",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShaderBindingSummary {
    pub stage: String,
    pub handle_hex: String,
    pub debug_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PassAttachmentCapture {
    /// Attachment role: `"color0"`, `"color1"`, `"depth"`, `"storage"`, `"dst"`, `"swapchain"`.
    pub role: String,
    pub image_hex: String,
    pub image_name: Option<String>,
    pub view_hex: Option<String>,
    pub format: String,
    pub width: u32,
    pub height: u32,
    pub mip_level: u32,
    pub array_layer: u32,
    pub layout: String,
    pub stats: ImageStats,
    pub pixels: Vec<PixelSample>,
    pub png_file: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FramePassRecord {
    pub seq: u32,
    pub kind: PassKind,
    pub submit_index: u32,
    pub draw_count: u32,
    pub dispatch_count: u32,
    pub dispatch_groups: Option<[u32; 3]>,
    pub dispatch_indirect: bool,
    pub viewport: Option<[f32; 4]>,
    pub scissor: Option<[i32; 4]>,
    pub shaders: Vec<ShaderBindingSummary>,
    pub pipeline_name: Option<String>,
    pub barrier_detail: Option<String>,
    pub captures: Vec<PassAttachmentCapture>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrameDumpReport {
    pub schema_version: u32,
    pub frame_index: u64,
    pub device_name: String,
    pub swapchain_extent: Option<[u32; 2]>,
    pub mode: FrameDumpMode,
    pub min_extent: u32,
    pub requested_pixels: Vec<[u32; 2]>,
    pub total_passes_recorded: u32,
    pub total_captures: u32,
    pub skipped_captures_limit: u32,
    pub passes: Vec<FramePassRecord>,
}

pub fn sanitize_filename_token(raw: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len));
    for ch in raw.chars() {
        if out.len() >= max_len {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "unnamed".to_string()
    } else {
        out
    }
}

/// Pick the most informative short shader tag for filenames and table display.
pub fn primary_shader_label(pass: &FramePassRecord) -> String {
    // Prefer fragment or compute shader name, then any named shader, then pipeline name.
    for preferred in ["FS", "CS", "MS", "VS"] {
        if let Some(s) = pass
            .shaders
            .iter()
            .find(|s| s.stage == preferred && s.debug_name.is_some())
        {
            return s.debug_name.clone().unwrap();
        }
    }
    if let Some(s) = pass.shaders.iter().find(|s| s.debug_name.is_some()) {
        return s.debug_name.clone().unwrap();
    }
    if let Some(ref p) = pass.pipeline_name {
        return p.clone();
    }
    if let Some(s) = pass.shaders.first() {
        return format!("{}_{}", s.stage, s.handle_hex);
    }
    pass.kind.short_tag().to_string()
}

pub fn build_png_filename(
    seq: u32,
    kind: PassKind,
    shader_label: &str,
    role: &str,
    width: u32,
    height: u32,
    format_name: &str,
) -> String {
    let sh = sanitize_filename_token(shader_label, 32);
    let role_s = sanitize_filename_token(role, 12);
    format!(
        "{seq:04}_{}_{sh}_{role_s}_{width}x{height}_{format_name}.png",
        kind.short_tag()
    )
}

/// Atomically write `frame_dump.json` (or `frame_{N}_dump.json`) + `summary.txt`.
pub fn write_frame_dump_outputs(
    out_dir: &Path,
    report: &FrameDumpReport,
    multi_frame: bool,
) -> Result<(PathBuf, PathBuf)> {
    fs::create_dir_all(out_dir)?;
    let (json_name, txt_name) = if multi_frame {
        (
            format!("frame_{}_dump.json", report.frame_index),
            format!("frame_{}_summary.txt", report.frame_index),
        )
    } else {
        ("frame_dump.json".to_string(), "summary.txt".to_string())
    };
    let json_path = out_dir.join(&json_name);
    let tmp_json = out_dir.join(format!(".{json_name}.tmp"));
    let json_bytes = serde_json::to_vec_pretty(report)?;
    fs::write(&tmp_json, &json_bytes)?;
    fs::rename(&tmp_json, &json_path)?;

    let summary = format_frame_summary(report, &SummaryFilter::default());
    let txt_path = out_dir.join(&txt_name);
    let tmp_txt = out_dir.join(format!(".{txt_name}.tmp"));
    fs::write(&tmp_txt, summary.as_bytes())?;
    fs::rename(&tmp_txt, &txt_path)?;
    Ok((json_path, txt_path))
}

#[derive(Debug, Clone, Default)]
pub struct SummaryFilter {
    pub pixel: Option<PixelCoord>,
    pub only_nan: bool,
    pub only_changes: bool,
    pub shader_substr: Option<String>,
}

/// Load one or all `FrameDumpReport`s from a directory or direct JSON file.
pub fn load_frame_dumps(path: &Path, frame_filter: Option<u64>) -> Result<Vec<FrameDumpReport>> {
    let mut files = Vec::new();
    if path.is_file() {
        files.push(path.to_path_buf());
    } else if path.is_dir() {
        let single = path.join("frame_dump.json");
        if single.is_file() {
            files.push(single);
        } else {
            for entry in fs::read_dir(path)? {
                let p = entry?.path();
                if let Some(name) = p.file_name().and_then(|n| n.to_str())
                    && name.starts_with("frame_")
                    && name.ends_with("_dump.json")
                {
                    files.push(p);
                }
            }
            files.sort();
        }
    } else {
        bail!("frame dump path does not exist: {}", path.display());
    }

    if files.is_empty() {
        bail!("no frame_dump.json found in {}", path.display());
    }

    let mut reports = Vec::new();
    for f in files {
        let data = fs::read(&f).with_context(|| format!("failed to read {}", f.display()))?;
        let rep: FrameDumpReport = serde_json::from_slice(&data)
            .with_context(|| format!("failed to parse {}", f.display()))?;
        if frame_filter.is_none_or(|want| rep.frame_index == want) {
            reports.push(rep);
        }
    }
    reports.sort_by_key(|r| r.frame_index);
    Ok(reports)
}

/// Format a concise, greppable summary table highlighting NaN/Inf, `max > 100`, and pixel transitions.
pub fn format_frame_summary(report: &FrameDumpReport, filter: &SummaryFilter) -> String {
    let mut out = String::new();
    let sw = report
        .swapchain_extent
        .map(|[w, h]| format!("{w}x{h}"))
        .unwrap_or_else(|| "unknown".into());
    let _ = writeln!(
        out,
        "OCCAM VK FRAME DUMP | frame={} | {} | swapchain={} | mode={} | passes={} captures={}{}",
        report.frame_index,
        report.device_name,
        sw,
        report.mode.as_str(),
        report.total_passes_recorded,
        report.total_captures,
        if report.skipped_captures_limit > 0 {
            format!(" (capped +{} skipped)", report.skipped_captures_limit)
        } else {
            String::new()
        }
    );
    if !report.requested_pixels.is_empty() {
        let px_list: Vec<String> = report
            .requested_pixels
            .iter()
            .map(|[x, y]| format!("({x},{y})"))
            .collect();
        let _ = writeln!(out, "TRACKED PIXELS: {}", px_list.join(" "));
    }

    let shader_needle = filter
        .shader_substr
        .as_deref()
        .map(|s| s.to_ascii_lowercase());

    // Track last pixel value per requested pixel across captures to highlight transitions!
    let mut prev_pixel_raw: std::collections::HashMap<[u32; 2], String> =
        std::collections::HashMap::new();
    let mut shown = 0u32;
    let mut nan_captures = 0u32;
    let mut inf_captures = 0u32;
    let mut hot_captures = 0u32;

    for pass in &report.passes {
        let shader_all = if pass.shaders.is_empty() {
            pass.pipeline_name
                .clone()
                .unwrap_or_else(|| "-".to_string())
        } else {
            pass.shaders
                .iter()
                .map(|s| {
                    if let Some(ref name) = s.debug_name {
                        format!("{}:{name}", s.stage)
                    } else {
                        format!("{}:{}", s.stage, s.handle_hex)
                    }
                })
                .collect::<Vec<_>>()
                .join(",")
        };

        if let Some(ref needle) = shader_needle {
            let matches_shader = shader_all.to_ascii_lowercase().contains(needle);
            let matches_pipe = pass
                .pipeline_name
                .as_deref()
                .is_some_and(|p| p.to_ascii_lowercase().contains(needle));
            if !matches_shader && !matches_pipe {
                continue;
            }
        }

        for cap in &pass.captures {
            let has_nan = cap.stats.nan_count > 0;
            let has_inf = cap.stats.inf_count > 0;
            let max_c = cap.stats.max_rgb[0]
                .max(cap.stats.max_rgb[1])
                .max(cap.stats.max_rgb[2]);
            let is_hot = max_c > 100.0;
            if has_nan {
                nan_captures += 1;
            }
            if has_inf {
                inf_captures += 1;
            }
            if is_hot {
                hot_captures += 1;
            }

            if filter.only_nan && !has_nan && !has_inf {
                continue;
            }

            let matching_pixels: Vec<&PixelSample> = cap
                .pixels
                .iter()
                .filter(|p| {
                    filter
                        .pixel
                        .is_none_or(|want| p.requested_xy == [want.x, want.y])
                })
                .collect();

            let mut any_changed = false;
            let mut px_parts = Vec::new();
            for p in &matching_pixels {
                let val_key = format!(
                    "{},{},{},{}",
                    p.rgba_display[0], p.rgba_display[1], p.rgba_display[2], p.rgba_display[3]
                );
                let changed = match prev_pixel_raw.get(&p.requested_xy) {
                    Some(prev) => prev != &val_key,
                    None => true,
                };
                if changed {
                    any_changed = true;
                }
                prev_pixel_raw.insert(p.requested_xy, val_key);
                let marker = if changed { "*" } else { "" };
                let coord_str = if p.requested_xy == p.sampled_xy {
                    format!("({},{})", p.requested_xy[0], p.requested_xy[1])
                } else {
                    format!(
                        "({},{})->({},{})",
                        p.requested_xy[0], p.requested_xy[1], p.sampled_xy[0], p.sampled_xy[1]
                    )
                };
                px_parts.push(format!(
                    "{marker}px{coord_str}=[{},{},{},{}]({})",
                    p.rgba_display[0],
                    p.rgba_display[1],
                    p.rgba_display[2],
                    p.rgba_display[3],
                    p.raw_hex
                ));
            }

            if filter.only_changes && !any_changed {
                continue;
            }

            let mut flags = Vec::new();
            if has_nan {
                let first = cap
                    .stats
                    .first_nan_xy
                    .map(|[x, y]| format!("@{x},{y}"))
                    .unwrap_or_default();
                flags.push(format!("NAN={}{first}", cap.stats.nan_count));
            }
            if has_inf {
                let first = cap
                    .stats
                    .first_inf_xy
                    .map(|[x, y]| format!("@{x},{y}"))
                    .unwrap_or_default();
                flags.push(format!("INF={}{first}", cap.stats.inf_count));
            }
            if is_hot {
                flags.push(format!("HOT_MAX={max_c:.1}"));
            }
            if any_changed && !matching_pixels.is_empty() {
                flags.push("PX_CHG".to_string());
            }

            let flag_str = if flags.is_empty() {
                String::new()
            } else {
                format!(" [{}]", flags.join(" "))
            };
            let op_count = match pass.kind {
                PassKind::ComputeBarrier => {
                    if let Some([gx, gy, gz]) = pass.dispatch_groups {
                        format!("disp={}({gx}x{gy}x{gz})", pass.dispatch_count)
                    } else if pass.dispatch_indirect {
                        format!("disp={}(indirect)", pass.dispatch_count)
                    } else {
                        format!("disp={}", pass.dispatch_count)
                    }
                }
                PassKind::DynamicRendering | PassKind::RenderPass => {
                    format!("draws={}", pass.draw_count)
                }
                _ => String::new(),
            };
            let img_label = cap
                .image_name
                .as_deref()
                .map(|n| format!("'{n}' "))
                .unwrap_or_default();

            let _ = write!(
                out,
                "#{:04} {:4} {:6} {}x{} {:24} {}sh=[{}] {op_count} nz={:5.1}% min=[{:.2},{:.2},{:.2}] max=[{:.2},{:.2},{:.2}] mean=[{:.2},{:.2},{:.2}]{flag_str}",
                pass.seq,
                pass.kind.short_tag(),
                cap.role,
                cap.width,
                cap.height,
                cap.format,
                img_label,
                shader_all,
                cap.stats.nonzero_pct,
                cap.stats.min_rgb[0],
                cap.stats.min_rgb[1],
                cap.stats.min_rgb[2],
                cap.stats.max_rgb[0],
                cap.stats.max_rgb[1],
                cap.stats.max_rgb[2],
                cap.stats.mean_rgb[0],
                cap.stats.mean_rgb[1],
                cap.stats.mean_rgb[2],
            );
            if !px_parts.is_empty() {
                let _ = write!(out, " | {}", px_parts.join(" "));
            }
            if let Some(ref png) = cap.png_file {
                let _ = write!(out, " | png={png}");
            }
            out.push('\n');
            shown += 1;
        }
    }

    let _ = writeln!(
        out,
        "HIGHLIGHTS: shown={shown} nan_captures={nan_captures} inf_captures={inf_captures} hot_max_gt100={hot_captures}"
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_frame_specs_and_pixel_coords() {
        assert_eq!(parse_frame_spec("1800").unwrap(), vec![1800]);
        assert_eq!(parse_frame_spec("1326,1201").unwrap(), vec![1201, 1326]);
        assert_eq!(
            parse_frame_spec("1500-1502,1800").unwrap(),
            vec![1500, 1501, 1502, 1800]
        );
        assert!(parse_frame_spec("0").is_err());
        assert!(parse_frame_spec("10-5").is_err());

        let px = PixelCoord::parse("1200,400").unwrap();
        assert_eq!(px, PixelCoord { x: 1200, y: 400 });
        assert_eq!(
            parse_pixels_env("1200,400;80,500"),
            vec![
                PixelCoord { x: 1200, y: 400 },
                PixelCoord { x: 80, y: 500 }
            ]
        );
    }

    #[test]
    fn scales_pixel_coordinates_proportionally_for_half_and_quarter_res() {
        let req = PixelCoord { x: 1200, y: 400 };
        assert_eq!(
            scale_pixel_coord(req, Some([1920, 1080]), [1920, 1080]),
            PixelCoord { x: 1200, y: 400 }
        );
        assert_eq!(
            scale_pixel_coord(req, Some([1920, 1080]), [960, 540]),
            PixelCoord { x: 600, y: 200 }
        );
        assert_eq!(
            scale_pixel_coord(req, Some([1920, 1080]), [480, 270]),
            PixelCoord { x: 300, y: 100 }
        );
        // Out-of-bounds clamps safely
        assert_eq!(
            scale_pixel_coord(
                PixelCoord { x: 4000, y: 4000 },
                Some([1920, 1080]),
                [480, 270]
            ),
            PixelCoord { x: 479, y: 269 }
        );
    }

    #[test]
    fn decodes_r8g8b8a8_srgb_and_a2b10g10r10_unorm() {
        let srgb = [208u8, 204, 203, 255];
        let rgba = decode_texel(vk::Format::R8G8B8A8_SRGB, &srgb);
        assert!((rgba[0] - 208.0 / 255.0).abs() < 1e-6);
        assert!((rgba[1] - 204.0 / 255.0).abs() < 1e-6);
        assert!((rgba[2] - 203.0 / 255.0).abs() < 1e-6);
        assert!((rgba[3] - 1.0).abs() < 1e-6);

        let bgra = [203u8, 204, 208, 255];
        let rgba_b = decode_texel(vk::Format::B8G8R8A8_SRGB, &bgra);
        assert_eq!(rgba, rgba_b);

        // A2B10G10R10: R=1023 (1.0), G=511 (~0.4995), B=0, A=2 (2/3)
        let packed: u32 = 1023 | (511 << 10) | (0 << 20) | (2 << 30);
        let p = decode_texel(vk::Format::A2B10G10R10_UNORM_PACK32, &packed.to_le_bytes());
        assert!((p[0] - 1.0).abs() < 1e-6);
        assert!((p[1] - 511.0 / 1023.0).abs() < 1e-6);
        assert!((p[2] - 0.0).abs() < 1e-6);
        assert!((p[3] - 2.0 / 3.0).abs() < 1e-6);
    }

    #[test]
    fn decodes_b10g11r11_ufloat_including_nan_and_inf() {
        // 1.0 in ufloat11: exp=15 (0x0f << 6 = 0x3c0), mant=0
        // +Inf in ufloat11: exp=31 (0x1f << 6 = 0x7c0), mant=0
        // NaN in ufloat10: exp=31 (0x1f << 5 = 0x3e0), mant=1 -> 0x3e1
        let r_1_0: u32 = 15 << 6;
        let g_inf: u32 = 31 << 6;
        let b_nan: u32 = (31 << 5) | 1;
        let packed = r_1_0 | (g_inf << 11) | (b_nan << 22);
        let rgba = decode_texel(vk::Format::B10G11R11_UFLOAT_PACK32, &packed.to_le_bytes());
        assert!((rgba[0] - 1.0).abs() < 1e-6);
        assert!(rgba[1].is_infinite() && rgba[1].is_sign_positive());
        assert!(rgba[2].is_nan());
        assert!((rgba[3] - 1.0).abs() < 1e-6);

        // Normal value: 2.5 = 1.25 * 2^1 -> exp=16, mant=0.25*64=16 -> (16<<6)|16
        let r_2_5: u32 = (16 << 6) | 16;
        // 0.5 in ufloat10: exp=14, mant=0 -> 14<<5
        let b_0_5: u32 = 14 << 5;
        let packed2 = r_2_5 | (0 << 11) | (b_0_5 << 22);
        let rgba2 = decode_texel(vk::Format::B10G11R11_UFLOAT_PACK32, &packed2.to_le_bytes());
        assert!((rgba2[0] - 2.5).abs() < 1e-6);
        assert_eq!(rgba2[1], 0.0);
        assert!((rgba2[2] - 0.5).abs() < 1e-6);
    }

    #[test]
    fn decodes_r16g16b16a16_sfloat_and_d32_sfloat_and_computes_stats() {
        // 2x2 R16G16B16A16_SFLOAT image:
        // (0,0): [1.0, 2.0, -0.5, 1.0]
        // (1,0): [NaN, 0.0, 0.0, 1.0]
        // (0,1): [0.0, +Inf, 0.0, 1.0]
        // (1,1): [0.0, 0.0, 0.0, 1.0]
        let f16_1_0: u16 = 0x3c00;
        let f16_2_0: u16 = 0x4000;
        let f16_neg_0_5: u16 = 0xb800;
        let f16_nan: u16 = 0x7e00;
        let f16_inf: u16 = 0x7c00;
        let f16_0: u16 = 0x0000;

        let pixels_u16: [[u16; 4]; 4] = [
            [f16_1_0, f16_2_0, f16_neg_0_5, f16_1_0],
            [f16_nan, f16_0, f16_0, f16_1_0],
            [f16_0, f16_inf, f16_0, f16_1_0],
            [f16_0, f16_0, f16_0, f16_1_0],
        ];
        let mut bytes = Vec::with_capacity(32);
        for px in &pixels_u16 {
            for &ch in px {
                bytes.extend_from_slice(&ch.to_le_bytes());
            }
        }

        let (stats, samples) = analyze_image(
            vk::Format::R16G16B16A16_SFLOAT,
            2,
            2,
            &bytes,
            &[PixelCoord { x: 1, y: 0 }, PixelCoord { x: 0, y: 0 }],
            Some([2, 2]),
        )
        .unwrap();

        assert_eq!(stats.total_pixels, 4);
        assert_eq!(stats.nan_count, 1);
        assert_eq!(stats.first_nan_xy, Some([1, 0]));
        assert_eq!(stats.inf_count, 1);
        assert_eq!(stats.first_inf_xy, Some([0, 1]));
        assert_eq!(stats.neg_count, 1);
        assert!((stats.nonzero_pct - 75.0).abs() < 1e-6);
        assert!((stats.min_rgb[2] - (-0.5)).abs() < 1e-6);
        assert!((stats.max_rgb[1] - 2.0).abs() < 1e-6);

        assert_eq!(samples.len(), 2);
        assert!(samples[0].has_nan);
        assert_eq!(samples[0].rgba[0], None);
        assert_eq!(samples[0].rgba_display[0], "NaN");
        assert!((samples[1].rgba[0].unwrap() - 1.0).abs() < 1e-6);
        assert!((samples[1].rgba[2].unwrap() - (-0.5)).abs() < 1e-6);

        // Verify JSON serialization succeeds even with NaN/Inf present!
        let json = serde_json::to_string(&samples).unwrap();
        assert!(json.contains("\"NaN\""));

        // Verify D32_SFLOAT and D24_UNORM_S8_UINT
        let d32 = 0.75f32.to_le_bytes();
        let d32_px = decode_texel(vk::Format::D32_SFLOAT, &d32);
        assert!((d32_px[0] - 0.75).abs() < 1e-6);
        let d24_raw: u32 = 0xff00_0000 | 0x0080_0000;
        let d24_px = decode_texel(vk::Format::D24_UNORM_S8_UINT, &d24_raw.to_le_bytes());
        assert!((d24_px[0] - (0x80_0000 as f32 / 16_777_215.0)).abs() < 1e-6);

        // Verify PNG write roundtrip with NaN magenta overlay
        let tmp = std::env::temp_dir().join(format!(
            "occam-vk-frame-test-{}.png",
            std::process::id()
        ));
        write_png(&tmp, vk::Format::R16G16B16A16_SFLOAT, 2, 2, &bytes, true).unwrap();
        let decoder = png::Decoder::new(std::io::BufReader::new(fs::File::open(&tmp).unwrap()));
        let mut reader = decoder.read_info().unwrap();
        let mut buf = vec![0; reader.output_buffer_size().unwrap()];
        let info = reader.next_frame(&mut buf).unwrap();
        assert_eq!((info.width, info.height), (2, 2));
        // Pixel (1,0) is NaN -> bright magenta [255, 0, 255]
        assert_eq!(&buf[3..6], &[255, 0, 255]);
        // Pixel (0,1) is +Inf -> bright cyan [0, 255, 255]
        assert_eq!(&buf[6..9], &[0, 255, 255]);
        let _ = fs::remove_file(&tmp);
    }
}
