//! Passive per-region VA/commit/resident map (`occam mem map`) and safe out-of-process
//! `ReadProcessMemory` hex/struct peek (`occam mem peek`) — guaranteed zero process suspension.

use std::collections::HashMap;
use std::ffi::c_void;

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::ProcessStatus::GetMappedFileNameW;
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};

use crate::THREAD_SUSPENDS;
use crate::win32::{
    InspectOptions, MemoryType, ProcessMemorySnapshot, inspect_process, read_process_bytes,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MappedRegionRow {
    pub base: u64,
    pub base_hex: String,
    pub allocation_base: u64,
    pub size: u64,
    pub state: String,
    pub mem_type: String,
    pub protect: String,
    pub resident_bytes: u64,
    pub resident_private_bytes: u64,
    pub resident_shared_bytes: u64,
    pub bar_mapped_bytes: u64,
    pub paged_out_bytes: u64,
    pub untouched_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mapped_file: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MemoryMapReport {
    pub pid: u32,
    pub thread_suspends: u64,
    pub elapsed_ms: f64,
    pub total_regions: usize,
    pub shown_regions: usize,
    pub commit_bytes: u64,
    pub reserve_bytes: u64,
    pub resident_bytes: u64,
    pub resident_private_bytes: u64,
    pub resident_shared_bytes: u64,
    pub bar_mapped_bytes: u64,
    pub paged_out_bytes: u64,
    pub untouched_bytes: u64,
    pub regions: Vec<MappedRegionRow>,
}

#[derive(Clone, Debug)]
pub struct MapOptions {
    pub sample_step: u64,
    pub min_bytes: u64,
    pub committed_only: bool,
    pub type_filter: Option<String>,
    pub sort_by: String,
    pub limit: usize,
}

impl Default for MapOptions {
    fn default() -> Self {
        Self {
            sample_step: 1,
            min_bytes: 0,
            committed_only: false,
            type_filter: None,
            sort_by: "va".to_string(),
            limit: 200,
        }
    }
}

pub fn build_memory_map(pid: u32, opts: &MapOptions) -> Result<MemoryMapReport, String> {
    let snap: ProcessMemorySnapshot = inspect_process(
        pid,
        InspectOptions {
            sample_step: opts.sample_step.max(1),
        },
    )?;

    // Resolve mapped file names once per unique Image/Mapped allocation_base (zero suspends).
    let mut query_bases: Vec<u64> = snap
        .regions
        .iter()
        .filter(|r| matches!(r.mem_type, MemoryType::Image | MemoryType::Mapped))
        .map(|r| r.allocation_base)
        .collect();
    query_bases.sort_unstable();
    query_bases.dedup();
    let mapped_names = query_mapped_file_names(pid, &query_bases);

    let type_filter = opts.type_filter.as_ref().map(|s| s.to_ascii_lowercase());
    let mut rows: Vec<MappedRegionRow> = snap
        .regions
        .iter()
        .filter(|r| {
            if opts.committed_only && !r.committed {
                return false;
            }
            if r.size < opts.min_bytes {
                return false;
            }
            if let Some(ref tf) = type_filter
                && r.mem_type.as_str() != tf
            {
                return false;
            }
            true
        })
        .map(|r| MappedRegionRow {
            base: r.base,
            base_hex: format!("0x{:016x}", r.base),
            allocation_base: r.allocation_base,
            size: r.size,
            state: if r.committed { "commit" } else { "reserve" }.to_string(),
            mem_type: r.mem_type.as_str().to_string(),
            protect: format_protect(r.protect),
            resident_bytes: r.resident_bytes,
            resident_private_bytes: r.resident_private_bytes,
            resident_shared_bytes: r.resident_shared_bytes,
            bar_mapped_bytes: r.bar_mapped_bytes,
            paged_out_bytes: r.paged_out_bytes,
            untouched_bytes: r.untouched_bytes,
            mapped_file: mapped_names.get(&r.allocation_base).cloned(),
        })
        .collect();

    match opts.sort_by.to_ascii_lowercase().as_str() {
        "size" => rows.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.base.cmp(&b.base))),
        "resident" => rows.sort_by(|a, b| {
            b.resident_bytes
                .cmp(&a.resident_bytes)
                .then_with(|| b.size.cmp(&a.size))
        }),
        "private" => rows.sort_by(|a, b| {
            b.resident_private_bytes
                .cmp(&a.resident_private_bytes)
                .then_with(|| b.size.cmp(&a.size))
        }),
        _ => rows.sort_by_key(|r| r.base),
    }

    if opts.limit > 0 && rows.len() > opts.limit {
        rows.truncate(opts.limit);
    }

    Ok(MemoryMapReport {
        pid,
        thread_suspends: THREAD_SUSPENDS,
        elapsed_ms: snap.elapsed_ms,
        total_regions: snap.regions.len(),
        shown_regions: rows.len(),
        commit_bytes: snap.totals.commit_bytes,
        reserve_bytes: snap.totals.reserve_bytes,
        resident_bytes: snap.totals.resident_bytes,
        resident_private_bytes: snap.totals.resident_private_bytes,
        resident_shared_bytes: snap.totals.resident_shared_bytes,
        bar_mapped_bytes: snap.totals.bar_mapped_bytes,
        paged_out_bytes: snap.totals.paged_out_bytes,
        untouched_bytes: snap.totals.untouched_bytes,
        regions: rows,
    })
}

pub fn format_memory_map_text(rep: &MemoryMapReport) -> String {
    use std::fmt::Write;
    let mib = |b: u64| b as f64 / (1024.0 * 1024.0);
    let mut s = String::new();
    let _ = writeln!(
        &mut s,
        "OCCAM MEM MAP | pid={} | suspends={} | regions={}/{} | commit={:.1}MiB reserve={:.1}MiB resident={:.1}MiB (priv={:.1}MiB shared={:.1}MiB bar={:.1}MiB paged={:.1}MiB untouched={:.1}MiB)",
        rep.pid,
        rep.thread_suspends,
        rep.shown_regions,
        rep.total_regions,
        mib(rep.commit_bytes),
        mib(rep.reserve_bytes),
        mib(rep.resident_bytes),
        mib(rep.resident_private_bytes),
        mib(rep.resident_shared_bytes),
        mib(rep.bar_mapped_bytes),
        mib(rep.paged_out_bytes),
        mib(rep.untouched_bytes),
    );
    let _ = writeln!(
        &mut s,
        "{:<18} {:>10} {:>10} {:>10} {:<7} {:<7} {:<8} MAPPED_FILE",
        "BASE", "SIZE_KB", "RES_KB", "PRIV_KB", "STATE", "TYPE", "PROT"
    );
    for r in &rep.regions {
        let _ = writeln!(
            &mut s,
            "{:<18} {:>10} {:>10} {:>10} {:<7} {:<7} {:<8} {}",
            r.base_hex,
            r.size / 1024,
            r.resident_bytes / 1024,
            r.resident_private_bytes / 1024,
            r.state,
            r.mem_type,
            r.protect,
            r.mapped_file.as_deref().unwrap_or(""),
        );
    }
    s
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeekResult {
    pub pid: u32,
    pub address: u64,
    pub address_hex: String,
    pub requested_len: usize,
    pub bytes_read: usize,
    pub thread_suspends: u64,
    pub format: String,
    pub hex: String,
    pub decoded: serde_json::Value,
}

/// Passive out-of-process `ReadProcessMemory` peek (zero suspends) with hex or typed decoding.
pub fn peek_process_memory(
    pid: u32,
    va: u64,
    len: usize,
    format: &str,
) -> Result<PeekResult, String> {
    let clamped = len.clamp(1, 16 * 1024 * 1024);
    let bytes = read_process_bytes(pid, va, clamped)?;
    let fmt_lower = format.to_ascii_lowercase();
    let decoded = decode_bytes(&bytes, &fmt_lower);
    let hex = encode_hex(&bytes);
    Ok(PeekResult {
        pid,
        address: va,
        address_hex: format!("0x{va:016x}"),
        requested_len: clamped,
        bytes_read: bytes.len(),
        thread_suspends: THREAD_SUSPENDS,
        format: fmt_lower,
        hex,
        decoded,
    })
}

pub fn format_hex_dump(base_va: u64, bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for (row_idx, chunk) in bytes.chunks(16).enumerate() {
        let addr = base_va.saturating_add((row_idx * 16) as u64);
        let _ = write!(&mut out, "0x{addr:016x}: ");
        for i in 0..16 {
            if i == 8 {
                out.push(' ');
            }
            if let Some(b) = chunk.get(i) {
                let _ = write!(&mut out, "{b:02x} ");
            } else {
                out.push_str("   ");
            }
        }
        out.push('|');
        for &b in chunk {
            let c = if (0x20..=0x7E).contains(&b) {
                b as char
            } else {
                '.'
            };
            out.push(c);
        }
        out.push_str("|\n");
    }
    out
}

fn decode_bytes(bytes: &[u8], fmt: &str) -> serde_json::Value {
    match fmt {
        "u32" => serde_json::json!(
            bytes
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| u32::from_le_bytes(*c))
                .collect::<Vec<_>>()
        ),
        "u64" | "ptr" => serde_json::json!(
            bytes
                .as_chunks::<8>()
                .0
                .iter()
                .map(|c| {
                    let v = u64::from_le_bytes(*c);
                    if fmt == "ptr" {
                        serde_json::Value::String(format!("0x{v:016x}"))
                    } else {
                        serde_json::Value::Number(v.into())
                    }
                })
                .collect::<Vec<_>>()
        ),
        "f32" => serde_json::json!(
            bytes
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| f32::from_le_bytes(*c))
                .collect::<Vec<_>>()
        ),
        "f64" => serde_json::json!(
            bytes
                .as_chunks::<8>()
                .0
                .iter()
                .map(|c| f64::from_le_bytes(*c))
                .collect::<Vec<_>>()
        ),
        "utf8" => {
            let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
            serde_json::json!(String::from_utf8_lossy(&bytes[..end]))
        }
        "utf16" => {
            let mut units = Vec::new();
            for c in bytes.as_chunks::<2>().0.iter() {
                let u = u16::from_le_bytes([c[0], c[1]]);
                if u == 0 {
                    break;
                }
                units.push(u);
            }
            serde_json::json!(String::from_utf16_lossy(&units))
        }
        _ => serde_json::json!(bytes.len()),
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn format_protect(p: u32) -> String {
    let base = match p & 0xFF {
        0x01 => "NA",
        0x02 => "R",
        0x04 => "RW",
        0x08 => "WC_COPY",
        0x10 => "X",
        0x20 => "RX",
        0x40 => "RWX",
        0x80 => "WX_COPY",
        0x00 => "-",
        _ => "?",
    };
    let mut s = base.to_string();
    if p & 0x100 != 0 {
        s.push_str("+G");
    }
    if p & 0x200 != 0 {
        s.push_str("+NC");
    }
    if p & 0x400 != 0 {
        s.push_str("+WC");
    }
    s
}

fn query_mapped_file_names(pid: u32, bases: &[u64]) -> HashMap<u64, String> {
    let mut out = HashMap::new();
    if bases.is_empty() {
        return out;
    }
    let Ok(handle) =
        (unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid) })
    else {
        return out;
    };
    let mut buf = vec![0u16; 512];
    for &base in bases {
        let n = unsafe { GetMappedFileNameW(handle, base as *const c_void, &mut buf) } as usize;
        if n > 0 && n <= buf.len() {
            let s = String::from_utf16_lossy(&buf[..n]);
            out.insert(base, s);
        }
    }
    unsafe {
        let _ = CloseHandle(handle);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_memory_map_and_peek_zero_suspends() {
        let pid = std::process::id();
        let rep = build_memory_map(
            pid,
            &MapOptions {
                sample_step: 4,
                limit: 32,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(rep.thread_suspends, 0);
        assert!(rep.total_regions > 0);
        assert!(rep.commit_bytes > 0);

        let sentinel: [u32; 4] = [0x11223344, 0x55667788, 0xDEADBEEF, 0xCAFEBABE];
        let addr = sentinel.as_ptr() as u64;
        let peek = peek_process_memory(pid, addr, 16, "u32").unwrap();
        assert_eq!(peek.bytes_read, 16);
        assert_eq!(peek.thread_suspends, 0);
        assert_eq!(
            peek.decoded,
            serde_json::json!([0x11223344u32, 0x55667788u32, 0xDEADBEEFu32, 0xCAFEBABEu32])
        );
    }
}
