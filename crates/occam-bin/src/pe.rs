//! PE parsing, sections, exports, imports, IAT lookup, CodeView PDB GUID, and `.pdata` unwinding bounds.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use goblin::pe::PE;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SectionInfo {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub characteristics: u32,
    pub flags: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExportEntry {
    pub rva: u32,
    pub name: String,
    pub reexport: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImportEntry {
    pub dll: String,
    pub name: String,
    pub iat_rva: u32,
    pub ordinal: u16,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PdbInfo {
    pub guid: String,
    pub age: u32,
    pub path: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeFunction {
    pub begin_rva: u32,
    pub end_rva: u32,
    pub unwind_rva: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeSummary {
    pub path: String,
    pub is_64: bool,
    pub machine: String,
    pub image_base: u64,
    pub size_of_image: u32,
    pub entry_rva: u32,
    pub timestamp: u32,
    pub pdb: Option<PdbInfo>,
    pub pdata_count: usize,
    pub sections: Vec<SectionInfo>,
    pub export_count: usize,
    pub import_count: usize,
    pub exports: Vec<ExportEntry>,
    pub imports: Vec<ImportEntry>,
}

/// Loaded PE binary with pre-indexed sections, `.pdata`, exports, and IAT map.
pub struct PeBinary {
    pub path: PathBuf,
    pub data: Vec<u8>,
    pub is_64: bool,
    pub machine: u16,
    pub image_base: u64,
    pub size_of_image: u32,
    pub entry_rva: u32,
    pub timestamp: u32,
    pub pdb: Option<PdbInfo>,
    pub sections: Vec<SectionInfo>,
    pub exports: Vec<ExportEntry>,
    pub imports: Vec<ImportEntry>,
    pub iat_by_rva: BTreeMap<u32, String>,
    pub pdata: Vec<RuntimeFunction>,
}

impl PeBinary {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let data = std::fs::read(&path)
            .with_context(|| format!("failed to read PE file {}", path.display()))?;
        Self::parse(path, data)
    }

    pub fn parse(path: PathBuf, data: Vec<u8>) -> Result<Self> {
        let pe = PE::parse(&data)
            .with_context(|| format!("failed to parse PE binary {}", path.display()))?;

        let is_64 = pe.is_64;
        let machine = pe.header.coff_header.machine;
        let timestamp = pe.header.coff_header.time_date_stamp;
        let image_base = pe.image_base as u64;
        let entry_rva = pe.entry as u32;
        let size_of_image = pe
            .header
            .optional_header
            .map(|o| o.windows_fields.size_of_image)
            .unwrap_or(0);

        let sections: Vec<SectionInfo> = pe
            .sections
            .iter()
            .map(|s| {
                let name = String::from_utf8_lossy(&s.name)
                    .trim_end_matches('\0')
                    .to_string();
                SectionInfo {
                    name,
                    virtual_address: s.virtual_address,
                    virtual_size: s.virtual_size,
                    raw_offset: s.pointer_to_raw_data,
                    raw_size: s.size_of_raw_data,
                    characteristics: s.characteristics,
                    flags: format_section_flags(s.characteristics),
                }
            })
            .collect();

        let pdb = pe.debug_data.as_ref().and_then(|dd| {
            dd.codeview_pdb70_debug_info.as_ref().map(|cv| {
                let path_str = String::from_utf8_lossy(cv.filename)
                    .trim_end_matches('\0')
                    .to_string();
                PdbInfo {
                    guid: format_pdb_guid(&cv.signature),
                    age: cv.age,
                    path: path_str,
                }
            })
        });

        let mut exports: Vec<ExportEntry> = pe
            .exports
            .iter()
            .filter_map(|e| {
                let name = e.name.map(str::to_string).unwrap_or_default();
                if name.is_empty() && e.rva == 0 {
                    return None;
                }
                Some(ExportEntry {
                    rva: e.rva as u32,
                    name,
                    reexport: e.reexport.as_ref().map(|r| format!("{r:?}")),
                })
            })
            .collect();
        exports.sort_by_key(|e| e.rva);

        let mut imports = Vec::with_capacity(pe.imports.len());
        let mut iat_by_rva = BTreeMap::new();
        for imp in &pe.imports {
            let iat_rva = imp.rva as u32;
            let name = imp.name.to_string();
            let dll = imp.dll.to_string();
            iat_by_rva.insert(iat_rva, format!("{dll}!{name}"));
            imports.push(ImportEntry {
                dll,
                name,
                iat_rva,
                ordinal: imp.ordinal,
            });
        }

        let pdata = parse_pdata(&pe, &data, &sections);

        Ok(Self {
            path,
            data,
            is_64,
            machine,
            image_base,
            size_of_image,
            entry_rva,
            timestamp,
            pdb,
            sections,
            exports,
            imports,
            iat_by_rva,
            pdata,
        })
    }

    pub fn summary(&self, include_tables: bool) -> PeSummary {
        PeSummary {
            path: self.path.display().to_string(),
            is_64: self.is_64,
            machine: machine_name(self.machine).to_string(),
            image_base: self.image_base,
            size_of_image: self.size_of_image,
            entry_rva: self.entry_rva,
            timestamp: self.timestamp,
            pdb: self.pdb.clone(),
            pdata_count: self.pdata.len(),
            sections: self.sections.clone(),
            export_count: self.exports.len(),
            import_count: self.imports.len(),
            exports: if include_tables {
                self.exports.clone()
            } else {
                Vec::new()
            },
            imports: if include_tables {
                self.imports.clone()
            } else {
                Vec::new()
            },
        }
    }

    /// Normalize a user-provided address (either RVA or image-base VA) to an RVA.
    pub fn normalize_to_rva(&self, addr: u64) -> Result<u32> {
        if addr >= self.image_base && addr < self.image_base.saturating_add(self.size_of_image as u64) {
            return Ok((addr - self.image_base) as u32);
        }
        if addr <= u32::MAX as u64 {
            return Ok(addr as u32);
        }
        bail!(
            "address 0x{addr:x} is outside image range 0x{:x}..0x{:x} and larger than 32-bit RVA",
            self.image_base,
            self.image_base.saturating_add(self.size_of_image as u64)
        );
    }

    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        for sec in &self.sections {
            let span = sec.virtual_size.max(sec.raw_size);
            if rva >= sec.virtual_address && rva < sec.virtual_address.saturating_add(span) {
                let rel = rva - sec.virtual_address;
                if rel < sec.raw_size {
                    let off = (sec.raw_offset as usize).checked_add(rel as usize)?;
                    if off < self.data.len() {
                        return Some(off);
                    }
                }
            }
        }
        None
    }

    pub fn offset_to_rva(&self, off: usize) -> Option<(u32, &SectionInfo)> {
        for sec in &self.sections {
            let start = sec.raw_offset as usize;
            let end = start.saturating_add(sec.raw_size as usize);
            if off >= start && off < end {
                let rva = sec.virtual_address.saturating_add((off - start) as u32);
                return Some((rva, sec));
            }
        }
        None
    }

    pub fn section_for_rva(&self, rva: u32) -> Option<&SectionInfo> {
        self.sections.iter().find(|sec| {
            let span = sec.virtual_size.max(sec.raw_size);
            rva >= sec.virtual_address && rva < sec.virtual_address.saturating_add(span)
        })
    }

    pub fn slice_at_rva(&self, rva: u32, max_len: usize) -> Option<&[u8]> {
        let off = self.rva_to_offset(rva)?;
        let sec = self.section_for_rva(rva)?;
        let sec_end = (sec.raw_offset as usize)
            .saturating_add(sec.raw_size as usize)
            .min(self.data.len());
        if off >= sec_end {
            return None;
        }
        let end = off.saturating_add(max_len).min(sec_end);
        Some(&self.data[off..end])
    }

    /// Look up the `.pdata` `RUNTIME_FUNCTION` containing `rva` via binary search.
    pub fn find_pdata(&self, rva: u32) -> Option<RuntimeFunction> {
        let idx = self.pdata.partition_point(|f| f.begin_rva <= rva);
        if idx == 0 {
            return None;
        }
        let f = self.pdata[idx - 1];
        if rva >= f.begin_rva && rva < f.end_rva {
            Some(f)
        } else {
            None
        }
    }

    /// Resolve nearest PE export `<= rva` within `max_delta` bytes.
    pub fn find_export(&self, rva: u32, max_delta: u32) -> Option<(&ExportEntry, u32)> {
        let idx = self.exports.partition_point(|e| e.rva <= rva);
        if idx == 0 {
            return None;
        }
        let e = &self.exports[idx - 1];
        if e.reexport.is_some() || e.name.is_empty() {
            return None;
        }
        let delta = rva - e.rva;
        if delta <= max_delta {
            Some((e, delta))
        } else {
            None
        }
    }

    /// Heuristically read a printable ASCII/UTF-8 or UTF-16LE string literal at `rva`
    /// (typically pointed to by a RIP-relative `lea`/`mov` into `.rdata`).
    pub fn read_string_at_rva(&self, rva: u32, max_chars: usize) -> Option<String> {
        let sec = self.section_for_rva(rva)?;
        // Avoid misinterpreting executable code as strings.
        if (sec.characteristics & 0x2000_0000) != 0 {
            return None;
        }
        let bytes = self.slice_at_rva(rva, max_chars.saturating_mul(2).max(16))?;
        if bytes.len() < 4 {
            return None;
        }

        // Try UTF-8 / ASCII C-string first.
        if let Some(nul) = bytes.iter().position(|&b| b == 0) {
            if nul >= 4 {
                let slice = &bytes[..nul];
                if slice.iter().all(|&b| is_printable_ascii(b)) {
                    let s = std::str::from_utf8(slice).ok()?;
                    return Some(format!("\"{}\"", escape_preview(s, max_chars)));
                }
            }
        }

        // Try UTF-16LE wide string (common in Win32 binaries).
        let mut units = Vec::new();
        for chunk in bytes.chunks_exact(2) {
            let u = u16::from_le_bytes([chunk[0], chunk[1]]);
            if u == 0 {
                break;
            }
            if u < 0x20 && u != b'\t' as u16 && u != b'\n' as u16 && u != b'\r' as u16 {
                units.clear();
                break;
            }
            if u > 0x7E {
                units.clear();
                break;
            }
            units.push(u);
            if units.len() >= max_chars {
                break;
            }
        }
        if units.len() >= 4 {
            if let Ok(s) = String::from_utf16(&units) {
                return Some(format!("L\"{}\"", escape_preview(&s, max_chars)));
            }
        }
        None
    }

    /// Resolve the best PDB path on disk: explicit override -> adjacent `<stem>.pdb` -> CodeView embedded path.
    pub fn discover_pdb_path(&self, explicit: Option<&Path>) -> Option<PathBuf> {
        if let Some(p) = explicit {
            return Some(p.to_path_buf());
        }
        let adjacent = self.path.with_extension("pdb");
        if adjacent.is_file() {
            return Some(adjacent);
        }
        if let Some(pdb) = &self.pdb {
            let cv = PathBuf::from(&pdb.path);
            if cv.is_file() {
                return Some(cv);
            }
            if let Some(name) = cv.file_name() {
                if let Some(parent) = self.path.parent() {
                    let sibling = parent.join(name);
                    if sibling.is_file() {
                        return Some(sibling);
                    }
                }
            }
        }
        None
    }
}

fn is_printable_ascii(b: u8) -> bool {
    (0x20..=0x7E).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r')
}

fn escape_preview(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i >= max_chars {
            out.push_str("...");
            break;
        }
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out
}

fn parse_pdata(pe: &PE<'_>, data: &[u8], sections: &[SectionInfo]) -> Vec<RuntimeFunction> {
    let mut funcs = Vec::new();
    let Some(opt) = pe.header.optional_header else {
        return funcs;
    };
    let Some(exc_dir) = opt.data_directories.get_exception_table() else {
        return funcs;
    };
    if exc_dir.virtual_address == 0 || exc_dir.size == 0 {
        return funcs;
    }
    let Some(off) = rva_to_off_in(sections, data.len(), exc_dir.virtual_address) else {
        return funcs;
    };
    let max_bytes = (exc_dir.size as usize).min(data.len().saturating_sub(off));
    let slice = &data[off..off + max_bytes];
    for chunk in slice.chunks_exact(12) {
        let begin_rva = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let end_rva = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        let unwind_rva = u32::from_le_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]);
        if begin_rva == 0 && end_rva == 0 {
            continue;
        }
        if end_rva > begin_rva {
            funcs.push(RuntimeFunction {
                begin_rva,
                end_rva,
                unwind_rva,
            });
        }
    }
    funcs.sort_by_key(|f| f.begin_rva);
    funcs
}

fn rva_to_off_in(sections: &[SectionInfo], data_len: usize, rva: u32) -> Option<usize> {
    for sec in sections {
        let span = sec.virtual_size.max(sec.raw_size);
        if rva >= sec.virtual_address && rva < sec.virtual_address.saturating_add(span) {
            let rel = rva - sec.virtual_address;
            if rel < sec.raw_size {
                let off = (sec.raw_offset as usize).checked_add(rel as usize)?;
                if off < data_len {
                    return Some(off);
                }
            }
        }
    }
    None
}

fn format_section_flags(c: u32) -> String {
    let mut s = String::with_capacity(4);
    s.push(if c & 0x4000_0000 != 0 { 'R' } else { '-' });
    s.push(if c & 0x8000_0000 != 0 { 'W' } else { '-' });
    s.push(if c & 0x2000_0000 != 0 { 'X' } else { '-' });
    s
}

fn format_pdb_guid(sig: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([sig[0], sig[1], sig[2], sig[3]]);
    let d2 = u16::from_le_bytes([sig[4], sig[5]]);
    let d3 = u16::from_le_bytes([sig[6], sig[7]]);
    format!(
        "{d1:08X}{d2:04X}{d3:04X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        sig[8], sig[9], sig[10], sig[11], sig[12], sig[13], sig[14], sig[15]
    )
}

fn machine_name(machine: u16) -> &'static str {
    match machine {
        0x8664 => "AMD64",
        0x014c => "I386",
        0xAA64 => "ARM64",
        0x01c4 => "ARMNT",
        _ => "UNKNOWN",
    }
}
