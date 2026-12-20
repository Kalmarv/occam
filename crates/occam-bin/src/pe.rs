//! PE parsing, sections, exports, imports, IAT lookup, CodeView PDB GUID, and `.pdata` unwinding bounds.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use goblin::pe::PE;
use goblin::pe::options::{ParseMode, ParseOptions};
use serde::{Deserialize, Serialize};

/// How section data is laid out in the file being analyzed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Layout {
    /// Normal on-disk PE: sections live at `PointerToRawData`.
    File,
    /// Memory-dumped image (`.pe.bin`, `_dump.exe`): file offset == RVA.
    Virtual,
}

impl Layout {
    pub fn as_str(self) -> &'static str {
        match self {
            Layout::File => "file",
            Layout::Virtual => "virtual",
        }
    }

    /// `auto` -> `None`.
    pub fn parse(s: &str) -> Result<Option<Self>> {
        Ok(match s {
            "auto" => None,
            "file" | "disk" => Some(Layout::File),
            "virtual" | "memory" | "dump" => Some(Layout::Virtual),
            other => bail!("unknown layout '{other}' (expected auto|file|virtual)"),
        })
    }
}

/// Options for loading clean PEs as well as memory-dumped or rebased images.
#[derive(Clone, Debug, Default)]
pub struct LoadOptions {
    /// Force a layout instead of auto-detecting it.
    pub layout: Option<Layout>,
    /// Runtime base used to interpret absolute pointers (e.g. the base a dump was taken at).
    pub image_base: Option<u64>,
    /// Detect the runtime base from absolute pointers when the header base does not fit
    /// (always on for virtual-layout images).
    pub rebased: bool,
}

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

/// One non-empty entry of the optional header's data directory table.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DataDirectoryInfo {
    /// `IMAGE_DIRECTORY_ENTRY_*` index.
    pub index: u8,
    /// `IMAGE_DIRECTORY_ENTRY_*` name without the prefix (`TLS`, `LOAD_CONFIG`, ...).
    pub name: String,
    /// An RVA, except for `SECURITY`, whose value is a file offset.
    pub rva: u32,
    pub size: u32,
    /// The section holding `rva` (none for `SECURITY` or an address outside every section).
    pub section: Option<String>,
}

/// `IMAGE_DIRECTORY_ENTRY_*` names by index.
const DATA_DIRECTORY_NAMES: [&str; 16] = [
    "EXPORT",
    "IMPORT",
    "RESOURCE",
    "EXCEPTION",
    "SECURITY",
    "BASERELOC",
    "DEBUG",
    "ARCHITECTURE",
    "GLOBALPTR",
    "TLS",
    "LOAD_CONFIG",
    "BOUND_IMPORT",
    "IAT",
    "DELAY_IMPORT",
    "COM_DESCRIPTOR",
    "RESERVED",
];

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
    pub data_directories: Vec<DataDirectoryInfo>,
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
    /// Base for VA<->RVA conversion: the header base unless overridden or detected as rebased.
    pub image_base: u64,
    /// `ImageBase` from the optional header.
    pub header_image_base: u64,
    pub layout: Layout,
    pub size_of_image: u32,
    pub entry_rva: u32,
    pub timestamp: u32,
    pub pdb: Option<PdbInfo>,
    pub sections: Vec<SectionInfo>,
    pub data_directories: Vec<DataDirectoryInfo>,
    pub exports: Vec<ExportEntry>,
    pub imports: Vec<ImportEntry>,
    pub iat_by_rva: BTreeMap<u32, String>,
    pub pdata: Vec<RuntimeFunction>,
    /// VA of the Windows x64 guard dispatch pointer in the load configuration.
    pub dispatch_slot: Option<u64>,
}

impl PeBinary {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        Self::load_with(path, &LoadOptions::default())
    }

    pub fn load_with(path: impl AsRef<Path>, opts: &LoadOptions) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let data = std::fs::read(&path)
            .with_context(|| format!("failed to read PE file {}", path.display()))?;
        Self::parse_with(path, data, opts)
    }

    pub fn parse(path: PathBuf, data: Vec<u8>) -> Result<Self> {
        Self::parse_with(path, data, &LoadOptions::default())
    }

    pub fn parse_with(path: PathBuf, data: Vec<u8>, opts: &LoadOptions) -> Result<Self> {
        let layout = opts.layout.unwrap_or_else(|| detect_layout(&data));
        let mut po = ParseOptions::default();
        po.resolve_rva = layout == Layout::File;
        po.parse_attribute_certificates = layout == Layout::File;
        po.parse_mode = ParseMode::Permissive;
        let pe = PE::parse_with_opts(&data, &po)
            .with_context(|| format!("failed to parse PE binary {}", path.display()))?;

        let is_64 = pe.is_64;
        let machine = pe.header.coff_header.machine;
        let timestamp = pe.header.coff_header.time_date_stamp;
        let image_base = pe.image_base;
        let entry_rva = pe.entry;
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
                let (raw_offset, raw_size) = match layout {
                    Layout::File => (s.pointer_to_raw_data, s.size_of_raw_data),
                    Layout::Virtual => {
                        let span = s.virtual_size.max(s.size_of_raw_data) as u64;
                        let avail = (data.len() as u64).saturating_sub(s.virtual_address as u64);
                        (s.virtual_address, span.min(avail) as u32)
                    }
                };
                SectionInfo {
                    name,
                    virtual_address: s.virtual_address,
                    virtual_size: s.virtual_size,
                    raw_offset,
                    raw_size,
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
            let iat_rva = imp.offset as u32;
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

        let data_directories: Vec<DataDirectoryInfo> = pe
            .header
            .optional_header
            .map(|o| o.data_directories.data_directories)
            .into_iter()
            .flatten()
            .enumerate()
            .filter_map(|(i, d)| {
                let (_, d) = d?;
                if d.virtual_address == 0 && d.size == 0 {
                    return None;
                }
                let section = (i != 4)
                    .then(|| {
                        sections.iter().find(|s| {
                            d.virtual_address >= s.virtual_address
                                && d.virtual_address - s.virtual_address
                                    < s.virtual_size.max(s.raw_size)
                        })
                    })
                    .flatten()
                    .map(|s| s.name.clone());
                Some(DataDirectoryInfo {
                    index: i as u8,
                    name: DATA_DIRECTORY_NAMES[i].to_string(),
                    rva: d.virtual_address,
                    size: d.size,
                    section,
                })
            })
            .collect();

        let pdata = parse_pdata(&pe, &data, &sections);

        let mut bin = Self {
            path,
            data,
            is_64,
            machine,
            image_base: opts.image_base.unwrap_or(image_base),
            header_image_base: image_base,
            layout,
            size_of_image,
            entry_rva,
            timestamp,
            pdb,
            sections,
            data_directories,
            exports,
            imports,
            iat_by_rva,
            pdata,
            dispatch_slot: None,
        };
        if opts.image_base.is_none()
            && (opts.rebased || layout == Layout::Virtual)
            && let Some(base) = bin.detect_runtime_base()
        {
            bin.image_base = base;
        }
        if bin.machine == 0x8664
            && let Some(d) = bin
                .data_directories
                .iter()
                .find(|d| d.index == 10 && d.size >= 0x80)
            && bin.read_u32(d.rva).is_some_and(|n| n >= 0x80)
            && let Some(slot) = d.rva.checked_add(0x78).and_then(|at| bin.read_u64(at))
            && let Some(rva) = bin.ptr_to_rva(slot)
            && rva != 0
        {
            bin.dispatch_slot = Some(bin.va(rva));
        }
        Ok(bin)
    }

    /// A transfer via GuardCFDispatchFunctionPointer, directly or through a linker's jump thunk.
    pub fn is_dispatch(&self, ins: &iced_x86::Instruction) -> bool {
        use iced_x86::{FlowControl, OpKind};
        let Some(slot) = self.dispatch_slot else {
            return false;
        };
        match ins.flow_control() {
            FlowControl::IndirectCall | FlowControl::IndirectBranch => {
                ins.is_ip_rel_memory_operand() && ins.ip_rel_memory_address() == slot
            }
            FlowControl::Call | FlowControl::UnconditionalBranch
                if ins.op0_kind() == OpKind::NearBranch64 =>
            {
                let dest = ins.near_branch_target();
                let Some(bytes) = self.ptr_to_rva(dest).and_then(|r| self.slice_at_rva(r, 6))
                else {
                    return false;
                };
                if let [0xff, 0x25, a, b, c, d] = *bytes {
                    dest.wrapping_add(6)
                        .wrapping_add_signed(i32::from_le_bytes([a, b, c, d]) as i64)
                        == slot
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    pub fn is_exec(sec: &SectionInfo) -> bool {
        sec.characteristics & 0x2000_0000 != 0
    }

    /// Initialized, readable, non-executable sections (`.rdata`, `.data`, ...).
    pub fn is_data(sec: &SectionInfo) -> bool {
        sec.characteristics & 0x2000_0000 == 0 && sec.characteristics & 0x4000_0000 != 0
    }

    pub fn is_exec_rva(&self, rva: u32) -> bool {
        self.section_for_rva(rva).is_some_and(Self::is_exec)
    }

    /// Bytes of a section as present in this file (may be shorter than its virtual size).
    pub fn section_bytes(&self, sec: &SectionInfo) -> &[u8] {
        let start = (sec.raw_offset as usize).min(self.data.len());
        let end = start
            .saturating_add(sec.raw_size as usize)
            .min(self.data.len());
        &self.data[start..end]
    }

    pub fn read_u32(&self, rva: u32) -> Option<u32> {
        let b = self.slice_at_rva(rva, 4)?;
        Some(u32::from_le_bytes(b.try_into().ok()?))
    }

    pub fn read_u64(&self, rva: u32) -> Option<u64> {
        let b = self.slice_at_rva(rva, 8)?;
        Some(u64::from_le_bytes(b.try_into().ok()?))
    }

    /// NUL-terminated byte string at `rva` (without the NUL), up to `max` bytes.
    pub fn read_cstr(&self, rva: u32, max: usize) -> Option<&[u8]> {
        let b = self.slice_at_rva(rva, max)?;
        let n = b.iter().position(|&c| c == 0)?;
        Some(&b[..n])
    }

    /// Absolute VA of an RVA under the effective base.
    pub fn va(&self, rva: u32) -> u64 {
        self.image_base + rva as u64
    }

    /// RVA of an absolute pointer if it lands inside the image under the effective base.
    pub fn ptr_to_rva(&self, ptr: u64) -> Option<u32> {
        let rel = ptr.checked_sub(self.image_base)?;
        (rel < self.size_of_image as u64).then_some(rel as u32)
    }

    /// Guess the runtime base of a rebased dump: vote over aligned qwords in data sections that
    /// would point at a `.pdata` function start, and keep the header base unless another base
    /// clearly wins.
    pub fn detect_runtime_base(&self) -> Option<u64> {
        if self.pdata.is_empty() || !self.is_64 {
            return None;
        }
        let mut by_low: std::collections::HashMap<u16, Vec<u32>> = std::collections::HashMap::new();
        for f in &self.pdata {
            by_low
                .entry(f.begin_rva as u16)
                .or_default()
                .push(f.begin_rva);
        }
        let mut votes: std::collections::HashMap<u64, u32> = std::collections::HashMap::new();
        // Each distinct pointer votes once: a data address referenced many times (a shared
        // panic location, an empty string) must not outvote the function pointers.
        let mut distinct: std::collections::HashSet<u64> = std::collections::HashSet::new();
        let mut considered = 0usize;
        'outer: for sec in self.sections.iter().filter(|s| Self::is_data(s)) {
            for chunk in self.section_bytes(sec).as_chunks::<8>().0.iter() {
                let v = u64::from_le_bytes(*chunk);
                if v < 0x10000 || v >> 48 != 0 {
                    continue;
                }
                let Some(cands) = by_low.get(&(v as u16)) else {
                    continue;
                };
                if cands.len() > 4 || !distinct.insert(v) {
                    continue;
                }
                for &rva in cands {
                    let base = v.wrapping_sub(rva as u64);
                    if base & 0xffff == 0 && base != 0 {
                        *votes.entry(base).or_default() += 1;
                    }
                }
                considered += 1;
                if considered > 500_000 {
                    break 'outer;
                }
            }
        }
        let header_votes = votes.get(&self.header_image_base).copied().unwrap_or(0);
        let (best, n) = votes.into_iter().max_by_key(|&(b, n)| (n, b))?;
        (best != self.header_image_base && n >= 16 && n > header_votes * 2).then_some(best)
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
            data_directories: self.data_directories.clone(),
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
        if addr >= self.image_base
            && addr < self.image_base.saturating_add(self.size_of_image as u64)
        {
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

    /// Why `rva` has no bytes in this image (`None` when it has): outside every section, or in
    /// a section's zero-initialized tail (`.bss`-like) that only exists once loaded.
    pub fn unbacked_reason(&self, rva: u32) -> Option<String> {
        if self.slice_at_rva(rva, 1).is_some() {
            return None;
        }
        Some(match self.section_for_rva(rva) {
            Some(s) => format!(
                "0x{rva:x} is zero-initialized memory in {} (file bytes cover 0x{:x}..0x{:x} of 0x{:x}..0x{:x}): \
                 it has no bytes in the file and its values exist only at runtime; read a memory dump instead",
                s.name,
                s.virtual_address,
                s.virtual_address + s.raw_size,
                s.virtual_address,
                s.virtual_address + s.virtual_size.max(s.raw_size)
            ),
            None => format!("0x{rva:x} is outside every section of the image"),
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

    /// The root function of a chained `.pdata` entry (UNW_FLAG_CHAININFO), `None` for a primary.
    pub fn chain_parent(&self, unwind: u32) -> Option<u32> {
        let mut u = unwind;
        let mut parent = None;
        for _ in 0..8 {
            let hdr = self.slice_at_rva(u, 4)?;
            if hdr[0] >> 3 & 0x4 == 0 {
                return parent;
            }
            let codes = hdr[2] as u32;
            let at = u + 4 + ((codes + 1) & !1) * 2;
            let begin = self.read_u32(at)?;
            u = self.read_u32(at + 8)?;
            parent = Some(begin);
        }
        parent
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
        if let Some(nul) = bytes.iter().position(|&b| b == 0)
            && nul >= 4
        {
            let slice = &bytes[..nul];
            if slice.iter().all(|&b| is_printable_ascii(b)) {
                let s = std::str::from_utf8(slice).ok()?;
                return Some(format!("\"{}\"", escape_preview(s, max_chars)));
            }
        }

        // Try UTF-16LE wide string (common in Win32 binaries).
        let mut units = Vec::new();
        for chunk in bytes.as_chunks::<2>().0.iter() {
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
        if units.len() >= 4
            && let Ok(s) = String::from_utf16(&units)
        {
            return Some(format!("L\"{}\"", escape_preview(&s, max_chars)));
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
            if let Some(name) = cv.file_name()
                && let Some(parent) = self.path.parent()
            {
                let sibling = parent.join(name);
                if sibling.is_file() {
                    return Some(sibling);
                }
            }
        }
        None
    }
}

/// Pick file vs virtual layout: raw section data past EOF means a memory image; otherwise
/// compare how sane the `.pdata` table looks under each interpretation.
fn detect_layout(data: &[u8]) -> Layout {
    let mut po = ParseOptions::default();
    po.resolve_rva = false;
    po.parse_attribute_certificates = false;
    po.parse_imports = false;
    po.parse_mode = ParseMode::Permissive;
    let Ok(pe) = PE::parse_with_opts(data, &po) else {
        return Layout::File;
    };
    let Some(opt) = pe.header.optional_header else {
        return Layout::File;
    };
    let size_of_image = opt.windows_fields.size_of_image;
    let len = data.len() as u64;
    let file_fits = pe
        .sections
        .iter()
        .all(|s| s.pointer_to_raw_data as u64 + s.size_of_raw_data as u64 <= len);
    let virt_fits = pe.sections.iter().all(|s| (s.virtual_address as u64) < len);
    if !file_fits && virt_fits {
        return Layout::Virtual;
    }
    if !virt_fits {
        return Layout::File;
    }
    let Some(exc) = opt.data_directories.get_exception_table().copied() else {
        return Layout::File;
    };
    let score = |off: Option<usize>| -> usize {
        let Some(off) = off else { return 0 };
        let end = off
            .saturating_add((exc.size as usize).min(12 * 256))
            .min(data.len());
        if off >= end {
            return 0;
        }
        data[off..end]
            .as_chunks::<12>()
            .0
            .iter()
            .filter(|c| {
                let b = u32::from_le_bytes(c[0..4].try_into().unwrap());
                let e = u32::from_le_bytes(c[4..8].try_into().unwrap());
                let u = u32::from_le_bytes(c[8..12].try_into().unwrap());
                b != 0 && b < e && e <= size_of_image && u < size_of_image && e - b < 0x100_0000
            })
            .count()
    };
    let file_off = pe.sections.iter().find_map(|s| {
        let span = s.virtual_size.max(s.size_of_raw_data);
        (exc.virtual_address >= s.virtual_address && exc.virtual_address < s.virtual_address + span)
            .then(|| (s.pointer_to_raw_data + (exc.virtual_address - s.virtual_address)) as usize)
    });
    if score(Some(exc.virtual_address as usize)) > score(file_off) {
        Layout::Virtual
    } else {
        Layout::File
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
    for chunk in slice.as_chunks::<12>().0.iter() {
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
