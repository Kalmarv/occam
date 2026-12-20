//! PDB symbol + `file:line` resolution with `rustc-demangle` and PE export fallback.

use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use pdb::{AddressMap, FallibleIterator, PDB, PdbInternalSectionOffset, Rva, SymbolData};
use serde::{Deserialize, Serialize};

use crate::pe::PeBinary;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolSource {
    PdbProcedure,
    PdbPublic,
    PeExport,
    /// No name: the `.pdata` function containing the address, named `FUN_<va>`.
    Pdata,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SymbolEntry {
    pub rva: u32,
    pub len: Option<u32>,
    pub raw_name: String,
    pub name: String,
    pub source: SymbolSource,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ResolvedSymbol {
    pub rva: u32,
    /// `name` or `name+0x<offset>`.
    pub symbol: String,
    pub symbol_rva: u32,
    pub offset: u32,
    /// Start of the `.pdata` function containing `rva` (chained chunks folded into their root).
    pub function_rva: Option<u32>,
    pub raw_name: String,
    pub name: String,
    pub source: SymbolSource,
    pub file: Option<String>,
    pub line: Option<u32>,
}

/// Demangle a Rust symbol if applicable, otherwise return the raw name unchanged.
pub fn demangle_name(raw: &str) -> String {
    if let Ok(dem) = rustc_demangle::try_demangle(raw) {
        format!("{dem:#}")
    } else {
        raw.to_string()
    }
}

/// A `.pdata` code range `[begin, end)` and the function owning it.
#[derive(Clone, Copy, Debug)]
struct CodeRange {
    begin: u32,
    end: u32,
    func: u32,
}

/// Indexed symbols for a PE + optional PDB, with lazy PDB line-table lookup.
pub struct SymbolIndex {
    pub pdb_path: Option<PathBuf>,
    entries: Vec<SymbolEntry>,
    /// `.pdata` ranges sorted by `begin`, naming addresses no symbol covers.
    ranges: Vec<CodeRange>,
    image_base: u64,
}

impl SymbolIndex {
    /// Load symbols from a PE and optional PDB (explicit or auto-discovered).
    pub fn load(pe: &PeBinary, explicit_pdb: Option<&Path>) -> Result<Self> {
        let pdb_path = pe.discover_pdb_path(explicit_pdb);
        let mut by_rva: BTreeMap<u32, SymbolEntry> = BTreeMap::new();

        // 1. Seed with PE exports (lowest precedence).
        for exp in &pe.exports {
            if exp.reexport.is_some() || exp.name.is_empty() || exp.rva == 0 {
                continue;
            }
            by_rva.entry(exp.rva).or_insert_with(|| SymbolEntry {
                rva: exp.rva,
                len: None,
                raw_name: exp.name.clone(),
                name: demangle_name(&exp.name),
                source: SymbolSource::PeExport,
            });
        }

        // 2. Load PDB public + module procedure symbols if a PDB exists.
        if let Some(ref p) = pdb_path
            && p.is_file()
        {
            load_pdb_symbols(p, &mut by_rva)
                .with_context(|| format!("failed to parse PDB {}", p.display()))?;
        }

        let entries: Vec<SymbolEntry> = by_rva.into_values().collect();
        let mut ranges: Vec<CodeRange> = pe
            .pdata
            .iter()
            .map(|rf| CodeRange {
                begin: rf.begin_rva,
                end: rf.end_rva,
                func: pe.chain_parent(rf.unwind_rva).unwrap_or(rf.begin_rva),
            })
            .collect();
        ranges.sort_by_key(|r| r.begin);
        Ok(Self {
            pdb_path,
            entries,
            ranges,
            image_base: pe.image_base,
        })
    }

    /// Load symbols directly from a standalone PDB file without a PE binary.
    pub fn load_pdb_only(pdb_path: impl AsRef<Path>) -> Result<Self> {
        let p = pdb_path.as_ref().to_path_buf();
        let mut by_rva: BTreeMap<u32, SymbolEntry> = BTreeMap::new();
        load_pdb_symbols(&p, &mut by_rva)
            .with_context(|| format!("failed to parse PDB {}", p.display()))?;
        Ok(Self {
            pdb_path: Some(p),
            entries: by_rva.into_values().collect(),
            ranges: Vec::new(),
            image_base: 0,
        })
    }

    pub fn symbol_count(&self) -> usize {
        self.entries.len()
    }

    pub fn entries(&self) -> &[SymbolEntry] {
        &self.entries
    }

    /// Symbols whose demangled or raw name contains `needle` (case-insensitive), exact names
    /// first, then `::needle` suffixes, then the rest, shortest first: the first `limit`, and
    /// how many match in all.
    pub fn find_by_name(&self, needle: &str, limit: usize) -> (Vec<SymbolEntry>, usize) {
        let q = needle.to_ascii_lowercase();
        let suffix = format!("::{q}");
        let mut exact = Vec::new();
        let mut suffix_hits = Vec::new();
        let mut partial = Vec::new();
        for e in &self.entries {
            let nl = e.name.to_ascii_lowercase();
            let rl = e.raw_name.to_ascii_lowercase();
            if nl == q || rl == q {
                exact.push(e.clone());
            } else if nl.ends_with(&suffix) || rl.ends_with(&suffix) {
                suffix_hits.push(e.clone());
            } else if nl.contains(&q) || rl.contains(&q) {
                partial.push(e.clone());
            }
        }
        suffix_hits.sort_by_key(|e| (e.name.len(), e.rva));
        partial.sort_by_key(|e| (e.name.len(), e.rva));
        exact.extend(suffix_hits);
        exact.extend(partial);
        let total = exact.len();
        exact.truncate(limit);
        (exact, total)
    }

    /// Start of the `.pdata` function containing `rva` (chained chunks folded into their root).
    pub fn function_containing(&self, rva: u32) -> Option<u32> {
        let idx = self.ranges.partition_point(|r| r.begin <= rva);
        let r = self.ranges.get(idx.checked_sub(1)?)?;
        (rva < r.end).then_some(r.func)
    }

    /// The nearest symbol `<= rva`, unless it ends before `rva` and an unnamed `.pdata`
    /// function starts between them.
    fn named_containing(&self, rva: u32, function_rva: Option<u32>) -> Option<&SymbolEntry> {
        let idx = self.entries.partition_point(|e| e.rva <= rva);
        let entry = &self.entries[idx.checked_sub(1)?];
        let offset = rva - entry.rva;
        // Respect known function length when present (with small tail allowance), or cap at 1 MiB.
        if let Some(len) = entry.len {
            if offset >= len && offset > 0x10_000 {
                return None;
            }
        } else if offset > 0x100_000 {
            return None;
        }
        let covers = entry.len.is_some_and(|len| offset < len);
        if !covers && function_rva.is_some_and(|f| entry.rva < f) {
            return None;
        }
        Some(entry)
    }

    /// Resolve `rva` to its symbol and offset, or else to the `.pdata` function containing it
    /// (`FUN_<va>`), optionally querying PDB `file:line` info.
    pub fn resolve_rva(&self, rva: u32, with_lines: bool) -> Option<ResolvedSymbol> {
        let function_rva = self.function_containing(rva);
        let (symbol_rva, raw_name, name, source) = match self.named_containing(rva, function_rva) {
            Some(e) => (e.rva, e.raw_name.clone(), e.name.clone(), e.source),
            None => {
                let f = function_rva?;
                let name = format!("FUN_{:x}", self.image_base + f as u64);
                (f, name.clone(), name, SymbolSource::Pdata)
            }
        };
        let offset = rva - symbol_rva;
        let symbol = if offset == 0 {
            name.clone()
        } else {
            format!("{name}+0x{offset:x}")
        };

        let (file, line) = if with_lines {
            self.pdb_path
                .as_deref()
                .and_then(|p| lookup_pdb_line(p, rva).ok().flatten())
                .map(|(f, l)| (Some(f), Some(l)))
                .unwrap_or((None, None))
        } else {
            (None, None)
        };

        Some(ResolvedSymbol {
            rva,
            symbol,
            symbol_rva,
            offset,
            function_rva,
            raw_name,
            name,
            source,
            file,
            line,
        })
    }

    /// Batch-resolve a slice of RVAs with a single PDB open for `file:line` lookups.
    pub fn resolve_rvas_batch(
        &self,
        rvas: &[u32],
        with_lines: bool,
    ) -> Vec<(u32, Option<ResolvedSymbol>)> {
        let line_map = if with_lines {
            self.pdb_path
                .as_deref()
                .and_then(|p| lookup_pdb_lines_batch(p, rvas).ok())
                .unwrap_or_default()
        } else {
            BTreeMap::new()
        };

        rvas.iter()
            .map(|&rva| {
                let mut resolved = self.resolve_rva(rva, false);
                if let (Some(res), Some((file, line))) = (resolved.as_mut(), line_map.get(&rva)) {
                    res.file = Some(file.clone());
                    res.line = Some(*line);
                }
                (rva, resolved)
            })
            .collect()
    }
}

fn load_pdb_symbols(pdb_path: &Path, by_rva: &mut BTreeMap<u32, SymbolEntry>) -> Result<()> {
    let file = File::open(pdb_path)?;
    let mut pdb = PDB::open(file)?;
    let address_map = pdb.address_map()?;

    // Global symbol table (publics + globals).
    let symbol_table = pdb.global_symbols()?;
    let mut syms = symbol_table.iter();
    while let Some(sym) = syms.next()? {
        match sym.parse() {
            Ok(SymbolData::Public(data)) => {
                if let Some(Rva(rva)) = data.offset.to_rva(&address_map) {
                    let raw = data.name.to_string().into_owned();
                    let entry = SymbolEntry {
                        rva,
                        len: None,
                        name: demangle_name(&raw),
                        raw_name: raw,
                        source: SymbolSource::PdbPublic,
                    };
                    // Prefer PdbProcedure over PdbPublic; overwrite PeExport.
                    match by_rva.get(&rva) {
                        Some(existing) if existing.source == SymbolSource::PdbProcedure => {}
                        _ => {
                            by_rva.insert(rva, entry);
                        }
                    }
                }
            }
            Ok(SymbolData::Procedure(data)) => {
                if let Some(Rva(rva)) = data.offset.to_rva(&address_map) {
                    let raw = data.name.to_string().into_owned();
                    by_rva.insert(
                        rva,
                        SymbolEntry {
                            rva,
                            len: Some(data.len),
                            name: demangle_name(&raw),
                            raw_name: raw,
                            source: SymbolSource::PdbProcedure,
                        },
                    );
                }
            }
            _ => {}
        }
    }

    // Module-level procedures (captures non-exported/internal Rust/C++ functions with exact lengths).
    let dbi = pdb.debug_information()?;
    let mut modules = dbi.modules()?;
    while let Some(module) = modules.next()? {
        let Some(info) = pdb.module_info(&module)? else {
            continue;
        };
        let mut msyms = info.symbols()?;
        while let Some(sym) = msyms.next()? {
            if let Ok(SymbolData::Procedure(data)) = sym.parse()
                && let Some(Rva(rva)) = data.offset.to_rva(&address_map)
            {
                let raw = data.name.to_string().into_owned();
                by_rva.insert(
                    rva,
                    SymbolEntry {
                        rva,
                        len: Some(data.len),
                        name: demangle_name(&raw),
                        raw_name: raw,
                        source: SymbolSource::PdbProcedure,
                    },
                );
            }
        }
    }

    Ok(())
}

fn lookup_pdb_line(pdb_path: &Path, rva: u32) -> Result<Option<(String, u32)>> {
    let map = lookup_pdb_lines_batch(pdb_path, &[rva])?;
    Ok(map.into_iter().next().map(|(_, v)| v))
}

fn lookup_pdb_lines_batch(pdb_path: &Path, rvas: &[u32]) -> Result<BTreeMap<u32, (String, u32)>> {
    let mut out = BTreeMap::new();
    if rvas.is_empty() {
        return Ok(out);
    }

    let file = File::open(pdb_path)?;
    let mut pdb = PDB::open(file)?;
    let address_map: AddressMap<'_> = pdb.address_map()?;
    let string_table = pdb.string_table()?;
    let dbi = pdb.debug_information()?;

    // Pre-convert target RVAs into internal section offsets for fast filtering.
    let targets: Vec<(u32, PdbInternalSectionOffset)> = rvas
        .iter()
        .filter_map(|&rva| {
            Rva(rva)
                .to_internal_offset(&address_map)
                .map(|iso| (rva, iso))
        })
        .collect();
    if targets.is_empty() {
        return Ok(out);
    }

    let mut modules = dbi.modules()?;
    while let Some(module) = modules.next()? {
        if out.len() == targets.len() {
            break;
        }
        let Some(info) = pdb.module_info(&module)? else {
            continue;
        };
        let Ok(program) = info.line_program() else {
            continue;
        };
        let mut lines = program.lines();
        while let Some(line_info) = lines.next()? {
            for &(rva, target_iso) in &targets {
                if out.contains_key(&rva) {
                    continue;
                }
                if line_info.offset.section == target_iso.section
                    && target_iso.offset >= line_info.offset.offset
                    && target_iso.offset
                        < line_info
                            .offset
                            .offset
                            .saturating_add(line_info.length.unwrap_or(1))
                    && let Ok(file_info) = program.get_file_info(line_info.file_index)
                    && let Ok(name) = file_info.name.to_raw_string(&string_table)
                {
                    out.insert(rva, (name.to_string().into_owned(), line_info.line_start));
                }
            }
        }
    }

    Ok(out)
}
