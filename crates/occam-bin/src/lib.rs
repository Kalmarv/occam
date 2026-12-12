//! Pure-Rust PE/PDB binary analysis (`occam-bin`).
//!
//! - [`pe`]: PE header, sections, exports, imports, IAT map, CodeView PDB GUID/path, `.pdata` `RUNTIME_FUNCTION` table, string readers, and memory-dump (virtual layout) / rebased loading.
//! - [`sym`]: PDB symbol + `file:line` resolver (with `rustc-demangle` and PE export fallback).
//! - [`db`] / [`index`]: persistent SHA-256-keyed SQLite index (functions, thunks, xrefs, strings, immediates, imports/exports, PDB symbols, RTTI/vtables) plus the user overlay.
//! - [`query`], [`struct_access`], [`layout`], [`data`], [`overlay`]: budget-bounded queries, struct-layout recovery (per function and merged across every function reaching an object), typed data reads, annotations and user structs.
//! - [`rtti`] / [`msvc`]: MSVC x64 RTTI scanning and type-name demangling.
//! - [`disasm`]: function-bounded x64/x86 disassembly via `iced-x86` annotated from the index.
//! - [`scan`]: Fast wildcard AOB byte-pattern scanner with section and function/symbol attribution.

pub mod data;
pub mod db;
pub mod disasm;
pub mod index;
pub mod layout;
pub mod msvc;
pub mod overlay;
pub mod pe;
pub mod query;
pub mod rtti;
pub mod scan;
pub mod struct_access;
pub mod sym;

pub use data::{DataField, DataRecord, Schema};
pub use db::{BinDb, BinaryMeta, IndexInfo, OpenOptions};
pub use disasm::{DisasmInstruction, DisasmOptions, DisasmResult, disassemble};
pub use index::IndexStats;
pub use layout::{LayoutOptions, LayoutRoot, StructLayout};
pub use overlay::{Annotation, StructField, UserStruct, parse_field_spec};
pub use pe::{ExportEntry, ImportEntry, Layout, LoadOptions, PdbInfo, PeBinary, PeSummary, RuntimeFunction, SectionInfo};
pub use query::{Direction, FuncRow, Graph, GraphEdge, GraphNode, RttiClass, StringHit, UserSymbol, XrefHit};
pub use scan::{AobPattern, ScanHit, scan_aob};
pub use struct_access::{Escape, StructAccess, StructAccessOptions};
pub use sym::{ResolvedSymbol, SymbolEntry, SymbolIndex, SymbolSource, demangle_name};

/// Parse a hex (`0x...`) or decimal `u64` address/RVA string.
pub fn parse_hex_or_dec_u64(input: &str) -> anyhow::Result<u64> {
    let s = input.trim().replace('_', "");
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
            .map_err(|e| anyhow::anyhow!("invalid hex integer '{input}': {e}"))
    } else if s.chars().any(|c| matches!(c, 'a'..='f' | 'A'..='F')) {
        u64::from_str_radix(&s, 16)
            .map_err(|e| anyhow::anyhow!("invalid hex integer '{input}': {e}"))
    } else {
        s.parse::<u64>()
            .map_err(|e| anyhow::anyhow!("invalid integer '{input}': {e}"))
    }
}
