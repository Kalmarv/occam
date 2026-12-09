//! Pure-Rust PE/PDB binary analysis (`occam-bin`).
//!
//! - [`pe`]: PE header, sections, exports, imports, IAT map, CodeView PDB GUID/path, `.pdata` `RUNTIME_FUNCTION` table, and string readers.
//! - [`sym`]: PDB symbol + `file:line` resolver (with `rustc-demangle` and PE export fallback).
//! - [`disasm`]: `.pdata`-bounded x64/x86 disassembly via `iced-x86` with string, symbol, and IAT import annotations.
//! - [`scan`]: Fast wildcard AOB byte-pattern scanner with section and function/symbol attribution.

pub mod disasm;
pub mod pe;
pub mod scan;
pub mod sym;

pub use disasm::{DisasmInstruction, DisasmOptions, DisasmResult, disassemble};
pub use pe::{ExportEntry, ImportEntry, PdbInfo, PeBinary, PeSummary, RuntimeFunction, SectionInfo};
pub use scan::{AobPattern, ScanHit, scan_aob};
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
