//! Pure-Rust PE/PDB binary analysis (`occam-bin`).
//!
//! - [`pe`]: PE header, sections, exports, imports, IAT map, CodeView PDB GUID/path, `.pdata` `RUNTIME_FUNCTION` table, string readers, and memory-dump (virtual layout) / rebased loading.
//! - [`sym`]: PDB symbol + `file:line` resolver (with `rustc-demangle` and PE export fallback).
//! - [`db`] / [`index`]: persistent SHA-256-keyed SQLite index (functions, thunks, xrefs, strings, immediates, imports/exports, PDB symbols, RTTI/vtables) plus the user overlay.
//! - [`query`], [`struct_access`], [`layout`], [`data`], [`overlay`]: budget-bounded queries, struct-layout recovery (per function and merged across every function reaching an object), typed data reads, annotations and user structs.
//! - [`rtti`] / [`msvc`]: MSVC x64 RTTI scanning and type-name demangling.
//! - [`disasm`]: function-bounded x64/x86 disassembly via `iced-x86` annotated from the index.
//! - [`scan`]: Fast wildcard AOB byte-pattern scanner with section and function/symbol attribution.
//! - [`deps`]: the TLS/import/indirect/global/allocator footprint of a call closure.
//! - [`impact`]: the globals only a set of functions writes, and how the rest reads them.
//! - [`getters`] / [`flow`]: thin accessors of a global, and where its value goes a few hops out.
//! - [`call_args`]: the Win64 arguments of each call a function makes, in program order.
//! - [`hash`]: standard string hashes of names, found as code immediates, data bytes and table columns.
//! - [`completeness`]: the indirect edges a set of functions leaves the direct call graph by.
//! - [`split`]: which direct callees bring in given imports, and the one call that cuts them.
//! - [`switch`]: switch jump tables; [`vtables`]: vtable slots, installs and indirect call sites.
//! - [`analyze`]: the whole-binary structural pass (accessors, callback registrations, locks and
//!   atomics, subsystem clusters, cross-subsystem couplings) stored in `an_*` tables, queried by
//!   [`structure`] (`clusters`, `couplings`) and [`seams`] (cut points towards given imports).

pub mod analyze;
pub mod arity;
pub mod call_args;
mod cfg;
pub mod completeness;
pub mod data;
pub mod db;
pub mod deps;
pub mod disasm;
pub mod field_scan;
pub mod flow;
mod func_scan;
pub mod getters;
pub mod globals;
mod graphs;
pub mod hash;
pub mod impact;
pub mod index;
pub mod layout;
mod louvain;
pub mod msvc;
pub mod overlay;
pub mod pe;
mod pointers;
pub mod query;
pub mod receivers;
pub mod rtti;
pub mod scan;
pub mod seams;
pub mod sources;
pub mod split;
pub mod struct_access;
pub mod structure;
pub mod switch;
pub mod sym;
pub mod vtables;

/// A walk cap (`max_functions`, `max_nodes`) as a bound: 0 means unlimited.
pub(crate) fn walk_cap(n: usize) -> usize {
    if n == 0 { usize::MAX } else { n }
}

pub use analyze::{AnalyzeOptions, AnalyzeReport};
pub use arity::{ArgCount, ArgCounter};
pub use call_args::{ArgSource, CallArg, CallArgsOptions, CallArgsReport, CallSite, Callee};
pub use completeness::{Completeness, IndirectSite, IndirectSites};
pub use data::{
    ByteSource, DataField, DataRecord, RawFile, ReadOptions, Schema, looks_like_pe, parse_schema,
    read_records, scan_records,
};
pub use db::{BinDb, BinaryMeta, IndexInfo, OpenOptions, TableDoc, schema_tables};
pub use deps::{DepsOptions, DepsReport};
pub use disasm::{
    DisasmInstruction, DisasmOptions, DisasmResult, StopReason, UNBOUNDED_CAP, disassemble,
    disassemble_around,
};
pub use field_scan::{AccessFilter, FieldScanOptions, FieldScanReport};
pub use flow::{FlowNode, FlowOptions, FlowReport, FlowSite};
pub use getters::{Getter, GetterCaller};
pub use hash::{Fold, HashAlgo, HashOptions, HashReport, HashTable};
pub use impact::{
    ImpactOptions, ImpactReport, ImpactSkipped, NearestBase, ReadsReport, ReadsWrite,
};
pub use index::IndexStats;
pub use layout::{LayoutOptions, LayoutRoot, StructLayout};
pub use overlay::{Annotation, StructField, UserStruct, parse_field_spec};
pub use pe::{
    ExportEntry, ImportEntry, Layout, LoadOptions, PdbInfo, PeBinary, PeSummary, RuntimeFunction,
    SectionInfo,
};
pub use query::{
    ConstFunction, ConstHit, Direction, EdgeOptions, FuncRow, Graph, GraphEdge, GraphNode, Reach,
    RttiClass, RttiLookup, StringHit, UserSymbol, VtableLookup, XrefHit,
};
pub use receivers::{
    VcallFilter, VcallReceiver, VcallReceiverOut, VcallSite, VcallTarget, VcallTargetVtable,
    VcallsOptions, VcallsReport, VtableRef,
};
pub use scan::{AobPattern, ScanHit, scan_aob};
pub use seams::{SeamsOptions, SeamsReport};
pub use sources::{SourceOptions, SourceReport};
pub use split::{SplitCallee, SplitOptions, SplitReport};
pub use struct_access::{Escape, StructAccess, StructAccessOptions};
pub use structure::{ClustersOptions, ClustersReport, CouplingsOptions, CouplingsReport};
pub use sym::{ResolvedSymbol, SymbolEntry, SymbolIndex, SymbolSource, demangle_name};
pub use vtables::{IcallSite, SlotTarget, VtableInstall};

/// Parse an address or offset: hex, with or without `0x` (`0x5543660` and `5543660` are the
/// same address).
pub fn parse_address(input: &str) -> anyhow::Result<u64> {
    let s = input.trim().replace('_', "");
    let hex = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(&s);
    u64::from_str_radix(hex, 16).map_err(|e| anyhow::anyhow!("invalid hex address '{input}': {e}"))
}

/// Parse a hex (`0x...`) or decimal `u64` count or size.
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
