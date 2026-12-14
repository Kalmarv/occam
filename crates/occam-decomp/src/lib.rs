//! Standalone Ghidra decompiler driver (`occam-decomp`).
//!
//! - [`sla`] / [`sleigh`]: pure-Rust loader and runtime for Ghidra's compiled `.sla` processor specs,
//!   producing the same raw p-code Ghidra's Java side feeds the decompiler.
//! - [`process`]: the native `decompile.exe` stdio protocol, answering its callback queries from a [`Program`].
//! - [`packed`] / [`ids`]: Ghidra's packed binary marshaling format and its element/attribute ids.
//! - [`bin_program`]: the [`Program`] over an `occam-bin` index, and batch/subgraph decompilation.
//! - [`types`]: C types/signatures for agent-written annotations; [`ghidra`]: install discovery.
//! - [`ir`]: a function as typed bit-vector SSA over its CFG, from the same p-code, for SMT tools.

pub mod bin_program;
pub mod ghidra;
pub mod ids;
pub mod ir;
pub mod markup;
pub mod packed;
pub mod process;
pub mod program;
pub mod sla;
pub mod sleigh;
pub mod trace;
pub mod types;

pub use bin_program::{
    BinProgram, DecompileSet, DecompiledFunction, decompile_set, is_noreturn_name,
};
pub use ghidra::GhidraInstall;
pub use process::{Decompiled, Decompiler, x86_64_lifter};
pub use program::{DataSym, FuncInfo, Mapped, Program};
pub use types::{CType, Field, Prototype, StructDef, parse_signature, parse_type_decl};
