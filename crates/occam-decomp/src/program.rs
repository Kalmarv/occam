//! What the decompiler needs to know about a binary, independent of where it comes from.

use crate::types::{CType, Prototype};

/// A function the decompiler may call into or decompile.
#[derive(Clone, Debug)]
pub struct FuncInfo {
    pub entry: u64,
    /// Body size in bytes (from `.pdata` or the index); at least 1.
    pub size: u64,
    pub name: String,
    /// A locked prototype (from a user signature), if any.
    pub prototype: Option<Prototype>,
    /// Calls never return (exit, abort, throw helpers, or a `noreturn` user signature).
    pub noreturn: bool,
    /// Without a prototype: the bytes of `rax` its callers read after the call, so the
    /// decompiler keeps a return value it cannot see the source of (a call's result).
    pub returns: Option<u32>,
    /// Without a prototype: the register arguments it reads, including open prefixes.
    pub args: Option<occam_bin::ArgCount>,
    /// A stack probe (`__chkstk`): it keeps `rax` and the argument registers.
    pub stack_probe: bool,
}

/// A named non-function address (global, vtable, string, RTTI record, ...).
#[derive(Clone, Debug)]
pub struct DataSym {
    pub addr: u64,
    pub name: String,
    pub ty: Option<CType>,
}

/// Everything at an address, as seen by `getMappedSymbols`.
#[derive(Clone, Debug)]
pub enum Mapped {
    Function(FuncInfo),
    /// An import address table slot: calls through it resolve to the named external function.
    Import {
        slot: u64,
        name: String,
        noreturn: bool,
        /// The bytes of `rax` its callers read after the call.
        returns: Option<u32>,
    },
    Data(DataSym),
    /// Nothing known; `readonly` marks constant memory so loads from it fold.
    Hole {
        first: u64,
        last: u64,
        readonly: bool,
    },
}

/// Read-only view of a program for the decompiler. Addresses are full virtual addresses.
pub trait Program {
    /// Fill `buf` with bytes at `va`; returns how many bytes were available.
    fn read(&self, va: u64, buf: &mut [u8]) -> usize;
    /// A Windows x64 guard dispatch whose logical target is in RAX.
    fn is_dispatch(&self, _ins: &iced_x86::Instruction) -> bool {
        false
    }
    /// What lives at `va`.
    fn mapped(&self, va: u64) -> Mapped;
    /// The function whose entry is exactly `va`.
    fn function_at(&self, va: u64) -> Option<FuncInfo>;
    /// Address ranges (`[start, end)`) of the function whose entry is `entry`.
    fn function_ranges(&self, entry: u64) -> Vec<(u64, u64)> {
        self.function_at(entry)
            .map(|f| vec![(f.entry, f.entry + f.size)])
            .unwrap_or_default()
    }
    /// User comments inside the function starting at `entry`: `(address, text, is_header)`.
    fn comments(&self, entry: u64) -> Vec<(u64, String, bool)>;
    /// A named type the decompiler asks for by name.
    fn type_named(&self, name: &str) -> Option<CType>;
    /// The case targets, in table order, of the switch jump (`jmp reg`) at `va`, when its
    /// table and bound are known (the list is every case the jump can take).
    fn switch_targets(&self, va: u64) -> Option<Vec<u64>> {
        let _ = va;
        None
    }
    /// Direct tail jumps into distinct indexed function entries.
    fn tail_calls(&self, _entry: u64) -> Vec<u64> {
        Vec::new()
    }
    /// Every switch jump in the function starting at `entry`, with its case targets, for
    /// tables the decompiler cannot bound itself.
    fn jump_tables(&self, entry: u64) -> Vec<(u64, Vec<u64>)> {
        let _ = entry;
        Vec::new()
    }
    /// The string literal starting at `va`, quoted as C, to show beside a constant that
    /// points at it.
    fn string_preview(&self, va: u64) -> Option<String> {
        let _ = va;
        None
    }
}
