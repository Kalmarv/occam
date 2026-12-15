//! Shared by the IR tests: a raw code buffer as a `Program`, and the SLEIGH lifter.

// Each test binary uses its own part of this module.
#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::OnceLock;

use occam_decomp::sleigh::Lifter;
use occam_decomp::{CType, DataSym, FuncInfo, GhidraInstall, Mapped, Program, x86_64_lifter};

pub const BASE: u64 = 0x1_4000_1000;

pub fn lifter() -> Option<&'static Lifter> {
    static L: OnceLock<Option<Lifter>> = OnceLock::new();
    L.get_or_init(|| {
        let g = GhidraInstall::discover(None).ok()?;
        Some(x86_64_lifter(&g).expect("load x86-64.sla"))
    })
    .as_ref()
}

/// Code at `BASE`, plus named functions and import slots elsewhere.
pub struct Raw {
    pub code: Vec<u8>,
    /// Entry -> (name, noreturn, size in bytes).
    pub funcs: HashMap<u64, (&'static str, bool, u64)>,
    pub imports: HashMap<u64, &'static str>,
}

impl Program for Raw {
    fn read(&self, va: u64, buf: &mut [u8]) -> usize {
        let Some(off) = va.checked_sub(BASE).map(|o| o as usize) else {
            return 0;
        };
        if off >= self.code.len() {
            return 0;
        }
        let n = buf.len().min(self.code.len() - off);
        buf[..n].copy_from_slice(&self.code[off..off + n]);
        n
    }
    fn mapped(&self, va: u64) -> Mapped {
        if let Some(n) = self.imports.get(&va) {
            return Mapped::Import {
                slot: va,
                name: n.to_string(),
                noreturn: false,
                returns: None,
            };
        }
        Mapped::Hole {
            first: va,
            last: va,
            readonly: false,
        }
    }
    fn function_at(&self, va: u64) -> Option<FuncInfo> {
        self.funcs.get(&va).map(|&(name, noreturn, size)| FuncInfo {
            entry: va,
            size,
            name: name.into(),
            prototype: None,
            noreturn,
            returns: None,
            args: None,
            stack_probe: false,
        })
    }
    fn comments(&self, _: u64) -> Vec<(u64, String, bool)> {
        Vec::new()
    }
    fn type_named(&self, _: &str) -> Option<CType> {
        None
    }
}

#[allow(dead_code)]
fn unused(_: DataSym) {}
