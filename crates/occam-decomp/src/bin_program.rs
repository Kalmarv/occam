//! A [`Program`] backed by an `occam-bin` index: bytes, functions, thunks and imports, names
//! (user overlay > PDB > RTTI > exports/imports), user signatures and structs, and comments.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use anyhow::Result;
use occam_bin::{ArgCounter, BinDb, FuncRow};
use serde::{Deserialize, Serialize};

use crate::process::Decompiler;
use crate::program::{DataSym, FuncInfo, Mapped, Program};
use crate::types::{CType, Field, StructDef, parse_signature, parse_type_decl};

/// Functions that never return; calls to them (or thunks to them) end control flow.
const NORETURN: &[&str] = &[
    "exit",
    "_exit",
    "_Exit",
    "quick_exit",
    "abort",
    "terminate",
    "std::terminate",
    "__std_terminate",
    "_invalid_parameter_noinfo_noreturn",
    "_invoke_watson",
    "__report_gsfailure",
    "__report_rangecheckfailure",
    "__report_securityfailure",
    "__fastfail",
    "__scrt_fastfail",
    "_CxxThrowException",
    "__CxxThrowException",
    "longjmp",
    "ExitProcess",
    "ExitThread",
    "FatalExit",
    "FatalAppExitA",
    "FatalAppExitW",
    "FreeLibraryAndExitThread",
    "RtlExitUserThread",
    "RtlExitUserProcess",
    "RtlRaiseStatus",
    "std::_Xlength_error",
    "std::_Xout_of_range",
    "std::_Xbad_alloc",
    "std::_Xinvalid_argument",
    "std::_Xruntime_error",
    "std::_Xbad_function_call",
    "std::_Throw_bad_array_new_length",
    "std::_Throw_Cpp_error",
    "std::_Throw_C_error",
];

pub fn is_noreturn_name(name: &str) -> bool {
    let n = name.rsplit('!').next().unwrap_or(name);
    let n = n.strip_prefix("__imp_").unwrap_or(n);
    let n = n.strip_prefix("j_").unwrap_or(n);
    // Rust's panic entry points and failure helpers (with or without a crate-hash suffix).
    const RUST_PREFIXES: &[&str] = &[
        "core::panicking::",
        "std::panicking::begin_panic",
        "std::panicking::rust_panic",
        "std::process::abort",
        "std::process::exit",
        "core::result::unwrap_failed",
        "core::option::unwrap_failed",
        "core::option::expect_failed",
        "core::cell::panic_already",
        "alloc::alloc::handle_alloc_error",
        "alloc::raw_vec::handle_error",
        "alloc::raw_vec::capacity_overflow",
        "core::slice::index::slice_",
        "core::str::slice_error_fail",
        "rust_panic",
        "__rust_start_panic",
    ];
    NORETURN.contains(&n)
        || RUST_PREFIXES
            .iter()
            .any(|p| n.starts_with(p) && !n.contains("::impl$"))
}

pub struct BinProgram<'a> {
    pub db: &'a BinDb,
    types: RefCell<HashMap<String, Option<CType>>>,
    /// `BinDb::return_width` per function or import slot.
    returns: RefCell<HashMap<u32, Option<u32>>>,
    args: RefCell<ArgCounter<'a>>,
}

impl<'a> BinProgram<'a> {
    pub fn new(db: &'a BinDb) -> Self {
        Self {
            db,
            types: RefCell::new(HashMap::new()),
            returns: RefCell::new(HashMap::new()),
            args: RefCell::new(ArgCounter::new(db)),
        }
    }

    fn return_width(&self, rva: u32) -> Option<u32> {
        if let Some(&w) = self.returns.borrow().get(&rva) {
            return w;
        }
        let w = self.db.return_width(rva);
        self.returns.borrow_mut().insert(rva, w);
        w
    }

    fn rva(&self, va: u64) -> Option<u32> {
        self.db.pe.ptr_to_rva(va)
    }

    /// A user struct as a decompiler type (self-references become opaque forward refs).
    pub fn user_type(&self, name: &str) -> Option<CType> {
        if let Some(t) = self.types.borrow().get(name) {
            return t.clone();
        }
        let mut building = Vec::new();
        let t = self.build_struct(name, &mut building);
        self.types.borrow_mut().insert(name.to_string(), t.clone());
        t
    }

    fn build_struct(&self, name: &str, building: &mut Vec<String>) -> Option<CType> {
        let s = self.db.struct_get(name).ok()??;
        if building.iter().any(|b| b == name) || building.len() > 16 {
            return Some(CType::Struct(Arc::new(StructDef {
                name: name.to_string(),
                size: 0,
                fields: Vec::new(),
            })));
        }
        building.push(name.to_string());
        let mut fields = Vec::new();
        for f in &s.fields {
            let resolve = |n: &str| -> Option<CType> {
                let mut b = building.clone();
                self.build_struct(n, &mut b)
            };
            let ty = parse_type_decl(&f.field_type, &resolve)
                .unwrap_or_else(|_| CType::base("undefined").unwrap());
            fields.push(Field {
                offset: f.offset,
                name: f.field_name.clone(),
                ty,
            });
        }
        building.pop();
        let end = fields
            .iter()
            .map(|f| f.offset + f.ty.size())
            .max()
            .unwrap_or(0);
        let size = s.size.unwrap_or(end).max(end).max(1);
        // The decompiler rejects overlapping fields; keep the first at each overlap.
        let mut kept: Vec<Field> = Vec::new();
        for f in fields {
            if kept
                .last()
                .is_none_or(|p: &Field| p.offset + p.ty.size() <= f.offset)
            {
                kept.push(f);
            }
        }
        Some(CType::Struct(Arc::new(StructDef {
            name: s.name,
            size,
            fields: kept,
        })))
    }

    pub fn func_info(&self, f: &FuncRow) -> FuncInfo {
        let name = self.db.func_label(f.rva);
        let user = self.db.user_symbol(f.rva);
        let prototype = user
            .as_ref()
            .and_then(|u| u.signature.as_deref())
            .and_then(|sig| {
                let resolve = |n: &str| self.user_type(n);
                parse_signature(sig, &resolve).ok().map(|(_, p)| p)
            });
        let prototype = prototype.or_else(|| {
            // Import thunks have no body from which to infer the CRT argument registers.
            let import = self.db.pe.iat_by_rva.get(&self.db.thunk_final(f.rva))?;
            let sig = match import.rsplit('!').next()? {
                "memcpy" | "memmove" => "void *copy(void *dest, void *src, ulonglong count)",
                "memset" => "void *fill(void *dest, int value, ulonglong count)",
                _ => return None,
            };
            parse_signature(sig, &|_| None).ok().map(|(_, p)| p)
        });
        let mut noreturn = is_noreturn_name(&name);
        if f.kind == "thunk" {
            let fin = self.db.thunk_final(f.rva);
            if let Some(imp) = self.db.pe.iat_by_rva.get(&fin) {
                noreturn |= is_noreturn_name(imp);
            } else {
                noreturn |= is_noreturn_name(&self.db.func_label(fin));
            }
        }
        let returns = if prototype.is_none() && !noreturn {
            self.return_width(f.rva)
        } else {
            None
        };
        let mut counter = self.args.borrow_mut();
        let stack_probe = prototype.is_none() && counter.is_stack_probe(f.rva);
        let args = if prototype.is_none() && !stack_probe {
            counter.count(f.rva)
        } else {
            None
        };
        FuncInfo {
            entry: self.db.va(f.rva),
            size: (f.end_rva - f.rva).max(1) as u64,
            name,
            prototype,
            noreturn,
            returns,
            args,
            stack_probe,
        }
    }

    /// Next named or function address after `rva` (bounds holes).
    fn next_boundary(&self, rva: u32) -> Option<u32> {
        let q = |sql: &str| -> Option<u32> {
            self.db
                .conn
                .prepare_cached(sql)
                .ok()?
                .query_row([rva], |r| r.get::<_, Option<u32>>(0))
                .ok()?
        };
        [
            q("SELECT min(rva) FROM symbols WHERE rva>?1"),
            q("SELECT min(rva) FROM functions WHERE rva>?1"),
            q("SELECT min(rva) FROM user_symbols WHERE rva>?1"),
        ]
        .into_iter()
        .flatten()
        .min()
    }
}

impl Program for BinProgram<'_> {
    fn read(&self, va: u64, buf: &mut [u8]) -> usize {
        let Some(rva) = self.rva(va) else { return 0 };
        match self.db.pe.slice_at_rva(rva, buf.len()) {
            Some(s) => {
                buf[..s.len()].copy_from_slice(s);
                s.len()
            }
            None => 0,
        }
    }

    fn is_dispatch(&self, ins: &iced_x86::Instruction) -> bool {
        self.db.pe.is_dispatch(ins)
    }

    fn mapped(&self, va: u64) -> Mapped {
        let Some(rva) = self.rva(va) else {
            return Mapped::Hole {
                first: va,
                last: va,
                readonly: false,
            };
        };
        if let Some(imp) = self.db.pe.iat_by_rva.get(&rva) {
            let name = imp.rsplit('!').next().unwrap_or(imp).to_string();
            let noreturn = is_noreturn_name(&name);
            return Mapped::Import {
                slot: va,
                returns: if noreturn {
                    None
                } else {
                    self.return_width(rva)
                },
                noreturn,
                name,
            };
        }
        if let Some(f) = self.db.function_containing(rva) {
            return Mapped::Function(self.func_info(&f));
        }
        if let Some((name, _)) = self.db.name_at(rva) {
            let ty = self
                .db
                .user_symbol(rva)
                .and_then(|u| u.signature)
                .filter(|s| !s.contains('('))
                .and_then(|s| parse_type_decl(&s, &|n: &str| self.user_type(n)).ok());
            return Mapped::Data(DataSym { addr: va, name, ty });
        }
        let sec = self.db.pe.section_for_rva(rva);
        let readonly = sec.is_some_and(|s| s.characteristics & 0x8000_0000 == 0);
        let sec_end = sec
            .map(|s| s.virtual_address + s.virtual_size.max(s.raw_size))
            .unwrap_or(rva + 1);
        let last = self
            .next_boundary(rva)
            .unwrap_or(sec_end)
            .min(sec_end)
            .saturating_sub(1)
            .max(rva);
        Mapped::Hole {
            first: va,
            last: self.db.va(last),
            readonly,
        }
    }

    fn function_at(&self, va: u64) -> Option<FuncInfo> {
        let rva = self.rva(va)?;
        self.db.function_at(rva).map(|f| self.func_info(&f))
    }

    fn switch_targets(&self, va: u64) -> Option<Vec<u64>> {
        let rva = self.rva(va)?;
        Some(
            self.db
                .switch_targets(rva)?
                .into_iter()
                .map(|t| self.db.va(t))
                .collect(),
        )
    }

    fn function_ranges(&self, entry: u64) -> Vec<(u64, u64)> {
        let Some(f) = self.rva(entry).and_then(|r| self.db.function_at(r)) else {
            return Vec::new();
        };
        let mut v: Vec<(u64, u64)> = self
            .db
            .function_ranges(f.rva)
            .into_iter()
            .map(|(b, e)| (self.db.va(b), self.db.va(e)))
            .collect();
        if v.is_empty() {
            v.push((self.db.va(f.rva), self.db.va(f.end_rva.max(f.rva + 1))));
        }
        v
    }

    fn comments(&self, entry: u64) -> Vec<(u64, String, bool)> {
        let Some(rva) = self.rva(entry) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (b, e) in self.db.function_ranges(rva) {
            let Ok(mut st) = self
                .db
                .conn
                .prepare_cached("SELECT rva, comment FROM user_symbols WHERE rva>=?1 AND rva<?2 AND comment IS NOT NULL AND comment<>''")
            else {
                continue;
            };
            let rows: Vec<(u32, String)> = st
                .query_map([b, e], |r| Ok((r.get(0)?, r.get(1)?)))
                .map(|i| i.flatten().collect())
                .unwrap_or_default();
            for (at, text) in rows {
                out.push((self.db.va(at), text, at == rva));
            }
        }
        out
    }

    fn type_named(&self, name: &str) -> Option<CType> {
        self.user_type(name)
    }

    fn tail_calls(&self, entry: u64) -> Vec<u64> {
        let Some(f) = self.rva(entry) else {
            return Vec::new();
        };
        self.db
            .tail_calls(f)
            .into_iter()
            .map(|site| self.db.va(site))
            .collect()
    }

    fn jump_tables(&self, entry: u64) -> Vec<(u64, Vec<u64>)> {
        let Some(rva) = self.rva(entry) else {
            return Vec::new();
        };
        self.db
            .jump_tables_in(rva)
            .into_iter()
            .map(|(j, ts)| {
                (
                    self.db.va(j),
                    ts.into_iter().map(|t| self.db.va(t)).collect(),
                )
            })
            .collect()
    }

    fn string_preview(&self, va: u64) -> Option<String> {
        self.db.indexed_string_at(self.rva(va)?, 80)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DecompiledFunction {
    pub rva: u32,
    pub va: u64,
    pub name: String,
    pub depth: u32,
    pub c: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<String>,
    pub ms: f64,
    /// The C text was cut to fit the budget.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DecompileSet {
    pub functions: Vec<DecompiledFunction>,
    /// Functions in the requested set left out because the budget ran out.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<String>,
    pub chars: usize,
    pub ms: f64,
}

/// Decompile `roots` and, with `depth > 0`, their callees breadth-first (thunks collapsed,
/// imports skipped), stopping once `max_chars` of C has been produced.
pub fn decompile_set(
    dec: &mut Decompiler,
    db: &BinDb,
    roots: &[u32],
    depth: u32,
    max_chars: Option<usize>,
) -> Result<DecompileSet> {
    let t0 = std::time::Instant::now();
    let program = BinProgram::new(db);
    let mut order: Vec<(u32, u32)> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut q: VecDeque<(u32, u32)> = VecDeque::new();
    for &r in roots {
        let f = db.function_containing(r).map(|f| f.rva).unwrap_or(r);
        if seen.insert(f) {
            q.push_back((f, 0));
        }
    }
    while let Some((f, d)) = q.pop_front() {
        order.push((f, d));
        if d >= depth {
            continue;
        }
        for (c, _) in db.callees(f, true)? {
            if db.pe.iat_by_rva.contains_key(&c) || db.function_at(c).is_none() {
                continue;
            }
            if seen.insert(c) {
                q.push_back((c, d + 1));
            }
        }
        if order.len() + q.len() > 4096 {
            break;
        }
    }
    let budget = max_chars.unwrap_or(usize::MAX);
    let mut out = DecompileSet {
        functions: Vec::new(),
        skipped: Vec::new(),
        chars: 0,
        ms: 0.0,
    };
    for (i, &(f, d)) in order.iter().enumerate() {
        if out.chars >= budget && i > 0 {
            out.skipped
                .extend(order[i..].iter().map(|&(r, _)| db.func_label(r)));
            break;
        }
        let mut r = dec.decompile(&program, db.va(f))?;
        for site in db.tail_calls(f) {
            r.evidence
                .push(format!("tail call at RVA 0x{site:x} ends this function"));
        }
        if r.c.contains("Removing unreachable block") {
            for x in db.xrefs_from(f, usize::MAX)?.0 {
                if matches!(x.kind.as_str(), "call" | "icall") && !r.c.contains(&x.to) {
                    r.warnings.push(format!(
                        "indexed call at 0x{:x} to {} not found by name in C",
                        x.from_rva, x.to
                    ));
                }
            }
        }
        let mut c = r.c;
        let mut truncated = false;
        let room = budget.saturating_sub(out.chars);
        if c.len() > room {
            if i > 0 && room < 200 {
                out.skipped
                    .extend(order[i..].iter().map(|&(r, _)| db.func_label(r)));
                break;
            }
            let mut cut = room.min(c.len());
            while !c.is_char_boundary(cut) {
                cut -= 1;
            }
            c.truncate(cut);
            c.push_str("\n/* ... truncated by --max-chars ... */\n");
            truncated = true;
        }
        out.chars += c.len();
        out.functions.push(DecompiledFunction {
            rva: f,
            va: db.va(f),
            name: r.name,
            depth: d,
            c,
            error: r.error,
            warnings: r.warnings,
            evidence: r.evidence,
            ms: r.ms,
            truncated,
        });
    }
    out.ms = t0.elapsed().as_secs_f64() * 1e3;
    Ok(out)
}
