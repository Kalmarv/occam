//! Cross-function struct layout (`occam bin struct-layout`): the pointer walk of
//! [`struct_access`](crate::struct_access) from every place an object is reached (each reader
//! of a global pointer, each virtual method of an RTTI class, or one function argument),
//! merged into one field map with the functions behind every access and every escape.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};
use iced_x86::Register;
use serde::{Deserialize, Serialize};

use crate::db::BinDb;
use crate::struct_access::{Alias, Escape, StructAccessOptions, Walker, parse_gpr, parse_path};

/// Where the object is reached from.
#[derive(Clone, Debug)]
pub enum LayoutRoot {
    /// A global pointer variable (singleton): the object is `*global`.
    Global(u32),
    /// An MSVC RTTI class: `this` of every method in its vtables.
    Rtti(String),
    /// A pointer argument of one function.
    Function { rva: u32, reg: String },
}

#[derive(Clone, Debug)]
pub struct LayoutOptions {
    /// Call levels to follow from each walked function.
    pub depth: u32,
    /// Levels of loaded pointer fields to follow.
    pub deref: u32,
    /// Functions one walk may visit before it records a `function_limit` escape.
    pub max_functions: usize,
}

impl Default for LayoutOptions {
    fn default() -> Self {
        Self {
            depth: 1,
            deref: 1,
            max_functions: 256,
        }
    }
}

/// One walk start.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LayoutWalk {
    pub func: String,
    pub func_rva: u32,
    /// Register holding the object on entry; absent for a global (tracked from its loads).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reg: Option<String>,
    /// Offset of `this` into the object (secondary vtables).
    pub bias: i64,
    /// `global_load`, `vtable_slot` or `root_fn`.
    pub origin: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vtable_rva: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slot: Option<u32>,
    pub accesses: usize,
    pub escapes: usize,
}

/// Every access at one `(path, offset, width)`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LayoutField {
    /// `+0x10` on the object, `[+0x40]+0x10` through a loaded pointer field.
    pub field: String,
    pub path: Vec<i64>,
    pub offset: i64,
    /// Access width in bytes (0 for `addr`, 8 for `vcall`).
    pub width: u32,
    /// `int`, `float`, `vec`.
    pub ty: Vec<String>,
    /// Functions with each kind of access.
    pub loads: Vec<String>,
    pub stores: Vec<String>,
    pub rmw: Vec<String>,
    pub addr: Vec<String>,
    pub vcalls: Vec<String>,
    /// Immediates stored to the field.
    pub const_writes: Vec<i64>,
    /// Immediates it is compared with or combined with (`cmp`, `test`, `add`, ...).
    pub const_operands: Vec<i64>,
    pub vcall_slots: Vec<u32>,
    /// Instruction addresses, in address order.
    pub sites: Vec<u64>,
}

/// Code that may reach the object without being walked.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Unresolved {
    /// `virtual_dispatch` (a vtable's methods are callable through any object pointer),
    /// `address_taken` (the root function or global's address is used as data or `lea`).
    pub kind: String,
    pub rva: u32,
    pub va: u64,
    /// Where: the vtable, or the referencing instruction.
    pub at: String,
    pub detail: String,
}

/// A reference that hands the object over without being an unresolved reader.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Reference {
    /// `global_write` (the object stored here comes from the writer), `direct_call`
    /// (a caller passing the root function its pointer).
    pub kind: String,
    pub rva: u32,
    pub va: u64,
    pub at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StructLayout {
    /// `global`, `rtti` or `root_fn`.
    pub root_kind: String,
    /// The global, class or function.
    pub root: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_rva: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reg: Option<String>,
    pub depth: u32,
    pub deref: u32,
    pub walks: Vec<LayoutWalk>,
    pub functions: Vec<String>,
    pub fields: Vec<LayoutField>,
    pub total_accesses: usize,
    pub escapes: Vec<Escape>,
    pub unresolved: Vec<Unresolved>,
    pub references: Vec<Reference>,
    /// Closed world: no escapes and no unresolved readers, so every access to the object
    /// from the walked code is in `fields`.
    pub complete: bool,
}

struct Start {
    func: u32,
    /// Where the walk starts (`func`, or an address inside it for `root_fn`).
    start: u32,
    reg: Option<Register>,
    bias: i64,
    origin: &'static str,
    vtable: Option<u32>,
    slot: Option<u32>,
}

impl BinDb {
    pub fn struct_layout(&self, root: &LayoutRoot, opts: &LayoutOptions) -> Result<StructLayout> {
        if !self.pe.is_64 {
            bail!("struct-layout supports x64 binaries only");
        }
        let mut starts = Vec::new();
        let mut unresolved = Vec::new();
        let mut references = Vec::new();
        let (root_kind, root_name, root_rva, reg_name, global) = match root {
            LayoutRoot::Global(g) => {
                for (from, kind, func) in self.refs_to(*g)? {
                    match (kind.as_str(), func) {
                        ("read", Some(f)) => {
                            if !starts.iter().any(|s: &Start| s.func == f) {
                                starts.push(Start {
                                    func: f,
                                    start: f,
                                    reg: None,
                                    bias: 0,
                                    origin: "global_load",
                                    vtable: None,
                                    slot: None,
                                });
                            }
                        }
                        ("write", Some(_)) => references.push(self.reference("global_write", from)),
                        _ => unresolved.push(self.unresolved(
                            "address_taken",
                            from,
                            format!("{kind} reference to the global"),
                        )),
                    }
                }
                ("global", self.label(*g), Some(*g), None, Some(self.va(*g)))
            }
            LayoutRoot::Rtti(class) => {
                let td = self.rtti_class(class)?;
                let name: String = self.conn.query_row(
                    "SELECT name FROM rtti_types WHERE td_rva=?1",
                    [td],
                    |r| r.get(0),
                )?;
                for vt in self.vtables_of(td, true)? {
                    for s in &vt.slots {
                        let bias = vt.offset as i64;
                        if !starts
                            .iter()
                            .any(|x: &Start| x.func == s.rva && x.bias == bias)
                        {
                            starts.push(Start {
                                func: s.rva,
                                start: s.rva,
                                reg: Some(Register::RCX),
                                bias,
                                origin: "vtable_slot",
                                vtable: Some(vt.rva),
                                slot: Some(s.slot),
                            });
                        }
                    }
                    unresolved.push(Unresolved {
                        kind: "virtual_dispatch".into(),
                        rva: vt.rva,
                        va: vt.va,
                        at: vt.name.clone(),
                        detail: format!(
                            "{} slots callable through any pointer to the object; those callers are not walked",
                            vt.slot_count
                        ),
                    });
                }
                if starts.is_empty() {
                    bail!("class '{name}' has no vtable slots to walk");
                }
                ("rtti", name, Some(td), Some("rcx".to_string()), None)
            }
            LayoutRoot::Function { rva, reg } => {
                let f = self
                    .function_at(*rva)
                    .or_else(|| self.function_containing(*rva))
                    .map(|f| f.rva)
                    .unwrap_or(*rva);
                starts.push(Start {
                    func: f,
                    start: *rva,
                    reg: Some(parse_gpr(reg)?),
                    bias: 0,
                    origin: "root_fn",
                    vtable: None,
                    slot: None,
                });
                for (from, kind, _) in self.refs_to(f)? {
                    match kind.as_str() {
                        "call" | "jmp" => references.push(self.reference("direct_call", from)),
                        _ => unresolved.push(self.unresolved(
                            "address_taken",
                            from,
                            format!("{kind} reference: the function may be called indirectly"),
                        )),
                    }
                }
                let slots: Vec<u32> = self
                    .conn
                    .prepare_cached("SELECT vtable_rva FROM vtable_slots WHERE func_rva=?1")?
                    .query_map([f], |r| r.get(0))?
                    .collect::<rusqlite::Result<_>>()?;
                for vt in slots {
                    unresolved.push(Unresolved {
                        kind: "virtual_dispatch".into(),
                        rva: vt,
                        va: self.va(vt),
                        at: self.label(vt),
                        detail: "the function is a vtable slot".into(),
                    });
                }
                (
                    "root_fn",
                    self.func_label(f),
                    Some(f),
                    Some(reg.to_ascii_lowercase()),
                    None,
                )
            }
        };

        let sa_opts = StructAccessOptions {
            reg: String::new(),
            depth: opts.depth,
            deref: opts.deref,
            max_accesses: 0,
            max_functions: opts.max_functions,
        };
        let mut walks = Vec::new();
        let mut functions: Vec<String> = Vec::new();
        let mut accesses = Vec::new();
        let mut escapes: Vec<Escape> = Vec::new();
        for s in &starts {
            let mut w = Walker::new(self, &sa_opts, global);
            w.walk_from(s.func, s.start, s.reg, Alias::root(s.bias), 0);
            walks.push(LayoutWalk {
                func: self.label(s.start),
                func_rva: s.start,
                reg: s.reg.map(|r| format!("{r:?}").to_ascii_lowercase()),
                bias: s.bias,
                origin: s.origin.into(),
                vtable_rva: s.vtable,
                slot: s.slot,
                accesses: w.accesses.len(),
                escapes: w.escapes.len(),
            });
            for f in w.functions {
                if !functions.contains(&f) {
                    functions.push(f);
                }
            }
            accesses.append(&mut w.accesses);
            for e in w.escapes {
                if !escapes.iter().any(|x| {
                    x.rva == e.rva && x.kind == e.kind && x.reg == e.reg && x.field == e.field
                }) {
                    escapes.push(e);
                }
            }
        }
        // The same instruction reached from several walks counts once.
        accesses.sort_by(|a, b| (a.rva, &a.field, &a.access).cmp(&(b.rva, &b.field, &b.access)));
        accesses.dedup_by(|a, b| a.rva == b.rva && a.field == b.field && a.access == b.access);

        #[derive(Default)]
        struct Acc {
            ty: BTreeSet<String>,
            kinds: BTreeMap<String, BTreeSet<String>>,
            const_writes: BTreeSet<i64>,
            const_operands: BTreeSet<i64>,
            slots: BTreeSet<u32>,
            sites: BTreeSet<u64>,
        }
        let mut fields: BTreeMap<(Vec<i64>, i64, u32), Acc> = BTreeMap::new();
        for a in &accesses {
            let width = if a.access == "addr" { 0 } else { a.width };
            let e = fields
                .entry((parse_path(&a.field), a.offset, width))
                .or_default();
            e.ty.insert(a.ty.clone());
            e.kinds
                .entry(a.access.clone())
                .or_default()
                .insert(a.func_name.clone());
            if let Some(v) = a.value {
                if a.access == "store" {
                    e.const_writes.insert(v);
                } else {
                    e.const_operands.insert(v);
                }
            }
            if let Some(s) = a.vcall_slot {
                e.slots.insert(s);
            }
            e.sites.insert(a.va);
        }
        let take = |e: &mut Acc, k: &str| -> Vec<String> {
            e.kinds
                .remove(k)
                .map(|s| s.into_iter().collect())
                .unwrap_or_default()
        };
        let fields: Vec<LayoutField> = fields
            .into_iter()
            .map(|((path, offset, width), mut e)| LayoutField {
                field: format!(
                    "{}{}",
                    path.iter()
                        .map(|o| format!("[{}]", signed_hex(*o)))
                        .collect::<String>(),
                    signed_hex(offset)
                ),
                loads: take(&mut e, "load"),
                stores: take(&mut e, "store"),
                rmw: take(&mut e, "rmw"),
                addr: take(&mut e, "addr"),
                vcalls: take(&mut e, "vcall"),
                path,
                offset,
                width,
                ty: e.ty.into_iter().collect(),
                const_writes: e.const_writes.into_iter().collect(),
                const_operands: e.const_operands.into_iter().collect(),
                vcall_slots: e.slots.into_iter().collect(),
                sites: e.sites.into_iter().collect(),
            })
            .collect();
        Ok(StructLayout {
            root_kind: root_kind.into(),
            root: root_name,
            root_rva,
            reg: reg_name,
            depth: opts.depth,
            deref: opts.deref,
            walks,
            functions,
            fields,
            total_accesses: accesses.len(),
            complete: escapes.is_empty() && unresolved.is_empty(),
            escapes,
            unresolved,
            references,
        })
    }

    /// Raw index references to `rva` (and thunks to it): `(from_rva, kind, from_func)`.
    fn refs_to(&self, rva: u32) -> Result<Vec<(u32, String, Option<u32>)>> {
        let mut targets = vec![rva];
        targets.extend(self.thunks_to(rva));
        let mut st = self.conn.prepare_cached(
            "SELECT from_rva, kind, from_func FROM xrefs WHERE to_rva=?1 ORDER BY from_rva",
        )?;
        let mut out = Vec::new();
        for t in targets {
            let rows: Vec<(u32, String, Option<u32>)> = st
                .query_map([t], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<rusqlite::Result<_>>()?;
            out.extend(rows);
        }
        Ok(out)
    }

    fn reference(&self, kind: &str, from: u32) -> Reference {
        Reference {
            kind: kind.into(),
            rva: from,
            va: self.va(from),
            at: self.label(from),
        }
    }

    fn unresolved(&self, kind: &str, from: u32, detail: String) -> Unresolved {
        Unresolved {
            kind: kind.into(),
            rva: from,
            va: self.va(from),
            at: self.label(from),
            detail,
        }
    }

    /// The RTTI type descriptor of `class`: an exact demangled or mangled name, else the one
    /// class whose name contains it.
    fn rtti_class(&self, class: &str) -> Result<u32> {
        let exact: Vec<u32> = self
            .conn
            .prepare_cached("SELECT td_rva FROM rtti_types WHERE name=?1 OR mangled=?1")?
            .query_map([class], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        if let [one] = exact[..] {
            return Ok(one);
        }
        let (found, total) = self.rtti(Some(class), false, false, 8)?;
        match found.as_slice() {
            [one] if total == 1 => Ok(one.td_rva),
            [] => bail!("no RTTI class matches '{class}'"),
            many => bail!(
                "'{class}' matches {total} RTTI classes: {}",
                many.iter()
                    .map(|c| c.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }
}

fn signed_hex(v: i64) -> String {
    if v < 0 {
        format!("-0x{:x}", -v)
    } else {
        format!("+0x{v:x}")
    }
}
