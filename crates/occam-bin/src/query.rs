//! Budget-bounded queries over a [`BinDb`]: names, xrefs, strings, RTTI, constants, call graphs
//! and paths.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use anyhow::{Result, bail};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::db::BinDb;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FuncRow {
    pub rva: u32,
    pub end_rva: u32,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thunk_target: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UserSymbol {
    pub rva: u32,
    pub name: Option<String>,
    pub signature: Option<String>,
    pub comment: Option<String>,
    pub provenance: Option<String>,
    pub confidence: Option<f64>,
    pub updated_at: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct XrefHit {
    pub from_rva: u32,
    pub from_va: u64,
    pub kind: String,
    pub to_rva: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub func_rva: Option<u32>,
    /// Enclosing function (`name` or `name+0xoff`) for code refs, nearest symbol for data refs.
    pub from: String,
    /// Target label.
    pub to: String,
    /// [`BinDb::xrefs_via_base`]: the address the instruction's base register held
    /// (`&DAT_x+0x8`), or the start of a direct access that covers the target.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    /// [`BinDb::xrefs_via_base`]: `field` for an access at a fixed offset from `base`,
    /// `indexed` for an element of an array of records starting there (`[rcx+rax*8+0x10]`,
    /// `[rdx+rcx+0xc]`) that covers the target for some index.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access: Option<String>,
    /// With `access` `indexed`: bytes between the elements, from the index's scale and what it
    /// is known to be a multiple of (1 when nothing is known).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stride: Option<u32>,
    /// With `access` `indexed`: which element (from 0 at `base`) covers the target.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub element: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StringHit {
    pub rva: u32,
    pub va: u64,
    pub enc: String,
    pub len: u32,
    pub text: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub xrefs: Vec<XrefHit>,
    /// All references to the string, when `xrefs` were asked for (`xrefs` may list fewer).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xref_count: Option<usize>,
}

/// One instruction using the constant.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConstHit {
    pub value: u64,
    pub rva: u32,
    pub va: u64,
    pub width: u8,
}

/// The uses of a constant inside one function (or at one address outside any).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConstFunction {
    pub rva: u32,
    pub va: u64,
    pub name: String,
    /// The address is not inside an indexed function.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub outside: bool,
    pub hits: Vec<ConstHit>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RttiBase {
    pub name: String,
    pub td_rva: u32,
    pub mdisp: i32,
    pub pdisp: i32,
    pub vdisp: i32,
    pub attributes: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VtableSlot {
    pub slot: u32,
    pub rva: u32,
    pub name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VtableInfo {
    pub rva: u32,
    pub va: u64,
    pub name: String,
    pub offset: u32,
    pub slot_count: u32,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub slots: Vec<VtableSlot>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RttiClass {
    pub name: String,
    pub mangled: String,
    pub td_rva: u32,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub bases: Vec<RttiBase>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub vtables: Vec<VtableInfo>,
}

/// What an address in RTTI or vtable data is: [`BinDb::rtti_at`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RttiLookup {
    pub rva: u32,
    pub va: u64,
    /// `vtable` (its start), `slot` (inside a vtable), `col_pointer` (the locator pointer just
    /// before a vtable), `col` (a complete object locator) or `type_descriptor`.
    pub kind: String,
    /// The slot the address is in (`kind` `vtable` or `slot`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slot: Option<u32>,
    /// The class, when RTTI names it (a stripped vtable has none).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class: Option<RttiClass>,
    pub vtables: Vec<VtableLookup>,
}

/// One vtable with its slot functions and the code that installs it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VtableLookup {
    /// `rtti` or `stripped`.
    pub source: String,
    pub vtable: VtableInfo,
    pub installs: Vec<crate::VtableInstall>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Callers,
    Callees,
    Both,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GraphNode {
    pub rva: u32,
    pub va: u64,
    pub name: String,
    /// function | thunk | import | data (a global a path ends at)
    pub kind: String,
    pub depth: u32,
    /// On a path: how the previous node reaches this one (an edge `kind`, plus the vtable
    /// slot for `vtable` edges).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
}

/// How a function reaches one target (`BinDb::reachable`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Reach {
    /// The target as given.
    pub to: u32,
    /// The function a thunk `to` jumps to, when `to` is one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thunk_to: Option<u32>,
    pub va: u64,
    pub name: String,
    /// `direct`, `vtable`, `global` (through a function pointer stored in a global),
    /// `callback` or `none`.
    pub how: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<Vec<GraphNode>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GraphEdge {
    pub from: u32,
    pub to: u32,
    /// call | jmp | icall | ijmp (direct calls), vtable (`--include-vtables`), lea | imm
    /// (`--include-data-refs`).
    pub kind: String,
    /// For `vtable` edges: the installed vtable and slot (`vftable_x+0x88`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Which edges `graph` and `path` follow besides direct calls, and where they stop.
#[derive(Clone, Debug, Default)]
pub struct EdgeOptions {
    /// Follow vtables. In `graph` (and `impact`'s closure) a function that installs a vtable
    /// (`vtable_installs`) links to every method in its slots. `path` and `reachable` only
    /// follow real dispatch: once a function they reach installs a vtable, a virtual call
    /// `call [vptr+slot*8]` in a function they reach goes to that slot's method, so code that
    /// only constructs an object (a constructor, a lazily initialized singleton) reaches none
    /// of its methods.
    pub vtables: bool,
    /// A function that takes a function's address (`lea`, absolute immediate) reaches it, as
    /// when it registers a callback or fills a function table.
    pub data_refs: bool,
    /// A call through a function pointer in a global (`call [g]`) reaches the functions
    /// stored into it (`global` edges).
    pub globals: bool,
    /// Functions never expanded: they can be reached, but nothing is followed out of them.
    pub stop: HashSet<u32>,
}

/// One edge out of (or into) a function: the function at the other end, the edge kind, and
/// the vtable slot for `vtable` edges.
type Edge = (u32, String, Option<String>);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Graph {
    pub root: u32,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    /// The node budget was hit before the requested depth was fully explored.
    pub truncated: bool,
}

pub(crate) fn like_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('%');
    for c in s.chars() {
        if matches!(c, '%' | '_' | '\\') {
            o.push('\\');
        }
        o.push(c);
    }
    o.push('%');
    o
}

impl BinDb {
    pub fn va(&self, rva: u32) -> u64 {
        self.pe.image_base + rva as u64
    }

    /// Best name at exactly `rva`: user overlay > PDB > RTTI > exports > imports > thunks.
    pub fn name_at(&self, rva: u32) -> Option<(String, String)> {
        let user: Option<String> = self
            .conn
            .prepare_cached(
                "SELECT name FROM user_symbols WHERE rva=?1 AND name IS NOT NULL AND name<>''",
            )
            .ok()?
            .query_row([rva], |r| r.get(0))
            .optional()
            .ok()?;
        if let Some(n) = user {
            return Some((n, "user".to_string()));
        }
        self.conn
            .prepare_cached("SELECT name, source FROM symbols WHERE rva=?1 ORDER BY prio LIMIT 1")
            .ok()?
            .query_row([rva], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .ok()?
    }

    pub fn function_at(&self, rva: u32) -> Option<FuncRow> {
        self.conn
            .prepare_cached("SELECT rva, end_rva, kind, thunk_target FROM functions WHERE rva=?1")
            .ok()?
            .query_row([rva], |r| {
                Ok(FuncRow {
                    rva: r.get(0)?,
                    end_rva: r.get(1)?,
                    kind: r.get(2)?,
                    thunk_target: r.get(3)?,
                })
            })
            .optional()
            .ok()?
    }

    /// The function owning `rva` (including chained `.pdata` chunks).
    pub fn function_containing(&self, rva: u32) -> Option<FuncRow> {
        let (end, func): (u32, u32) = self
            .conn
            .prepare_cached(
                "SELECT end_rva, func_rva FROM ranges WHERE rva<=?1 ORDER BY rva DESC LIMIT 1",
            )
            .ok()?
            .query_row([rva], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .ok()??;
        if rva >= end {
            return None;
        }
        self.function_at(func)
    }

    /// Code ranges `[begin, end)` of a function, its entry range first.
    pub fn function_ranges(&self, func: u32) -> Vec<(u32, u32)> {
        let Ok(mut st) = self.conn.prepare_cached(
            "SELECT rva, end_rva FROM ranges WHERE func_rva=?1 ORDER BY rva<>?1, rva",
        ) else {
            return Vec::new();
        };
        st.query_map([func], |r| Ok((r.get(0)?, r.get(1)?)))
            .map(|it| it.flatten().collect())
            .unwrap_or_default()
    }

    /// `name`, `name+0x10`, `FUN_<va>` or `DAT_<va>`.
    pub fn label(&self, rva: u32) -> String {
        if let Some((n, _)) = self.name_at(rva) {
            return n;
        }
        if let Some(f) = self.function_containing(rva) {
            let base = self
                .name_at(f.rva)
                .map(|(n, _)| n)
                .unwrap_or_else(|| format!("FUN_{:x}", self.va(f.rva)));
            return if f.rva == rva {
                base
            } else {
                format!("{base}+0x{:x}", rva - f.rva)
            };
        }
        if self.pe.is_exec_rva(rva) {
            format!("LAB_{:x}", self.va(rva))
        } else {
            format!("DAT_{:x}", self.va(rva))
        }
    }

    pub fn func_label(&self, rva: u32) -> String {
        self.name_at(rva)
            .map(|(n, _)| n)
            .unwrap_or_else(|| format!("FUN_{:x}", self.va(rva)))
    }

    /// Resolve an address or name: hex with or without `0x` (VA or RVA),
    /// `FUN_/sub_/DAT_/LAB_<hex>`, `name`, `Class::name`, `::suffix` matches, `entry` (the entry
    /// point), optionally `+off` (hex).
    pub fn resolve(&self, spec: &str) -> Result<u32> {
        let spec = spec.trim();
        if let Some((base, off)) = spec.rsplit_once('+')
            && let Ok(o) = crate::parse_address(off)
            && !base.is_empty()
        {
            return Ok(self.resolve(base)?.wrapping_add(o as u32));
        }
        // A bare hex number with a digit in it is an address; all letters (`face`) may be a name.
        let numeric = spec.starts_with("0x")
            || spec.starts_with("0X")
            || (spec.chars().all(|c| c.is_ascii_hexdigit())
                && spec.chars().any(|c| c.is_ascii_digit()));
        if numeric {
            return self.pe.normalize_to_rva(crate::parse_address(spec)?);
        }
        for p in ["FUN_", "sub_", "DAT_", "LAB_", "fn_", "vt_"] {
            if let Some(h) = spec.strip_prefix(p)
                && let Ok(v) = u64::from_str_radix(h, 16)
            {
                return self.pe.normalize_to_rva(v);
            }
        }
        let user: Vec<u32> = self
            .conn
            .prepare_cached("SELECT rva FROM user_symbols WHERE name=?1")?
            .query_map([spec], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        if let [one] = user[..] {
            return Ok(one);
        }
        let exact: Vec<u32> = self
            .conn
            .prepare_cached(
                "SELECT DISTINCT rva FROM symbols WHERE name=?1 OR raw_name=?1 ORDER BY prio",
            )?
            .query_map([spec], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        if let Some(&first) = exact.first() {
            return Ok(first);
        }
        let suffix = format!("%::{}", spec.trim_start_matches("::"));
        // Thunk aliases (`j_name`) match the suffix of the function they jump to; they only
        // count when nothing else matches.
        let mut st = self.conn.prepare_cached(
            "SELECT DISTINCT rva, name, source='thunk' FROM (SELECT rva, name, 'user' AS source FROM user_symbols WHERE name LIKE ?1 ESCAPE '\\' UNION ALL SELECT rva, name, source FROM symbols WHERE name LIKE ?1 ESCAPE '\\') LIMIT 12",
        )?;
        let mut sfx: Vec<(u32, String, bool)> = st
            .query_map([suffix.replace('_', "\\_")], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?
            .collect::<rusqlite::Result<_>>()?;
        if sfx.iter().any(|s| !s.2) {
            sfx.retain(|s| !s.2);
        }
        let distinct: HashSet<u32> = sfx.iter().map(|s| s.0).collect();
        if distinct.len() == 1 {
            return Ok(sfx[0].0);
        }
        if distinct.len() > 1 {
            let names: Vec<String> = sfx
                .iter()
                .map(|(r, n, _)| format!("{n} @0x{r:x}"))
                .collect();
            bail!("'{spec}' is ambiguous: {}", names.join(", "));
        }
        if spec.chars().all(|c| c.is_ascii_hexdigit()) {
            return self.pe.normalize_to_rva(crate::parse_address(spec)?);
        }
        if spec == "entry" {
            return Ok(self.pe.entry_rva);
        }
        bail!("no symbol or address matches '{spec}'")
    }

    pub fn user_symbol(&self, rva: u32) -> Option<UserSymbol> {
        self.conn
            .prepare_cached("SELECT rva, name, signature, comment, provenance, confidence, updated_at FROM user_symbols WHERE rva=?1")
            .ok()?
            .query_row([rva], user_symbol_row)
            .optional()
            .ok()?
    }

    pub fn user_symbols(&self) -> Result<Vec<UserSymbol>> {
        let mut st = self.conn.prepare(
            "SELECT rva, name, signature, comment, provenance, confidence, updated_at FROM user_symbols ORDER BY rva",
        )?;
        let rows = st
            .query_map([], user_symbol_row)?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// Thunks whose jump target is `rva` (transitively).
    pub fn thunks_to(&self, rva: u32) -> Vec<u32> {
        let mut out = Vec::new();
        let mut q = vec![rva];
        while let Some(t) = q.pop() {
            let Ok(mut st) = self
                .conn
                .prepare_cached("SELECT rva FROM functions WHERE thunk_target=?1 AND kind='thunk'")
            else {
                break;
            };
            let found: Vec<u32> = st
                .query_map([t], |r| r.get(0))
                .map(|i| i.flatten().collect())
                .unwrap_or_default();
            for f in found {
                if !out.contains(&f) && out.len() < 64 {
                    out.push(f);
                    q.push(f);
                }
            }
        }
        out
    }

    /// Follow thunks to their final target.
    pub fn thunk_final(&self, rva: u32) -> u32 {
        let mut cur = rva;
        for _ in 0..8 {
            match self.function_at(cur) {
                Some(FuncRow {
                    kind,
                    thunk_target: Some(t),
                    ..
                }) if kind == "thunk" => cur = t,
                _ => break,
            }
        }
        cur
    }

    /// Bytes of `rax` the callers of a function (or import slot) read right after calling it,
    /// or calling what it thunks to: the width of its return value, or `None` when no sampled
    /// caller uses one.
    pub fn return_width(&self, rva: u32) -> Option<u32> {
        use iced_x86::{
            Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, OpAccess,
            Register,
        };
        let fin = self.thunk_final(rva);
        let targets = if fin == rva {
            vec![rva]
        } else {
            vec![rva, fin]
        };
        let mut st = self
            .conn
            .prepare_cached(
                "SELECT from_rva FROM xrefs WHERE to_rva=?1 AND kind IN ('call','icall') LIMIT 32",
            )
            .ok()?;
        let mut sites: Vec<u32> = Vec::new();
        for t in targets {
            sites.extend(st.query_map([t], |r| r.get::<_, u32>(0)).ok()?.flatten());
        }
        let mut info = InstructionInfoFactory::new();
        let mut width = 0u32;
        for site in sites.into_iter().take(64) {
            // The call and the 8 instructions after it (at most 15 bytes each).
            let Some(bytes) = self.pe.slice_at_rva(site, 15 * 9) else {
                continue;
            };
            let mut dec = Decoder::with_ip(64, bytes, site as u64, DecoderOptions::NONE);
            let mut ins = Instruction::default();
            dec.decode_out(&mut ins);
            if !matches!(
                ins.flow_control(),
                FlowControl::Call | FlowControl::IndirectCall
            ) {
                continue;
            }
            'site: for _ in 0..8 {
                if !dec.can_decode() {
                    break;
                }
                dec.decode_out(&mut ins);
                if ins.is_invalid() {
                    break;
                }
                for u in info.info(&ins).used_registers() {
                    if u.register().full_register() != Register::RAX {
                        continue;
                    }
                    match u.access() {
                        OpAccess::Read
                        | OpAccess::CondRead
                        | OpAccess::ReadWrite
                        | OpAccess::ReadCondWrite => {
                            width = width.max(u.register().size() as u32);
                            break 'site;
                        }
                        OpAccess::Write => break 'site,
                        _ => {}
                    }
                }
                if ins.flow_control() != FlowControl::Next {
                    break;
                }
            }
        }
        (width > 0).then_some(width)
    }

    pub(crate) fn xref_hit(&self, from: u32, to: u32, kind: String, func: Option<u32>) -> XrefHit {
        let from_label = match func {
            Some(f) => {
                let n = self.func_label(f);
                if from == f {
                    n
                } else {
                    format!("{n}+0x{:x}", from - f)
                }
            }
            None => self.data_label(from),
        };
        XrefHit {
            from_rva: from,
            from_va: self.va(from),
            kind,
            to_rva: to,
            func_rva: func,
            from: from_label,
            to: self.label(to),
            base: None,
            access: None,
            stride: None,
            element: None,
        }
    }

    /// Label for a data location: the nearest preceding symbol within 4 KiB (vtable, global, ...).
    pub fn data_label(&self, rva: u32) -> String {
        let near: Option<(u32, String)> = self
            .conn
            .prepare_cached(
                "SELECT rva, name FROM (SELECT rva, name FROM user_symbols WHERE rva<=?1 AND name IS NOT NULL UNION ALL SELECT rva, name FROM symbols WHERE rva<=?1 AND source<>'import') ORDER BY rva DESC LIMIT 1",
            )
            .ok()
            .and_then(|mut s| s.query_row([rva], |r| Ok((r.get(0)?, r.get(1)?))).optional().ok().flatten());
        match near {
            Some((r, n)) if r == rva => n,
            Some((r, n))
                if rva - r < 0x1000
                    && self.pe.section_for_rva(r).map(|s| s.virtual_address)
                        == self.pe.section_for_rva(rva).map(|s| s.virtual_address) =>
            {
                format!("{n}+0x{:x}", rva - r)
            }
            _ => format!("DAT_{:x}", self.va(rva)),
        }
    }

    /// References to `rva` (and to thunks that jump to it). Returns `(hits, total)`.
    pub fn xrefs_to(&self, rva: u32, limit: usize) -> Result<(Vec<XrefHit>, usize)> {
        let mut targets = vec![rva];
        targets.extend(self.thunks_to(rva));
        let mut hits = Vec::new();
        let mut total = 0usize;
        let mut st = self.conn.prepare_cached(
            "SELECT from_rva, kind, from_func FROM xrefs WHERE to_rva=?1 ORDER BY from_rva",
        )?;
        for t in targets {
            let rows: Vec<(u32, String, Option<u32>)> = st
                .query_map([t], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<rusqlite::Result<_>>()?;
            for (from, kind, func) in rows {
                total += 1;
                if hits.len() < limit {
                    let mut h = self.xref_hit(from, t, kind, func);
                    if t != rva {
                        h.kind = format!("{}(thunk)", h.kind);
                    }
                    hits.push(h);
                }
            }
        }
        Ok((hits, total))
    }

    /// References made by the function containing `rva`.
    pub fn xrefs_from(&self, rva: u32, limit: usize) -> Result<(Vec<XrefHit>, usize)> {
        let func = self.function_containing(rva).map(|f| f.rva).unwrap_or(rva);
        let mut st = self.conn.prepare_cached(
            "SELECT from_rva, to_rva, kind FROM xrefs WHERE from_func=?1 ORDER BY from_rva",
        )?;
        let rows: Vec<(u32, u32, String)> = st
            .query_map([func], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let total = rows.len();
        let hits = rows
            .into_iter()
            .take(limit)
            .map(|(f, t, k)| self.xref_hit(f, t, k, Some(func)))
            .collect();
        Ok((hits, total))
    }

    /// Strings matching a substring (always case-insensitive) or a regex (case-insensitive with
    /// `ignore_case`). Returns `(hits, total_matches)`.
    pub fn strings(
        &self,
        filter: Option<&str>,
        regex: bool,
        ignore_case: bool,
        with_xrefs: usize,
        limit: usize,
        offset: usize,
    ) -> Result<(Vec<StringHit>, usize)> {
        let re = match (filter, regex) {
            (Some(f), true) => Some(
                regex::RegexBuilder::new(f)
                    .case_insensitive(ignore_case)
                    .build()?,
            ),
            _ => None,
        };
        let mut st;
        let mut rows = if let (Some(f), false) = (filter, regex) {
            st = self.conn.prepare("SELECT rva, enc, len, text FROM strings WHERE text LIKE ?1 ESCAPE '\\' ORDER BY rva")?;
            st.query(params![like_escape(f)])?
        } else {
            st = self
                .conn
                .prepare("SELECT rva, enc, len, text FROM strings ORDER BY rva")?;
            st.query([])?
        };
        let mut out = Vec::new();
        let mut total = 0usize;
        while let Some(r) = rows.next()? {
            let text: String = r.get(3)?;
            if let Some(re) = &re
                && !re.is_match(&text)
            {
                continue;
            }
            total += 1;
            if total <= offset || out.len() >= limit {
                continue;
            }
            let rva: u32 = r.get(0)?;
            out.push(StringHit {
                rva,
                va: self.va(rva),
                enc: r.get(1)?,
                len: r.get(2)?,
                text,
                xrefs: Vec::new(),
                xref_count: None,
            });
        }
        drop(rows);
        if with_xrefs > 0 {
            for s in &mut out {
                let (xrefs, count) = self.xrefs_to(s.rva, with_xrefs)?;
                s.xrefs = xrefs;
                s.xref_count = Some(count);
            }
        }
        Ok((out, total))
    }

    /// Instructions using `value` as an immediate (also matching its 32-bit sign/zero
    /// extensions), grouped by function in address order: the first `limit` functions, the
    /// total hit count and the total function count.
    pub fn consts(&self, value: u64, limit: usize) -> Result<(Vec<ConstFunction>, usize, usize)> {
        let mut vals = vec![value];
        if value <= u32::MAX as u64 {
            vals.push(value as u32 as i32 as i64 as u64);
        } else if value >> 32 == 0xffff_ffff {
            vals.push(value & 0xffff_ffff);
        }
        if value <= u16::MAX as u64 {
            vals.push(value as u16 as i16 as i64 as u64);
        }
        if value <= u8::MAX as u64 {
            vals.push(value as u8 as i8 as i64 as u64);
        }
        vals.sort_unstable();
        vals.dedup();
        let mut groups: BTreeMap<(u32, bool), Vec<ConstHit>> = BTreeMap::new();
        let mut total = 0;
        let mut st = self.conn.prepare_cached(
            "SELECT value, rva, func_rva, width FROM consts WHERE value=?1 ORDER BY rva",
        )?;
        for v in vals {
            let rows: Vec<(i64, u32, Option<u32>, u8)> = st
                .query_map([v as i64], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })?
                .collect::<rusqlite::Result<_>>()?;
            for (val, rva, func, width) in rows {
                // A sign-extended small immediate only counts when it was encoded that narrow.
                if val as u64 != value && width as u32 * 8 >= 64 {
                    continue;
                }
                total += 1;
                groups
                    .entry((func.unwrap_or(rva), func.is_none()))
                    .or_default()
                    .push(ConstHit {
                        value: val as u64,
                        rva,
                        va: self.va(rva),
                        width,
                    });
            }
        }
        let count = groups.len();
        let out = groups
            .into_iter()
            .take(limit)
            .map(|((f, outside), mut hits)| {
                hits.sort_by_key(|h| h.rva);
                ConstFunction {
                    rva: f,
                    va: self.va(f),
                    name: if outside {
                        self.label(f)
                    } else {
                        self.func_label(f)
                    },
                    outside,
                    hits,
                }
            })
            .collect();
        Ok((out, total, count))
    }

    /// RTTI classes whose demangled or mangled name contains `filter` (case-insensitive).
    pub fn rtti(
        &self,
        filter: Option<&str>,
        vtables: bool,
        slots: bool,
        limit: usize,
    ) -> Result<(Vec<RttiClass>, usize)> {
        let pat = like_escape(filter.unwrap_or(""));
        let mut st = self.conn.prepare(
            "SELECT td_rva, mangled, name FROM rtti_types WHERE name LIKE ?1 ESCAPE '\\' OR mangled LIKE ?1 ESCAPE '\\' ORDER BY name",
        )?;
        let all: Vec<(u32, String, String)> = st
            .query_map([pat], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let total = all.len();
        let mut out = Vec::new();
        for (td, mangled, name) in all.into_iter().take(limit) {
            out.push(self.class_record(td, mangled, name, vtables, slots)?);
        }
        Ok((out, total))
    }

    fn class_record(
        &self,
        td: u32,
        mangled: String,
        name: String,
        vtables: bool,
        slots: bool,
    ) -> Result<RttiClass> {
        {
            let mut bst = self.conn.prepare_cached(
                "SELECT b.base_td_rva, coalesce(t.name, printf('td_%x', b.base_td_rva)), b.mdisp, b.pdisp, b.vdisp, b.attributes FROM rtti_bases b LEFT JOIN rtti_types t ON t.td_rva=b.base_td_rva WHERE b.td_rva=?1 AND b.idx>0 ORDER BY b.idx",
            )?;
            let bases = bst
                .query_map([td], |r| {
                    Ok(RttiBase {
                        td_rva: r.get(0)?,
                        name: r.get(1)?,
                        mdisp: r.get(2)?,
                        pdisp: r.get(3)?,
                        vdisp: r.get(4)?,
                        attributes: r.get(5)?,
                    })
                })?
                .collect::<rusqlite::Result<_>>()?;
            let vts = if vtables {
                self.vtables_of(td, slots)?
            } else {
                Vec::new()
            };
            Ok(RttiClass {
                name,
                mangled,
                td_rva: td,
                bases,
                vtables: vts,
            })
        }
    }

    /// What `rva` is in RTTI or vtable data: a vtable or a slot inside one (with its class,
    /// when RTTI names it), the locator pointer before a vtable, a complete object locator or a
    /// type descriptor (with the class's vtables). Each vtable comes with its slot functions
    /// and where code installs it.
    pub fn rtti_at(&self, rva: u32) -> Result<Option<RttiLookup>> {
        let vt: Option<(u32, Option<u32>, u32, u32, String)> = self
            .conn
            .prepare_cached(
                "SELECT rva, td_rva, offset, slots, source FROM vtables WHERE rva<=?1+8 ORDER BY rva DESC LIMIT 2",
            )?
            .query_map([rva], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })?
            .collect::<rusqlite::Result<Vec<(u32, Option<u32>, u32, u32, String)>>>()?
            .into_iter()
            .find(|&(v, _, _, n, _)| {
                rva + 8 == v || (rva >= v && rva < v + 8 * n.max(1))
            });
        let lookup = |td: Option<u32>| -> Result<Option<RttiClass>> {
            let Some(td) = td else { return Ok(None) };
            let row: Option<(String, String)> = self
                .conn
                .prepare_cached("SELECT mangled, name FROM rtti_types WHERE td_rva=?1")?
                .query_row([td], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?;
            row.map(|(m, n)| self.class_record(td, m, n, true, false))
                .transpose()
        };
        let entry = |v: u32, o: u32, n: u32, source: String| -> Result<VtableLookup> {
            Ok(VtableLookup {
                source,
                vtable: self.vtable_info(v, o, n, true)?,
                installs: self.vtable_installs(v)?,
            })
        };
        if let Some((v, td, o, n, source)) = vt {
            let (kind, slot) = if rva + 8 == v {
                ("col_pointer", None)
            } else if rva == v {
                ("vtable", Some(0))
            } else {
                ("slot", Some((rva - v) / 8))
            };
            return Ok(Some(RttiLookup {
                rva,
                va: self.va(rva),
                kind: kind.into(),
                slot,
                class: lookup(td)?,
                vtables: vec![entry(v, o, n, source)?],
            }));
        }
        let td: Option<(u32, &str)> = self
            .conn
            .prepare_cached(
                "SELECT td_rva, 'type_descriptor' FROM rtti_types WHERE td_rva=?1 UNION ALL SELECT td_rva, 'col' FROM rtti_cols WHERE col_rva=?1",
            )?
            .query_row([rva], |r| {
                Ok((r.get(0)?, if r.get::<_, String>(1)? == "col" { "col" } else { "type_descriptor" }))
            })
            .optional()?;
        let Some((td, kind)) = td else {
            return Ok(None);
        };
        let class = lookup(Some(td))?;
        let mut vtables = Vec::new();
        let rows: Vec<(u32, u32, u32, String)> = self
            .conn
            .prepare_cached(
                "SELECT rva, offset, slots, source FROM vtables WHERE td_rva=?1 ORDER BY offset, rva",
            )?
            .query_map([td], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<rusqlite::Result<_>>()?;
        for (v, o, n, source) in rows {
            vtables.push(entry(v, o, n, source)?);
        }
        Ok(Some(RttiLookup {
            rva,
            va: self.va(rva),
            kind: kind.into(),
            slot: None,
            class,
            vtables,
        }))
    }

    pub fn vtables_of(&self, td: u32, slots: bool) -> Result<Vec<VtableInfo>> {
        let mut st = self.conn.prepare_cached(
            "SELECT rva, offset, slots FROM vtables WHERE td_rva=?1 ORDER BY offset, rva",
        )?;
        let rows: Vec<(u32, u32, u32)> = st
            .query_map([td], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let mut out = Vec::new();
        for (rva, offset, n) in rows {
            out.push(self.vtable_info(rva, offset, n, slots)?);
        }
        Ok(out)
    }

    fn vtable_info(&self, rva: u32, offset: u32, n: u32, slots: bool) -> Result<VtableInfo> {
        let mut sl = Vec::new();
        if slots {
            let mut st = self.conn.prepare_cached(
                "SELECT slot, func_rva FROM vtable_slots WHERE vtable_rva=?1 ORDER BY slot",
            )?;
            let rows: Vec<(u32, u32)> = st
                .query_map([rva], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            for (slot, f) in rows {
                sl.push(VtableSlot {
                    slot,
                    rva: f,
                    name: self.func_label(f),
                });
            }
        }
        Ok(VtableInfo {
            rva,
            va: self.va(rva),
            name: self.label(rva),
            offset,
            slot_count: n,
            slots: sl,
        })
    }

    /// The vtable starting at `rva`, if any.
    pub fn vtable_at(&self, rva: u32, slots: bool) -> Result<Option<VtableInfo>> {
        let row: Option<(u32, u32)> = self
            .conn
            .prepare_cached("SELECT offset, slots FROM vtables WHERE rva=?1")?
            .query_row([rva], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        row.map(|(o, n)| self.vtable_info(rva, o, n, slots))
            .transpose()
    }

    fn node_kind(&self, rva: u32) -> &'static str {
        if self.pe.iat_by_rva.contains_key(&rva) {
            "import"
        } else if self.function_at(rva).is_some_and(|f| f.kind == "thunk") {
            "thunk"
        } else {
            "function"
        }
    }

    /// Direct callees of a function: called/tail-jumped functions and imports called through the IAT.
    pub fn callees(&self, func: u32, collapse_thunks: bool) -> Result<Vec<(u32, String)>> {
        if let Some(FuncRow {
            kind,
            thunk_target: Some(t),
            ..
        }) = self.function_at(func)
            && kind == "thunk"
        {
            return Ok(vec![(t, "jmp".to_string())]);
        }
        let mut st = self.conn.prepare_cached(
            "SELECT to_rva, kind FROM xrefs WHERE from_func=?1 AND kind IN ('call','jmp','icall','ijmp') ORDER BY from_rva",
        )?;
        let rows: Vec<(u32, String)> = st
            .query_map([func], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for (to, kind) in rows {
            let target = match kind.as_str() {
                "icall" | "ijmp" => {
                    if !self.pe.iat_by_rva.contains_key(&to) {
                        continue;
                    }
                    to
                }
                _ => {
                    if self.function_at(to).is_none() || to == func {
                        continue;
                    }
                    if collapse_thunks {
                        self.thunk_final(to)
                    } else {
                        to
                    }
                }
            };
            if seen.insert(target) {
                out.push((target, kind));
            }
        }
        Ok(out)
    }

    /// Functions that call or tail-jump to `rva` (through thunks too when collapsing).
    pub fn callers(&self, rva: u32, collapse_thunks: bool) -> Result<Vec<(u32, String)>> {
        let mut targets = vec![rva];
        if collapse_thunks {
            targets.extend(self.thunks_to(rva));
        }
        let mut st = self.conn.prepare_cached(
            "SELECT DISTINCT from_func, kind FROM xrefs WHERE to_rva=?1 AND kind IN ('call','jmp','icall','ijmp') AND from_func IS NOT NULL",
        )?;
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for t in &targets {
            let rows: Vec<(u32, String)> = st
                .query_map([t], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            for (f, k) in rows {
                if collapse_thunks && targets.contains(&f) {
                    continue;
                }
                if seen.insert(f) {
                    out.push((f, k));
                }
            }
        }
        // Thunk functions themselves are callers when not collapsing.
        if !collapse_thunks {
            let mut ts = self.conn.prepare_cached(
                "SELECT rva FROM functions WHERE thunk_target=?1 AND kind='thunk'",
            )?;
            let thunks: Vec<u32> = ts
                .query_map([rva], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            for t in thunks {
                if seen.insert(t) {
                    out.push((t, "jmp".to_string()));
                }
            }
        }
        Ok(out)
    }

    /// Edges out of `func`: its direct callees, plus the methods of vtables it installs and the
    /// functions whose address it takes when `eo` asks for them.
    pub fn edges_out(
        &self,
        func: u32,
        collapse_thunks: bool,
        eo: &EdgeOptions,
    ) -> Result<Vec<Edge>> {
        let mut out: Vec<Edge> = self
            .callees(func, collapse_thunks)?
            .into_iter()
            .map(|(t, k)| (t, k, None))
            .collect();
        let fold = |t: u32| {
            if collapse_thunks {
                self.thunk_final(t)
            } else {
                t
            }
        };
        if eo.vtables {
            let mut st = self.conn.prepare_cached(
                "SELECT DISTINCT s.func_rva, s.vtable_rva, s.slot FROM vtable_installs i JOIN vtable_slots s ON s.vtable_rva=i.vtable_rva WHERE i.func_rva=?1 ORDER BY s.vtable_rva, s.slot",
            )?;
            let rows: Vec<(u32, u32, u32)> = st
                .query_map([func], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<rusqlite::Result<_>>()?;
            for (f, vt, slot) in rows {
                let detail = format!("{}+0x{:x}", self.label(vt), slot * 8);
                out.push((fold(f), "vtable".into(), Some(detail)));
            }
        }
        if eo.globals {
            for (t, g) in self.global_callees(func)? {
                out.push((fold(t), "global".into(), Some(self.data_label(g))));
            }
        }
        if eo.data_refs {
            let mut st = self.conn.prepare_cached(
                "SELECT DISTINCT x.to_rva, x.kind FROM xrefs x JOIN functions f ON f.rva=x.to_rva WHERE x.from_func=?1 AND x.kind IN ('lea','imm') AND x.to_rva<>?1",
            )?;
            let rows: Vec<(u32, String)> = st
                .query_map([func], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            for (t, k) in rows {
                out.push((fold(t), k, None));
            }
        }
        Ok(dedup_edges(out))
    }

    /// Edges into `rva`: its callers, plus the installers of vtables holding it and the
    /// functions taking its address when `eo` asks for them.
    pub fn edges_in(&self, rva: u32, collapse_thunks: bool, eo: &EdgeOptions) -> Result<Vec<Edge>> {
        let mut out: Vec<Edge> = self
            .callers(rva, collapse_thunks)?
            .into_iter()
            .map(|(f, k)| (f, k, None))
            .collect();
        let mut targets = vec![rva];
        if collapse_thunks {
            targets.extend(self.thunks_to(rva));
        }
        for &t in &targets {
            if eo.vtables {
                let mut st = self.conn.prepare_cached(
                    "SELECT DISTINCT i.func_rva, s.vtable_rva, s.slot FROM vtable_slots s JOIN vtable_installs i ON i.vtable_rva=s.vtable_rva WHERE s.func_rva=?1 ORDER BY i.func_rva",
                )?;
                let rows: Vec<(u32, u32, u32)> = st
                    .query_map([t], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                    .collect::<rusqlite::Result<_>>()?;
                for (f, vt, slot) in rows {
                    let detail = format!("{}+0x{:x}", self.label(vt), slot * 8);
                    out.push((f, "vtable".into(), Some(detail)));
                }
            }
            if eo.data_refs {
                let mut st = self.conn.prepare_cached(
                    "SELECT DISTINCT from_func, kind FROM xrefs WHERE to_rva=?1 AND kind IN ('lea','imm') AND from_func IS NOT NULL AND from_func<>?1",
                )?;
                let rows: Vec<(u32, String)> = st
                    .query_map([t], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<_>>()?;
                for (f, k) in rows {
                    out.push((f, k, None));
                }
            }
        }
        Ok(dedup_edges(out))
    }

    /// Breadth-first call graph around `root` up to `depth`, capped at `max_nodes` (0: unlimited).
    pub fn graph(
        &self,
        root: u32,
        depth: u32,
        dir: Direction,
        collapse_thunks: bool,
        max_nodes: usize,
        eo: &EdgeOptions,
    ) -> Result<Graph> {
        let root = if collapse_thunks {
            self.thunk_final(root)
        } else {
            root
        };
        let mut nodes: BTreeMap<u32, GraphNode> = BTreeMap::new();
        let mut edges: Vec<GraphEdge> = Vec::new();
        let mut edge_set = HashSet::new();
        let mut q = VecDeque::new();
        nodes.insert(root, self.graph_node(root, 0));
        q.push_back((root, 0u32));
        let mut truncated = false;
        let max_nodes = crate::walk_cap(max_nodes);
        while let Some((n, d)) = q.pop_front() {
            if d >= depth
                || self.pe.iat_by_rva.contains_key(&n)
                || (n != root && eo.stop.contains(&n))
            {
                continue;
            }
            let mut next: Vec<(u32, u32, u32, String, Option<String>)> = Vec::new();
            if matches!(dir, Direction::Callees | Direction::Both) {
                for (t, k, det) in self.edges_out(n, collapse_thunks, eo)? {
                    next.push((t, n, t, k, det));
                }
            }
            if matches!(dir, Direction::Callers | Direction::Both) {
                for (f, k, det) in self.edges_in(n, collapse_thunks, eo)? {
                    next.push((f, f, n, k, det));
                }
            }
            for (other, from, to, kind, detail) in next {
                if !nodes.contains_key(&other) {
                    if nodes.len() >= max_nodes {
                        truncated = true;
                        continue;
                    }
                    nodes.insert(other, self.graph_node(other, d + 1));
                    q.push_back((other, d + 1));
                }
                if edge_set.insert((from, to)) {
                    edges.push(GraphEdge {
                        from,
                        to,
                        kind,
                        detail,
                    });
                }
            }
        }
        Ok(Graph {
            root,
            nodes: nodes.into_values().collect(),
            edges,
            truncated,
        })
    }

    fn graph_node(&self, rva: u32, depth: u32) -> GraphNode {
        GraphNode {
            rva,
            va: self.va(rva),
            name: self.func_label(rva),
            kind: self.node_kind(rva).to_string(),
            depth,
            via: None,
        }
    }

    /// Shortest path `from -> ... -> to` over callees (thunks collapsed) and the edges `eo`
    /// adds, up to `max_depth` hops, never leaving an `eo.stop` function. A `to` outside every
    /// function is data: the path ends at the nearest function that reads, writes or takes the
    /// address of it, then one more hop to it (`via` `read`/`write`/`lea`/`imm` and the site).
    pub fn path(
        &self,
        from: u32,
        to: u32,
        max_depth: u32,
        max_visit: usize,
        eo: &EdgeOptions,
    ) -> Result<Option<Vec<GraphNode>>> {
        let _snapshot = self.read_snapshot()?;
        let from = self.thunk_final(from);
        if self.function_containing(to).is_some() || self.pe.iat_by_rva.contains_key(&to) {
            let to = self.thunk_final(to);
            let prev = self.reach_tree(from, max_depth, max_visit, eo, &|f| f == to)?;
            return Ok(self.tree_path(&prev, from, to));
        }
        // The functions touching the data, by their first site.
        let mut access: HashMap<u32, (u32, String)> = HashMap::new();
        let rows: Vec<(u32, String, u32)> = self
            .conn
            .prepare_cached(
                "SELECT from_rva, kind, from_func FROM xrefs WHERE to_rva=?1 AND from_func IS NOT NULL \
                 AND kind IN ('read','write','lea','imm') ORDER BY from_rva",
            )?
            .query_map([to], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        for (site, kind, f) in rows {
            access.entry(self.thunk_final(f)).or_insert((site, kind));
        }
        if access.is_empty() || max_depth == 0 {
            return Ok(None);
        }
        let prev = self.reach_tree(from, max_depth - 1, max_visit, eo, &|f| {
            access.contains_key(&f)
        })?;
        // The accessor reached first is the one breadth-first stopped at.
        let Some(&last) = access
            .keys()
            .filter(|f| prev.contains_key(f))
            .min_by_key(|&&f| {
                (
                    self.tree_path(&prev, from, f)
                        .map_or(usize::MAX, |p| p.len()),
                    f,
                )
            })
        else {
            return Ok(None);
        };
        let Some(mut nodes) = self.tree_path(&prev, from, last) else {
            return Ok(None);
        };
        let (site, kind) = &access[&last];
        nodes.push(GraphNode {
            rva: to,
            va: self.va(to),
            name: self.data_label(to),
            kind: "data".into(),
            depth: nodes.len() as u32,
            via: Some(format!("{kind} at {}", self.site_label(last, *site))),
        });
        Ok(Some(nodes))
    }

    /// Breadth-first from `from` over `edges_out` (thunks collapsed): every function reached,
    /// with the function it was first reached from and how. Stops once `until` is reached.
    ///
    /// With `eo.vtables`, methods are reached by dispatch, not by installation (rapid type
    /// analysis): a vtable is live once an expanded function installs it, and a virtual call
    /// site `[vptr+slot*8]` in an expanded function reaches that slot of every live vtable,
    /// whichever of the two was expanded first. The edge leaves the function holding the call
    /// site and names the vtable slot, the site and the installer.
    fn reach_tree(
        &self,
        from: u32,
        max_depth: u32,
        max_visit: usize,
        eo: &EdgeOptions,
        until: &dyn Fn(u32) -> bool,
    ) -> Result<HashMap<u32, (u32, String)>> {
        let calls = EdgeOptions {
            vtables: false,
            ..eo.clone()
        };
        let mut prev: HashMap<u32, (u32, String)> = HashMap::new();
        let mut q = VecDeque::new();
        q.push_back((from, 0u32));
        prev.insert(from, (from, String::new()));
        // Live vtables, their `(vtable, first installer, method)` by slot, and the virtual call
        // sites `(function, site)` of expanded functions by slot.
        let mut live: HashSet<u32> = HashSet::new();
        let mut methods: HashMap<u32, Vec<(u32, u32, u32)>> = HashMap::new();
        let mut sites: HashMap<u32, Vec<(u32, u32)>> = HashMap::new();
        while let Some((n, d)) = q.pop_front() {
            if until(n) {
                break;
            }
            if d >= max_depth || prev.len() > max_visit || (n != from && eo.stop.contains(&n)) {
                continue;
            }
            let mut next: Vec<(u32, u32, String)> = self
                .edges_out(n, true, &calls)?
                .into_iter()
                .map(|(c, kind, detail)| {
                    let via = match detail {
                        Some(d) => format!("{kind} {d}"),
                        None => kind,
                    };
                    (n, c, via)
                })
                .collect();
            if eo.vtables {
                let dispatch =
                    |(f, site): (u32, u32), (vt, inst): (u32, u32), slot: u32, m: u32| {
                        let via = format!(
                            "vtable {}+0x{:x} at {}, installed by {}",
                            self.label(vt),
                            slot * 8,
                            self.site_label(f, site),
                            self.func_label(inst),
                        );
                        (f, self.thunk_final(m), via)
                    };
                for vt in self.installed_vtables(n)? {
                    if !live.insert(vt) {
                        continue;
                    }
                    for (slot, m) in self.vtable_methods(vt)? {
                        methods.entry(slot).or_default().push((vt, n, m));
                        for &at in sites.get(&slot).into_iter().flatten() {
                            next.push(dispatch(at, (vt, n), slot, m));
                        }
                    }
                }
                for (site, slot) in self.vcall_slots(n)? {
                    sites.entry(slot).or_default().push((n, site));
                    for &(vt, inst, m) in methods.get(&slot).into_iter().flatten() {
                        next.push(dispatch((n, site), (vt, inst), slot, m));
                    }
                }
            }
            for (f, c, via) in next {
                if let std::collections::hash_map::Entry::Vacant(e) = prev.entry(c) {
                    e.insert((f, via));
                    q.push_back((c, d + 1));
                }
            }
        }
        Ok(prev)
    }

    /// The vtables `func` installs.
    fn installed_vtables(&self, func: u32) -> Result<Vec<u32>> {
        Ok(self
            .conn
            .prepare_cached(
                "SELECT DISTINCT vtable_rva FROM vtable_installs WHERE func_rva=?1 ORDER BY vtable_rva",
            )?
            .query_map([func], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }

    /// `(slot, method)` for each slot of a vtable.
    fn vtable_methods(&self, vt: u32) -> Result<Vec<(u32, u32)>> {
        Ok(self
            .conn
            .prepare_cached(
                "SELECT slot, func_rva FROM vtable_slots WHERE vtable_rva=?1 ORDER BY slot",
            )?
            .query_map([vt], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?)
    }

    /// `(site, slot)` for each virtual call or jump in `func`: `[reg+slot*8]` through a register
    /// other than the stack pointer, also when guard-dispatched.
    fn vcall_slots(&self, func: u32) -> Result<Vec<(u32, u32)>> {
        let rows: Vec<(u32, i64)> = self
            .conn
            .prepare_cached(
                "SELECT rva, disp FROM icalls WHERE func_rva=?1 AND form IN ('mem','dispatch_mem') \
                 AND idx IS NULL AND base<>'rsp' ORDER BY rva",
            )?
            .query_map([func], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows
            .into_iter()
            .filter(|&(_, d)| d >= 0 && d % 8 == 0)
            .filter_map(|(site, d)| Some((site, u32::try_from(d / 8).ok()?)))
            .collect())
    }

    /// The path from `from` to `to` in a `reach_tree`, each node after the first with `via`.
    fn tree_path(
        &self,
        prev: &HashMap<u32, (u32, String)>,
        from: u32,
        to: u32,
    ) -> Option<Vec<GraphNode>> {
        if !prev.contains_key(&to) {
            return None;
        }
        let mut chain = vec![to];
        let mut cur = to;
        while cur != from {
            cur = prev[&cur].0;
            chain.push(cur);
        }
        chain.reverse();
        Some(
            chain
                .iter()
                .enumerate()
                .map(|(i, &r)| {
                    let mut node = self.graph_node(r, i as u32);
                    if i > 0 {
                        node.via = Some(prev[&r].1.clone());
                    }
                    node
                })
                .collect(),
        )
    }

    /// How `from` reaches each target: by calls alone (`direct`), only through a virtual call
    /// into a vtable that reached code installs (`vtable`, see `reach_tree`), only through a
    /// function pointer stored in a global (`global`), only once function addresses it takes
    /// are followed (`callback`: registrations, function tables), or not within `max_depth`
    /// (`none`). Each target gets the shortest path of its most direct kind.
    pub fn reachable(
        &self,
        from: u32,
        targets: &[u32],
        max_depth: u32,
        max_visit: usize,
        stop: &HashSet<u32>,
    ) -> Result<Vec<Reach>> {
        let _snapshot = self.read_snapshot()?;
        let from = self.thunk_final(from);
        let given = targets;
        let targets: Vec<u32> = targets.iter().map(|&t| self.thunk_final(t)).collect();
        let mut found: Vec<Option<(String, Vec<GraphNode>)>> = vec![None; targets.len()];
        for (how, vtables, globals, data_refs) in [
            ("direct", false, false, false),
            ("vtable", true, false, false),
            ("global", true, true, false),
            ("callback", true, true, true),
        ] {
            if found.iter().all(Option::is_some) {
                break;
            }
            let eo = EdgeOptions {
                vtables,
                globals,
                data_refs,
                stop: stop.clone(),
            };
            let prev = self.reach_tree(from, max_depth, max_visit, &eo, &|_| false)?;
            for (i, &t) in targets.iter().enumerate() {
                if found[i].is_some() {
                    continue;
                }
                if let Some(p) = self.tree_path(&prev, from, t) {
                    // The shortest path with more edge kinds may not need the newest kind:
                    // name it by the least direct edge it takes.
                    let uses = |k: &[&str]| {
                        p.iter().any(|n| {
                            n.via
                                .as_deref()
                                .and_then(|v| v.split(' ').next())
                                .is_some_and(|v| k.contains(&v))
                        })
                    };
                    let how = if uses(&["lea", "imm"]) {
                        "callback"
                    } else if uses(&["global"]) {
                        "global"
                    } else if uses(&["vtable"]) {
                        "vtable"
                    } else {
                        how
                    };
                    found[i] = Some((how.to_string(), p));
                }
            }
        }
        Ok(targets
            .iter()
            .zip(given)
            .zip(found)
            .map(|((&t, &g), f)| {
                let (how, path) = match f {
                    Some((h, p)) => (h, Some(p)),
                    None => ("none".to_string(), None),
                };
                Reach {
                    to: g,
                    thunk_to: (t != g).then_some(t),
                    va: self.va(t),
                    name: self.func_label(t),
                    how,
                    path,
                }
            })
            .collect())
    }
}

/// Keep the first edge to each function.
fn dedup_edges(edges: Vec<Edge>) -> Vec<Edge> {
    let mut seen = HashSet::new();
    edges.into_iter().filter(|e| seen.insert(e.0)).collect()
}

fn user_symbol_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<UserSymbol> {
    Ok(UserSymbol {
        rva: r.get(0)?,
        name: r.get(1)?,
        signature: r.get(2)?,
        comment: r.get(3)?,
        provenance: r.get(4)?,
        confidence: r.get(5)?,
        updated_at: r.get(6)?,
    })
}
