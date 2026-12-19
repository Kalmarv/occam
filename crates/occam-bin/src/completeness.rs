//! Where a set of functions leaves the direct call graph (`impact`, `split-imports`): edges a
//! walk over direct calls does not follow, so an empty result over the set is no proof that
//! nothing happens beyond it.
//!
//! - `unresolved_indirect_calls`: `call reg` (also guard-dispatched) and calls through a
//!   function pointer in a writable global.
//! - `table_dispatches`: `call [reg+disp]` (a vtable slot or a function-pointer member) and
//!   `call [reg+idx*scale+disp]` (a function table indexed at run time).
//! - `tail_jumps`: indirect `jmp` that leaves the function (switch jumps with a decoded table
//!   are not counted) and tail jumps through a writable global.
//! - `callback_escapes`: the address of a function outside the set taken by `lea` or an
//!   absolute immediate (registered as a callback, queued as a job, stored in a table).

use std::collections::HashSet;

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::db::BinDb;
use crate::deps::writable;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IndirectSite {
    pub rva: u32,
    pub va: u64,
    pub func_rva: u32,
    pub at: String,
    /// The form: `call rax`, `call [rax+0x18]`, `call [rcx+rax*8+0x10]`, `call through
    /// DAT_x`, `&FUN_x`.
    pub detail: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct IndirectSites {
    pub count: usize,
    /// The first sites in address order, up to the limit asked for.
    pub sites: Vec<IndirectSite>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Completeness {
    /// No indirect edge of any kind leaves the set.
    pub complete: bool,
    pub unresolved_indirect_calls: IndirectSites,
    pub table_dispatches: IndirectSites,
    pub tail_jumps: IndirectSites,
    pub callback_escapes: IndirectSites,
}

impl Completeness {
    /// Indirect edges of every kind.
    pub fn total(&self) -> usize {
        self.unresolved_indirect_calls.count
            + self.table_dispatches.count
            + self.tail_jumps.count
            + self.callback_escapes.count
    }

    /// `3 unresolved indirect call(s), 1 table dispatch(es), ...`, the non-empty kinds only.
    pub fn summary(&self) -> String {
        let parts: Vec<String> = [
            (
                self.unresolved_indirect_calls.count,
                "unresolved indirect call(s)",
            ),
            (self.table_dispatches.count, "vtable/table dispatch(es)"),
            (self.tail_jumps.count, "indirect tail jump(s)"),
            (self.callback_escapes.count, "callback escape(s)"),
        ]
        .into_iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, what)| format!("{n} {what}"))
        .collect();
        parts.join(", ")
    }
}

fn mem_form(base: &str, idx: Option<&str>, scale: Option<u32>, disp: Option<i64>) -> String {
    let mut s = base.to_string();
    if let Some(i) = idx {
        s.push('+');
        s.push_str(i);
        if let Some(sc) = scale.filter(|&sc| sc > 1) {
            s.push_str(&format!("*{sc}"));
        }
    }
    match disp.unwrap_or(0) {
        0 => {}
        d if d > 0 => s.push_str(&format!("+0x{d:x}")),
        d => s.push_str(&format!("-0x{:x}", d.unsigned_abs())),
    }
    format!("[{s}]")
}

impl BinDb {
    /// The indirect edges leaving `funcs`, with up to `limit` sites listed per kind.
    pub fn completeness(&self, funcs: &HashSet<u32>, limit: usize) -> Result<Completeness> {
        let mut c = Completeness::default();
        let push = |list: &mut IndirectSites, site: IndirectSite| {
            list.count += 1;
            list.sites.push(site);
        };
        let switches: HashSet<u32> = self
            .conn
            .prepare_cached("SELECT jmp_rva FROM jump_tables")?
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let mut icall_sites: HashSet<u32> = HashSet::new();
        {
            let mut st = self.conn.prepare_cached(
                "SELECT rva, func_rva, kind, form, base, idx, scale, disp FROM icalls ORDER BY rva",
            )?;
            let rows = st.query_map([], |r| {
                Ok((
                    r.get::<_, u32>(0)?,
                    r.get::<_, u32>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<u32>>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                ))
            })?;
            for row in rows {
                let (rva, func, kind, form, base, idx, scale, disp) = row?;
                if !funcs.contains(&func) || switches.contains(&rva) {
                    continue;
                }
                icall_sites.insert(rva);
                let mem = form.ends_with("mem");
                let operand = if mem {
                    mem_form(&base, idx.as_deref(), scale, disp)
                } else {
                    base.clone()
                };
                let dispatch = if form.starts_with("dispatch") {
                    " (guard dispatch)"
                } else {
                    ""
                };
                let site = IndirectSite {
                    rva,
                    va: self.va(rva),
                    func_rva: func,
                    at: self.site_label(func, rva),
                    detail: format!("{kind} {operand}{dispatch}"),
                };
                let list = if kind == "jmp" {
                    &mut c.tail_jumps
                } else if mem {
                    &mut c.table_dispatches
                } else {
                    &mut c.unresolved_indirect_calls
                };
                push(list, site);
            }
        }
        let mut st = self.conn.prepare_cached(
            "SELECT x.from_rva, x.to_rva, x.kind, f.rva IS NOT NULL FROM xrefs x \
             LEFT JOIN functions f ON f.rva = x.to_rva \
             WHERE x.from_func = ?1 AND x.kind IN ('icall','ijmp','lea','imm') ORDER BY x.from_rva",
        )?;
        let mut sorted: Vec<u32> = funcs.iter().copied().collect();
        sorted.sort_unstable();
        for &f in &sorted {
            let rows: Vec<(u32, u32, String, bool)> = st
                .query_map([f], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<rusqlite::Result<_>>()?;
            for (from, to, kind, is_fn) in rows {
                let site = |detail: String| IndirectSite {
                    rva: from,
                    va: self.va(from),
                    func_rva: f,
                    at: self.site_label(f, from),
                    detail,
                };
                match kind.as_str() {
                    "icall" | "ijmp" => {
                        if icall_sites.contains(&from)
                            || self.pe.iat_by_rva.contains_key(&to)
                            || !writable(&self.pe, to)
                        {
                            continue;
                        }
                        let (verb, list) = if kind == "icall" {
                            ("call", &mut c.unresolved_indirect_calls)
                        } else {
                            ("jmp", &mut c.tail_jumps)
                        };
                        push(
                            list,
                            site(format!("{verb} through {}", self.data_label(to))),
                        );
                    }
                    _ if is_fn && !funcs.contains(&to) => {
                        push(
                            &mut c.callback_escapes,
                            site(format!("&{}", self.func_label(to))),
                        );
                    }
                    _ => {}
                }
            }
        }
        for list in [
            &mut c.unresolved_indirect_calls,
            &mut c.table_dispatches,
            &mut c.tail_jumps,
            &mut c.callback_escapes,
        ] {
            list.sites.sort_by_key(|s| s.rva);
            list.sites.truncate(limit);
        }
        c.complete = c.total() == 0;
        Ok(c)
    }
}
