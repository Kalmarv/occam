//! Index facts for indirect calls: which vtables (RTTI or stripped) hold which functions, where
//! code installs each vtable into an object, and the indirect call sites by displacement.

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::db::BinDb;

/// The function in one vtable's slot.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SlotTarget {
    pub vtable_rva: u32,
    pub vtable: String,
    /// `rtti` or `stripped`.
    pub source: String,
    pub slot: u32,
    pub func_rva: u32,
    pub func: String,
}

/// A store of a vtable's address into an object.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VtableInstall {
    pub vtable_rva: u32,
    pub rva: u32,
    pub va: u64,
    pub func_rva: u32,
    /// The site as `function+0xoff`.
    pub at: String,
    /// The object register (`rip` for a global object at RVA `disp`).
    pub base: String,
    pub disp: i64,
    /// `[rsi+0x8]`, or the global object's label.
    pub object: String,
}

/// An indirect call or jump not through a RIP-relative slot.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IcallSite {
    pub rva: u32,
    pub va: u64,
    pub func_rva: u32,
    pub at: String,
    /// `call` or `jmp`.
    pub kind: String,
    /// `mem` (`call [base+idx*scale+disp]`) or `reg` (`call base`), prefixed with `dispatch_` for guard dispatch.
    pub form: String,
    pub base: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idx: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disp: Option<i64>,
}

impl BinDb {
    fn install_object(&self, base: &str, disp: i64) -> String {
        if base == "rip" {
            self.data_label(disp as u32)
        } else if disp == 0 {
            format!("[{base}]")
        } else if disp < 0 {
            format!("[{base}-0x{:x}]", disp.unsigned_abs())
        } else {
            format!("[{base}+0x{disp:x}]")
        }
    }

    pub(crate) fn site_label(&self, func: u32, rva: u32) -> String {
        let n = self.func_label(func);
        if rva == func {
            n
        } else {
            format!("{n}+0x{:x}", rva - func)
        }
    }

    /// Whether an indexed vtable (RTTI or stripped) starts at `rva`.
    pub fn is_vtable(&self, rva: u32) -> Result<bool> {
        Ok(self
            .conn
            .prepare_cached("SELECT 1 FROM vtables WHERE rva=?1")?
            .exists([rva])?)
    }

    /// Every vtable with a slot `slot`, and the function there.
    pub fn slot_targets(&self, slot: u32) -> Result<Vec<SlotTarget>> {
        let mut st = self.conn.prepare_cached(
            "SELECT s.vtable_rva, v.source, s.func_rva FROM vtable_slots s JOIN vtables v ON v.rva=s.vtable_rva WHERE s.slot=?1 ORDER BY s.func_rva, s.vtable_rva",
        )?;
        let rows: Vec<(u32, String, u32)> = st
            .query_map([slot], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows
            .into_iter()
            .map(|(vt, source, f)| self.slot_target(vt, source, slot, f))
            .collect())
    }

    /// The function in slot `slot` of the vtable at `vtable`, if it has one.
    pub fn slot_of(&self, vtable: u32, slot: u32) -> Result<Option<SlotTarget>> {
        let mut st = self.conn.prepare_cached(
            "SELECT v.source, s.func_rva FROM vtable_slots s JOIN vtables v ON v.rva=s.vtable_rva WHERE s.vtable_rva=?1 AND s.slot=?2",
        )?;
        let row: Option<(String, u32)> = st
            .query_map(rusqlite::params![vtable, slot], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?
            .next()
            .transpose()?;
        Ok(row.map(|(source, f)| self.slot_target(vtable, source, slot, f)))
    }

    fn slot_target(&self, vt: u32, source: String, slot: u32, f: u32) -> SlotTarget {
        SlotTarget {
            vtable_rva: vt,
            vtable: self.label(vt),
            source,
            slot,
            func_rva: f,
            func: self.func_label(f),
        }
    }

    /// The vtables and slots that hold `func`.
    pub fn vtable_slots_of(&self, func: u32) -> Result<Vec<SlotTarget>> {
        let mut st = self.conn.prepare_cached(
            "SELECT s.vtable_rva, v.source, s.slot FROM vtable_slots s JOIN vtables v ON v.rva=s.vtable_rva WHERE s.func_rva=?1 ORDER BY s.vtable_rva, s.slot",
        )?;
        let rows: Vec<(u32, String, u32)> = st
            .query_map([func], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows
            .into_iter()
            .map(|(vt, source, slot)| self.slot_target(vt, source, slot, func))
            .collect())
    }

    /// Where code stores the vtable at `vtable` into an object.
    pub fn vtable_installs(&self, vtable: u32) -> Result<Vec<VtableInstall>> {
        let mut st = self.conn.prepare_cached(
            "SELECT rva, func_rva, base, disp FROM vtable_installs WHERE vtable_rva=?1 ORDER BY rva",
        )?;
        let rows: Vec<(u32, u32, String, i64)> = st
            .query_map([vtable], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows
            .into_iter()
            .map(|(rva, func, base, disp)| VtableInstall {
                vtable_rva: vtable,
                rva,
                va: self.va(rva),
                func_rva: func,
                at: self.site_label(func, rva),
                object: self.install_object(&base, disp),
                base,
                disp,
            })
            .collect())
    }

    /// The vtables a function installs.
    pub fn installs_in(&self, func: u32) -> Result<Vec<VtableInstall>> {
        let mut st = self.conn.prepare_cached(
            "SELECT vtable_rva, rva, base, disp FROM vtable_installs WHERE func_rva=?1 ORDER BY rva",
        )?;
        let rows: Vec<(u32, u32, String, i64)> = st
            .query_map([func], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows
            .into_iter()
            .map(|(vt, rva, base, disp)| VtableInstall {
                vtable_rva: vt,
                rva,
                va: self.va(rva),
                func_rva: func,
                at: self.site_label(func, rva),
                object: self.install_object(&base, disp),
                base,
                disp,
            })
            .collect())
    }

    /// Indirect call and jump sites `[base+disp]` with this displacement. Returns `(sites, total)`.
    pub fn icall_sites(&self, disp: i64, limit: usize) -> Result<(Vec<IcallSite>, usize)> {
        let total: i64 = self.conn.query_row(
            "SELECT count(*) FROM icalls WHERE disp=?1 AND form IN ('mem','dispatch_mem') AND idx IS NULL AND base<>'rsp'",
            [disp],
            |r| r.get(0),
        )?;
        let mut st = self.conn.prepare_cached(
            "SELECT rva FROM icalls WHERE disp=?1 AND form IN ('mem','dispatch_mem') AND idx IS NULL AND base<>'rsp' ORDER BY rva LIMIT ?2",
        )?;
        let rvas: Vec<u32> = st
            .query_map(
                rusqlite::params![disp, i64::try_from(limit).unwrap_or(i64::MAX)],
                |r| r.get(0),
            )?
            .collect::<rusqlite::Result<_>>()?;
        let mut out = Vec::new();
        for rva in rvas {
            if let Some(s) = self.icall_site(rva)? {
                out.push(s);
            }
        }
        Ok((out, total as usize))
    }

    /// The indexed indirect call or jump at `rva`.
    pub fn icall_site(&self, rva: u32) -> Result<Option<IcallSite>> {
        let mut st = self.conn.prepare_cached(
            "SELECT func_rva, kind, form, base, idx, disp FROM icalls WHERE rva=?1",
        )?;
        type Row = (u32, String, String, String, Option<String>, Option<i64>);
        let row: Option<Row> = st
            .query_map([rva], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })?
            .next()
            .transpose()?;
        Ok(row.map(|(func, kind, form, base, idx, disp)| IcallSite {
            rva,
            va: self.va(rva),
            func_rva: func,
            at: self.site_label(func, rva),
            kind,
            form,
            base,
            idx,
            disp,
        }))
    }
}
