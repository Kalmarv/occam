//! MSVC x64 RTTI: complete object locators, type descriptors, class hierarchy descriptors and
//! vtables with their slot tables.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::msvc::demangle_type_descriptor;
use crate::pe::PeBinary;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RttiType {
    pub td_rva: u32,
    pub mangled: String,
    pub name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Col {
    pub rva: u32,
    pub td_rva: u32,
    pub chd_rva: u32,
    pub offset: u32,
    pub cd_offset: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BaseClass {
    pub td_rva: u32,
    pub idx: u32,
    pub base_td_rva: u32,
    pub mdisp: i32,
    pub pdisp: i32,
    pub vdisp: i32,
    pub attributes: u32,
    pub num_contained: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Vtable {
    pub rva: u32,
    pub col_rva: u32,
    pub td_rva: u32,
    pub class: String,
    pub offset: u32,
    pub slots: Vec<u32>,
}

#[derive(Default)]
pub struct Rtti {
    pub types: BTreeMap<u32, RttiType>,
    pub cols: BTreeMap<u32, Col>,
    pub bases: Vec<BaseClass>,
    pub vtables: Vec<Vtable>,
}

const MAX_NAME: usize = 4096;

impl Rtti {
    pub fn class_name(&self, td: u32) -> String {
        self.types
            .get(&td)
            .map(|t| t.name.clone())
            .unwrap_or_else(|| format!("td_{td:x}"))
    }

    /// Symbol name for a vtable: `Class::vftable`, or `Class::vftable{for Base}` for secondary ones.
    pub fn vtable_name(&self, vt: &Vtable) -> String {
        if vt.offset == 0 {
            return format!("{}::vftable", vt.class);
        }
        let base = self
            .bases
            .iter()
            .find(|b| b.td_rva == vt.td_rva && b.idx > 0 && b.mdisp as i64 == vt.offset as i64)
            .map(|b| self.class_name(b.base_td_rva));
        match base {
            Some(b) => format!("{}::vftable{{for {b}}}", vt.class),
            None => format!("{}::vftable@0x{:x}", vt.class, vt.offset),
        }
    }

    /// `Class::vfN` names for functions that sit in exactly one class family's primary vtables:
    /// when several classes share a slot function, the one that is a base of all the others wins.
    pub fn virtual_function_names(&self) -> Vec<(u32, String)> {
        let mut bases_of: HashMap<u32, HashSet<u32>> = HashMap::new();
        for b in &self.bases {
            if b.idx > 0 {
                bases_of.entry(b.td_rva).or_default().insert(b.base_td_rva);
            }
        }
        let mut owners: BTreeMap<u32, Vec<(u32, usize)>> = BTreeMap::new();
        for vt in self.vtables.iter().filter(|v| v.offset == 0) {
            for (slot, &f) in vt.slots.iter().enumerate() {
                owners.entry(f).or_default().push((vt.td_rva, slot));
            }
        }
        let mut out = Vec::new();
        for (func, mut list) in owners {
            list.sort_unstable();
            list.dedup();
            let pick = list.iter().find(|(td, _)| {
                list.iter()
                    .all(|(o, _)| o == td || bases_of.get(o).is_some_and(|s| s.contains(td)))
            });
            if let Some(&(td, slot)) = pick {
                out.push((func, format!("{}::vf{slot}", self.class_name(td))));
            }
        }
        out
    }
}

fn type_at(pe: &PeBinary, td: u32, name_off: u32) -> Option<RttiType> {
    let raw = pe.read_cstr(td.checked_add(name_off)?, MAX_NAME)?;
    if !raw.starts_with(b".?A") || !raw.iter().all(|c| c.is_ascii_graphic()) {
        return None;
    }
    let mangled = std::str::from_utf8(raw).ok()?.to_string();
    let name = demangle_type_descriptor(&mangled).unwrap_or_else(|| mangled.clone());
    Some(RttiType {
        td_rva: td,
        mangled,
        name,
    })
}

/// Find type descriptors, complete object locators and class hierarchies (x64 RVA-based RTTI).
pub fn scan(pe: &PeBinary) -> Rtti {
    let mut rtti = Rtti::default();
    let name_off: u32 = if pe.is_64 { 16 } else { 8 };
    let ptr_align = if pe.is_64 { 8 } else { 4 };
    for sec in pe.sections.iter().filter(|s| PeBinary::is_data(s)) {
        let bytes = pe.section_bytes(sec);
        // Type descriptors: `.?A` names at the descriptor's name offset.
        let mut i = 0;
        while let Some(pos) = find(&bytes[i..], b".?A") {
            let at = i + pos;
            i = at + 3;
            let rva = sec.virtual_address + at as u32;
            if rva < name_off || !(rva - name_off).is_multiple_of(ptr_align) {
                continue;
            }
            let td = rva - name_off;
            if let Some(t) = type_at(pe, td, name_off) {
                rtti.types.insert(td, t);
            }
        }
        if !pe.is_64 {
            continue;
        }
        // Complete object locators: signature 1 and pSelf == own RVA.
        let mut p = 0usize;
        while p + 24 <= bytes.len() {
            let sig = u32::from_le_bytes(bytes[p..p + 4].try_into().unwrap());
            if sig == 1 {
                let self_rva = u32::from_le_bytes(bytes[p + 20..p + 24].try_into().unwrap());
                let rva = sec.virtual_address + p as u32;
                if self_rva == rva {
                    let rd =
                        |o: usize| u32::from_le_bytes(bytes[p + o..p + o + 4].try_into().unwrap());
                    let col = Col {
                        rva,
                        offset: rd(4),
                        cd_offset: rd(8),
                        td_rva: rd(12),
                        chd_rva: rd(16),
                    };
                    if !rtti.types.contains_key(&col.td_rva)
                        && let Some(t) = type_at(pe, col.td_rva, name_off)
                    {
                        rtti.types.insert(col.td_rva, t);
                    }
                    if rtti.types.contains_key(&col.td_rva) {
                        rtti.cols.insert(rva, col);
                    }
                }
            }
            p += 4;
        }
    }
    // Class hierarchies, once per class.
    let mut done = HashSet::new();
    let cols: Vec<(u32, u32)> = rtti.cols.values().map(|c| (c.td_rva, c.chd_rva)).collect();
    for (td, chd) in cols {
        if !done.insert(td) {
            continue;
        }
        let (Some(n), Some(bca)) = (pe.read_u32(chd + 8), pe.read_u32(chd + 12)) else {
            continue;
        };
        if n == 0 || n > 4096 {
            continue;
        }
        for idx in 0..n {
            let Some(bcd) = pe.read_u32(bca + idx * 4) else {
                break;
            };
            let rd = |o: u32| pe.read_u32(bcd + o);
            let (Some(base_td), Some(num), Some(m), Some(pd), Some(vd), Some(attr)) =
                (rd(0), rd(4), rd(8), rd(12), rd(16), rd(20))
            else {
                break;
            };
            if let std::collections::btree_map::Entry::Vacant(e) = rtti.types.entry(base_td) {
                match type_at(pe, base_td, name_off) {
                    Some(t) => {
                        e.insert(t);
                    }
                    None => break,
                }
            }
            rtti.bases.push(BaseClass {
                td_rva: td,
                idx,
                base_td_rva: base_td,
                mdisp: m as i32,
                pdisp: pd as i32,
                vdisp: vd as i32,
                attributes: attr,
                num_contained: num,
            });
        }
    }
    rtti
}

/// Build vtables from the locations of aligned pointers to COLs (`meta` slot = vtable - 8).
/// `col_refs` holds `(location_rva, col_rva)`; `is_col_ref` tells whether a location holds one.
pub fn build_vtables(pe: &PeBinary, rtti: &mut Rtti, col_refs: &[(u32, u32)]) {
    let refs: HashSet<u32> = col_refs.iter().map(|(loc, _)| *loc).collect();
    let mut vts = Vec::new();
    for &(loc, col_rva) in col_refs {
        let Some(col) = rtti.cols.get(&col_rva) else {
            continue;
        };
        let start = loc + 8;
        let mut slots = Vec::new();
        let mut at = start;
        while slots.len() < 8192 {
            if refs.contains(&at) {
                break;
            }
            let Some(v) = pe.read_u64(at) else { break };
            let Some(f) = pe.ptr_to_rva(v) else { break };
            if !pe.is_exec_rva(f) {
                break;
            }
            slots.push(f);
            at += 8;
        }
        vts.push(Vtable {
            rva: start,
            col_rva,
            td_rva: col.td_rva,
            class: rtti.class_name(col.td_rva),
            offset: col.offset,
            slots,
        });
    }
    vts.sort_by_key(|v| v.rva);
    vts.dedup_by_key(|v| v.rva);
    rtti.vtables = vts;
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    let first = needle[0];
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        let pos = hay[i..hay.len() - needle.len() + 1]
            .iter()
            .position(|&b| b == first)?;
        let at = i + pos;
        if &hay[at..at + needle.len()] == needle {
            return Some(at);
        }
        i = at + 1;
    }
    None
}
