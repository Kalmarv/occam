//! What removing functions leaves unset (`occam bin impact`): the globals that only the cut
//! functions write (or take the address of), that only they set nonzero (code outside only
//! clears them), or that only they set to a value code outside waits for, and how code outside
//! reads them: inside a loop, inside a loop that waits (`Sleep`, `WaitFor...`, `pause`),
//! loaded and dereferenced as a pointer, called through, or compared with a constant.
//!
//! Writes and reads are byte ranges, made directly or through a pointer to the global (see
//! [`crate::pointers`]), so a field written through `&g` matches a read of `[g+8]`; the cut's
//! overlapping writes form one object.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use anyhow::Result;
use iced_x86::{
    FlowControl, Formatter, Instruction, InstructionInfoFactory, IntelFormatter, Mnemonic,
    OpAccess, OpKind, Register,
};
use serde::{Deserialize, Serialize};

use crate::completeness::Completeness;
use crate::db::BinDb;
use crate::deps::writable;
use crate::getters::Getter;
use crate::pointers::{Base, Body, MemUse, Origin, Pointers, TableReach, covers, element};
use crate::query::EdgeOptions;

#[derive(Clone, Debug)]
pub struct ImpactOptions {
    /// Cut only the given functions, not also the functions only they call.
    pub exact: bool,
    /// Cut everything the given functions reach to this depth (direct calls, vtables they
    /// install, function addresses they take), shared or not.
    pub reach: Option<u32>,
    /// Functions never cut or walked into (shared helpers), unless given.
    pub stop: Vec<u32>,
    /// Stop adding functions to the cut past this many (0: unlimited).
    pub max_functions: usize,
    /// Indirect sites listed per kind in [`ImpactReport::completeness`].
    pub indirect_sites: usize,
}

impl Default for ImpactOptions {
    fn default() -> Self {
        Self {
            exact: false,
            reach: None,
            stop: Vec::new(),
            max_functions: 20_000,
            indirect_sites: 8,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImpactFunction {
    pub rva: u32,
    pub va: u64,
    pub name: String,
    /// Named on the command line.
    pub given: bool,
    /// Steps from the given functions.
    pub depth: u32,
    /// Shortest paths from the given functions to it (saturating).
    pub paths: u64,
}

/// A `stop` function the cut would have taken.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImpactSkipped {
    pub rva: u32,
    pub va: u64,
    pub name: String,
    /// See [`BinDb::references`].
    pub references: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImpactRead {
    pub rva: u32,
    pub va: u64,
    pub func_rva: u32,
    /// The site as `function+0xoff`.
    pub at: String,
    /// Where in the global it reads, from its start (for an indexed read, where the element
    /// covering it starts; 0 when that is below).
    #[serde(skip_serializing_if = "is_zero")]
    pub field: u32,
    /// Where the pointer it reads through was computed, for a read that isn't `[rip+g]`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// Not 0: an element of an array of records this far apart (`[rcx+rax*8+0x10]`); it
    /// reads the global for some index.
    #[serde(skip_serializing_if = "is_zero")]
    pub stride: u32,
    /// With `stride`: the index of the element that covers the global, counted from the
    /// table's first one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub element: Option<u64>,
    pub insn: String,
    /// - `wait_loop`: its innermost loop also sleeps, waits or spins; `loop`: it does not.
    /// - `pointer`: loaded and dereferenced; `call`: called through.
    /// - `compare`: compared with `compared`; `needs_cut_value`: that value is one only the
    ///   cut writes.
    /// - `null_checked`: tested against zero before it is used (`test`/`and`/`or r, r` or
    ///   `cmp r, 0` on the loaded register or a copy), or just before the load (`cmp [g], 0`,
    ///   or an earlier load of it that is tested).
    /// - `null_pointer`: dereferenced or called unchecked, while without the cut it stays zero.
    pub flags: Vec<String>,
    /// What the loop waits with (`Sleep`, `pause`, ...).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub waits: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compared: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImpactGlobal {
    pub rva: u32,
    pub va: u64,
    pub name: String,
    /// The bytes the cut's overlapping writes cover (a field-written object's span).
    pub size: u32,
    /// Its first 8 bytes in the file, or `None` for zero-initialized memory (`.bss`): what
    /// readers see before anything writes it.
    pub initial: Option<u64>,
    /// Nothing outside the cut writes it or takes its address.
    pub exclusive: bool,
    /// Code outside writes it, but the cut is what sets it nonzero: the cut writes it something
    /// other than constant 0, and each outside write stores constant 0 (a shutdown clearing a
    /// pointer) or is `indexed_outside`.
    pub non_zero_exclusive: bool,
    /// Code outside writes it, but only zeros.
    pub zeroed_outside: bool,
    /// Code outside stores something other than constant 0 at an unknown index from an address
    /// in it (`[g+rax*8]`), which may or may not land on it.
    pub indexed_outside: bool,
    /// The cut's writes (`write F+0x.. = 0x1`, `write F+0x..` for a non-constant, `address
    /// F+0x..` for an address it lets go), up to 8; ` [+0x8]` for one past the start, and
    /// ` (pointer from G+0x..)` for one through a pointer computed there.
    pub writes: Vec<String>,
    /// Constants the cut writes that nothing outside writes and the file does not start with.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub only_cut_values: Vec<u64>,
    /// Reads outside the cut, the riskiest first (cut at `--reads`).
    pub reads: Vec<ImpactRead>,
    pub total_reads: usize,
    /// The shallowest depth of the cut functions writing it.
    pub depth: u32,
    /// Shortest paths from the given functions to the cut functions writing it, summed.
    pub paths: u64,
    /// The fewest [`BinDb::references`] of a cut function writing it: high when only shared
    /// helpers write it.
    pub references: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImpactReport {
    /// The given functions, then the functions added to the cut.
    pub cut: Vec<ImpactFunction>,
    /// How the cut grew: `exact`, `exclusive` (functions only the cut calls) or `reach`.
    pub mode: String,
    /// The cut stopped growing at `max_functions`.
    pub cut_truncated: bool,
    /// `stop` functions the cut reached and left out.
    pub skipped: Vec<ImpactSkipped>,
    /// Globals the cut leaves unset that code outside it reads, riskiest first.
    pub globals: Vec<ImpactGlobal>,
    /// The indirect edges leaving the cut. Writes made beyond them are not seen, so with
    /// `complete: false` an empty `globals` is no proof that cutting changes nothing.
    pub completeness: Completeness,
    /// Globals the cut writes that code outside it also sets (not `non_zero_exclusive`), with
    /// no value only the cut sets that an outside read compares with, and no outside read
    /// left a null pointer.
    pub shared: usize,
    /// Globals the cut leaves unset that nothing outside it reads.
    pub unread: usize,
}

/// Every read and write of one global: [`BinDb::reads`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReadsReport {
    pub rva: u32,
    pub va: u64,
    pub name: String,
    pub size: u32,
    /// Its first 8 bytes in the file, or `None` for zero-initialized memory.
    pub initial: Option<u64>,
    /// Writes, directly or through a pointer to it, in address order.
    pub writes: Vec<ReadsWrite>,
    /// Where its address is let go so that later accesses can't be followed (stored, passed
    /// to an import or an indirect call).
    pub escapes: Vec<String>,
    /// Reads, the riskiest first (cut at `limit`), flagged as in [`ImpactRead`]; `null_pointer`
    /// here means dereferenced or called unchecked where the file holds 0.
    pub reads: Vec<ImpactRead>,
    pub total_reads: usize,
    /// Getters of it (see [`BinDb::getters`]), callers cut at `limit`.
    pub getters: Vec<Getter>,
    /// With no `base` given, the nearest global below the reach whose address the code takes,
    /// which may be the start of a table holding this one: listed when accesses were found
    /// through it (`followed`) or no write was found (a `base` to try).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nearest_base: Option<NearestBase>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NearestBase {
    pub rva: u32,
    pub va: u64,
    pub name: String,
    /// Bytes below the target.
    pub distance: u32,
    /// Instructions taking its address.
    pub leas: u32,
    /// Accesses listed only because they are elements of a table starting there, with a
    /// known stride.
    pub followed: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReadsWrite {
    pub rva: u32,
    pub va: u64,
    pub func_rva: u32,
    pub at: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub field: u32,
    pub width: u32,
    /// The constant written, if one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// As on [`ImpactRead`]: an indexed write to an array of records this far apart.
    #[serde(skip_serializing_if = "is_zero")]
    pub stride: u32,
    /// As on [`ImpactRead`]: which element covers the global.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub element: Option<u64>,
}

fn is_zero(v: &u32) -> bool {
    *v == 0
}

/// Names of calls that wait, sleep or yield.
fn is_wait_name(n: &str) -> bool {
    let l = n.to_ascii_lowercase();
    [
        "sleep",
        "waitfor",
        "waitonaddress",
        "delayexecution",
        "yield",
        "switchtothread",
    ]
    .iter()
    .any(|w| l.contains(w))
}

/// How far past taking a function's address a store of it (or a setter call) is looked for.
const STORE_AFTER: u32 = 64;
/// The most globals a function may write and still count as a setter.
const SETTER_WRITES: usize = 4;

/// Each function's steps from `given` and its number of shortest paths, over `edges`.
fn routes(given: &[u32], edges: &[(u32, u32)]) -> HashMap<u32, (u32, u64)> {
    let mut out: HashMap<u32, Vec<u32>> = HashMap::new();
    for &(f, t) in edges {
        out.entry(f).or_default().push(t);
    }
    for v in out.values_mut() {
        v.sort_unstable();
        v.dedup();
    }
    let mut seen: HashMap<u32, (u32, u64)> = given.iter().map(|&g| (g, (0, 1))).collect();
    let mut queue: VecDeque<u32> = given.iter().copied().collect();
    while let Some(f) = queue.pop_front() {
        let (d, p) = seen[&f];
        for &t in out.get(&f).map(Vec::as_slice).unwrap_or_default() {
            match seen.get_mut(&t) {
                None => {
                    seen.insert(t, (d + 1, p));
                    queue.push_back(t);
                }
                Some((td, tp)) if *td == d + 1 => *tp = tp.saturating_add(p),
                Some(_) => {}
            }
        }
    }
    seen
}

/// How risky a read is, for ordering.
fn rank(r: &ImpactRead) -> u8 {
    let has = |f: &str| r.flags.iter().any(|x| x == f);
    if has("null_pointer") {
        return 7;
    }
    let base = if has("wait_loop") {
        4
    } else if has("pointer") || has("call") {
        3
    } else if has("loop") {
        2
    } else {
        1
    };
    base + if has("needs_cut_value") { 4 } else { 0 }
}

fn mask(v: u64, bytes: usize) -> u64 {
    if bytes >= 8 {
        v
    } else {
        v & ((1u64 << (bytes * 8)) - 1)
    }
}

/// How far below an object a pointer's base may be and still reach into it with an offset.
const FIELD_REACH: u32 = 0x400;

/// What code outside the cut may store at an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Stored {
    Const(u64),
    /// Anything: a value that isn't constant, or the address was let go.
    Unknown,
    /// Something other than constant 0, at an unknown index from the address.
    Indexed,
}

/// A cut write (`width` bytes at `addr`; when `width` is 0, an indexed write from there or a
/// taken address that escapes).
struct CutAccess {
    addr: u32,
    width: u32,
    value: Option<u64>,
    func: u32,
    site: u32,
    via: Origin,
    /// The cut function whose analysis found it.
    owner: u32,
}

/// `base + off` as a global's RVA.
fn global_addr(base: Base, off: i64) -> Option<u32> {
    match base {
        Base::Global(g) => u32::try_from(g as i64 + off).ok(),
        Base::Arg(_) => None,
    }
}

fn overlaps(a: u32, aw: u32, b: u32, bw: u32) -> bool {
    a < b.saturating_add(bw.max(1)) && b < a.saturating_add(aw.max(1))
}

impl BinDb {
    pub fn impact(&self, given: &[u32], opts: &ImpactOptions) -> Result<ImpactReport> {
        let _snapshot = self.read_snapshot()?;
        let pe = &self.pe;
        let mut cut: Vec<u32> = Vec::new();
        let mut in_cut: HashSet<u32> = HashSet::new();
        for &g in given {
            let f = self.function_containing(g).map(|f| f.rva).unwrap_or(g);
            if in_cut.insert(f) {
                cut.push(f);
            }
        }
        let n_given = cut.len();
        // `stop` functions the growth ran into, and the edges it followed inside the cut.
        let mut hit: BTreeSet<u32> = BTreeSet::new();
        let mut keep_out = |f: u32| {
            let stop = opts.stop.contains(&f);
            if stop {
                hit.insert(f);
            }
            stop
        };
        let mut edges: Vec<(u32, u32)> = Vec::new();
        let (mode, truncated) = match (opts.exact, opts.reach) {
            (true, _) => ("exact", false),
            (false, Some(depth)) => (
                "reach",
                self.grow_reach(
                    &mut cut,
                    &mut in_cut,
                    depth,
                    crate::walk_cap(opts.max_functions),
                    &mut keep_out,
                    &mut edges,
                )?,
            ),
            (false, None) => (
                "exclusive",
                self.grow_exclusive(
                    &mut cut,
                    &mut in_cut,
                    crate::walk_cap(opts.max_functions),
                    &mut keep_out,
                    &mut edges,
                )?,
            ),
        };
        edges.retain(|(_, t)| in_cut.contains(t));
        let routes = routes(&cut[..n_given], &edges);
        let route = |f: u32| routes.get(&f).copied().unwrap_or((0, 1));
        let mut skipped: Vec<ImpactSkipped> = hit
            .into_iter()
            .map(|f| {
                Ok(ImpactSkipped {
                    rva: f,
                    va: self.va(f),
                    name: self.func_label(f),
                    references: self.references(f)?,
                })
            })
            .collect::<Result<_>>()?;
        skipped.sort_by_key(|s| (std::cmp::Reverse(s.references), s.rva));
        let mut references: HashMap<u32, usize> = HashMap::new();

        // What the cut writes, directly or through pointers it computes or passes on, and the
        // global addresses it lets go.
        let mut px = Pointers::new(self);
        let mut cut_acc: Vec<CutAccess> = Vec::new();
        for &f in &cut {
            let a = px.analyze(f);
            // An indexed write may touch any element: counted as the address let go.
            for u in a.uses.iter().filter(|u| u.write) {
                if let Some(addr) = global_addr(u.base, u.off).filter(|&x| writable(pe, x)) {
                    cut_acc.push(CutAccess {
                        addr,
                        width: if u.stride == 0 { u.width } else { 0 },
                        value: u.value,
                        func: u.func,
                        site: u.site,
                        via: u.via,
                        owner: f,
                    });
                }
            }
            for e in &a.escapes {
                if let Some(addr) = global_addr(e.base, e.off).filter(|&x| writable(pe, x)) {
                    cut_acc.push(CutAccess {
                        addr,
                        width: 0,
                        value: None,
                        func: e.func,
                        site: e.site,
                        via: None,
                        owner: f,
                    });
                }
            }
        }
        // Overlapping writes are one object.
        cut_acc.sort_by_key(|a| (a.addr, a.site));
        let mut objects: Vec<(u32, u32, Vec<CutAccess>)> = Vec::new();
        for acc in cut_acc {
            let end = acc.addr.saturating_add(acc.width.max(1));
            match objects.last_mut() {
                Some((_, e, v)) if acc.addr < *e => {
                    *e = (*e).max(end);
                    v.push(acc);
                }
                _ => objects.push((acc.addr, end, vec![acc])),
            }
        }

        let mut near = self.conn.prepare_cached(
            "SELECT DISTINCT from_func FROM xrefs WHERE to_rva BETWEEN ?1 AND ?2 \
             AND from_func IS NOT NULL AND kind IN ('read','write','lea','imm')",
        )?;
        let mut data_ptrs = self.conn.prepare_cached(
            "SELECT to_rva FROM xrefs WHERE to_rva BETWEEN ?1 AND ?2 AND kind='ptr'",
        )?;
        let mut callers = self.conn.prepare_cached(
            "SELECT DISTINCT from_func FROM xrefs WHERE to_rva=?1 AND kind IN ('call','jmp') \
             AND from_func IS NOT NULL",
        )?;
        let file_value = |addr: u32, width: u32| -> u64 {
            pe.slice_at_rva(addr, width.min(8) as usize)
                .map(|b| {
                    let mut v = [0u8; 8];
                    v[..b.len()].copy_from_slice(b);
                    u64::from_le_bytes(v)
                })
                .unwrap_or(0)
        };
        let mut info = InstructionInfoFactory::new();
        let mut fmt = crate::disasm::formatter();
        let mut rep = ImpactReport {
            cut: cut
                .iter()
                .enumerate()
                .map(|(i, &f)| ImpactFunction {
                    rva: f,
                    va: self.va(f),
                    name: self.func_label(f),
                    given: i < n_given,
                    depth: route(f).0,
                    paths: route(f).1,
                })
                .collect(),
            mode: mode.into(),
            cut_truncated: truncated,
            skipped,
            globals: Vec::new(),
            completeness: self.completeness(&in_cut, opts.indirect_sites)?,
            shared: 0,
            unread: 0,
        };
        // Code outside the cut that touches an object, or takes an address an offset can reach
        // one from, and the callers of what returns a global's address: analysed once, with
        // its writes, escapes and reads sorted by address.
        let mut funcs: Vec<u32> = Vec::new();
        let mut seen: HashSet<u32> = HashSet::new();
        let mut windows: Vec<(u32, u32)> = Vec::new();
        for (s, e, _) in &objects {
            let lo = s.saturating_sub(FIELD_REACH);
            match windows.last_mut() {
                Some((_, we)) if lo <= *we => *we = (*we).max(*e),
                _ => windows.push((lo, *e)),
            }
        }
        for (lo, hi) in windows {
            for f in near
                .query_map([lo, hi - 1], |r| r.get::<_, u32>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?
            {
                if !in_cut.contains(&f) && seen.insert(f) {
                    funcs.push(f);
                }
            }
        }
        // Outside writes and escapes as `(addr, width, value)`.
        let mut all_outside: Vec<(u32, u32, Stored)> = Vec::new();
        let mut all_reads: Vec<(u32, MemUse)> = Vec::new();
        let mut i = 0;
        while i < funcs.len() {
            let f = funcs[i];
            i += 1;
            let a = px.analyze(f);
            if a.returns_global().is_some() {
                for c in callers
                    .query_map([f], |r| r.get::<_, u32>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?
                {
                    if !in_cut.contains(&c) && seen.insert(c) {
                        funcs.push(c);
                    }
                }
            }
            for u in &a.uses {
                let Some(addr) = global_addr(u.base, u.off) else {
                    continue;
                };
                if in_cut.contains(&u.func) {
                    continue;
                }
                if u.write {
                    let stored = match u.value {
                        Some(0) => Stored::Const(0),
                        _ if u.stride != 0 => Stored::Indexed,
                        Some(v) => Stored::Const(v),
                        None => Stored::Unknown,
                    };
                    all_outside.push((addr, u.width, stored));
                } else if u.read {
                    all_reads.push((addr, u.clone()));
                }
            }
            for x in &a.escapes {
                if let Some(addr) = global_addr(x.base, x.off) {
                    all_outside.push((addr, 1, Stored::Unknown));
                }
            }
        }
        all_outside.sort_unstable();
        all_outside.dedup();
        all_reads.sort_by_key(|(addr, u)| (*addr, u.site));
        all_reads.dedup_by_key(|(addr, u)| (*addr, u.site));
        let widest = all_outside
            .iter()
            .map(|x| x.1)
            .chain(all_reads.iter().map(|x| x.1.width))
            .max()
            .unwrap_or(1);
        for (s, e, accs) in objects {
            let from = s.saturating_sub(widest - 1);
            let lo = all_outside.partition_point(|x| x.0 < from);
            let hi = all_outside.partition_point(|x| x.0 < e);
            let mut outside: Vec<(u32, u32, Stored)> = all_outside[lo..hi]
                .iter()
                .filter(|&&(a, w, _)| overlaps(a, w, s, e - s))
                .copied()
                .collect();
            for to in data_ptrs
                .query_map([s, e - 1], |r| r.get::<_, u32>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?
            {
                outside.push((to, 1, Stored::Unknown));
            }
            let lo = all_reads.partition_point(|x| x.0 < from);
            let hi = all_reads.partition_point(|x| x.0 < e);
            let read_uses: Vec<&(u32, MemUse)> = all_reads[lo..hi]
                .iter()
                .filter(|(a, u)| overlaps(*a, u.width, s, e - s))
                .collect();
            // Zeros written outside leave a pointer as null as the file does.
            let set_outside = |a: u32, w: u32| {
                outside
                    .iter()
                    .any(|&(o, ow, ov)| ov != Stored::Const(0) && overlaps(a, w, o, ow))
            };
            let zeroed_outside =
                !outside.is_empty() && outside.iter().all(|x| x.2 == Stored::Const(0));
            let indexed_outside = outside.iter().any(|x| x.2 == Stored::Indexed);
            // An indexed write outside is taken for another object's only when the cut sets
            // this one at a fixed address: a table both fill by index is shared.
            let non_zero_exclusive = !outside.is_empty()
                && outside
                    .iter()
                    .all(|x| matches!(x.2, Stored::Const(0) | Stored::Indexed))
                && accs
                    .iter()
                    .any(|a| a.value != Some(0) && (a.width > 0 || !indexed_outside));
            // Constants only the cut stores: nothing outside may store anything else over them,
            // or the same constant, and the file doesn't start with it.
            let mut only_cut: Vec<(u32, u32, u64)> = Vec::new();
            for acc in &accs {
                let Some(v) = acc.value.filter(|_| acc.width > 0) else {
                    continue;
                };
                let (a, w) = (acc.addr, acc.width);
                let unknown = outside
                    .iter()
                    .any(|&(o, ow, ov)| !matches!(ov, Stored::Const(_)) && overlaps(a, w, o, ow));
                let same = outside.contains(&(a, w, Stored::Const(v)));
                if !unknown && !same && v != mask(file_value(a, w), w as usize) {
                    only_cut.push((a, w, v));
                }
            }
            let mut only_cut_values: Vec<u64> = only_cut.iter().map(|x| x.2).collect();
            only_cut_values.sort_unstable();
            only_cut_values.dedup();

            let mut reads: Vec<ImpactRead> = Vec::new();
            for (ra, u) in read_uses.iter().map(|x| (x.0, &x.1)) {
                let body = px.body(u.func);
                let mut r = self.judge(&body, u.func, u.site, &mut info, &mut fmt);
                r.field = ra - s.min(ra);
                r.via = u.via.map(|(vf, vs)| self.site_label(vf, vs));
                r.stride = u.stride;
                let rw = u.width;
                // An indexed read may be of another element.
                let fixed = u.stride == 0;
                if fixed
                    && let Some(c) = r.compared
                    && only_cut.iter().any(|&(a, w, v)| {
                        a <= ra
                            && ra + rw <= a + w
                            && mask(v.checked_shr(8 * (ra - a)).unwrap_or(0), rw as usize) == c
                    })
                {
                    r.flags.push("needs_cut_value".into());
                }
                let has = |f: &str| r.flags.iter().any(|x| x == f);
                if fixed
                    && !set_outside(ra, rw)
                    && file_value(ra, rw) == 0
                    && (has("pointer") || has("call"))
                    && !has("null_checked")
                {
                    r.flags.push("null_pointer".into());
                }
                reads.push(r);
            }
            let needed = reads.iter().any(|r| {
                r.flags
                    .iter()
                    .any(|f| f == "needs_cut_value" || f == "null_pointer")
            });
            if !outside.is_empty() && !non_zero_exclusive && !needed {
                rep.shared += 1;
                continue;
            }
            if reads.is_empty() {
                rep.unread += 1;
                continue;
            }
            reads.sort_by_key(|r| (std::cmp::Reverse(rank(r)), r.rva));
            let total_reads = reads.len();
            let writes = accs
                .iter()
                .take(8)
                .map(|acc| {
                    let label = self.site_label(acc.func, acc.site);
                    let field = if acc.addr > s {
                        format!(" [+0x{:x}]", acc.addr - s)
                    } else {
                        String::new()
                    };
                    let from = acc
                        .via
                        .map(|(vf, vs)| format!(" (pointer from {})", self.site_label(vf, vs)))
                        .unwrap_or_default();
                    match (acc.width, acc.value) {
                        (0, _) => format!("address{field} {label}"),
                        (_, Some(v)) => format!("write {label}{field} = 0x{v:x}{from}"),
                        (_, None) => format!("write {label}{field}{from}"),
                    }
                })
                .collect();
            let owners: BTreeSet<u32> = accs.iter().map(|a| a.owner).collect();
            let mut fewest = usize::MAX;
            for &o in &owners {
                let n = match references.get(&o) {
                    Some(&n) => n,
                    None => {
                        let n = self.references(o)?;
                        references.insert(o, n);
                        n
                    }
                };
                fewest = fewest.min(n);
            }
            rep.globals.push(ImpactGlobal {
                rva: s,
                va: self.va(s),
                name: self.data_label(s),
                size: e - s,
                initial: pe
                    .slice_at_rva(s, 8)
                    .filter(|b| b.len() == 8)
                    .map(|b| u64::from_le_bytes(b.try_into().unwrap())),
                exclusive: outside.is_empty(),
                non_zero_exclusive,
                zeroed_outside,
                indexed_outside,
                writes,
                only_cut_values,
                reads,
                total_reads,
                depth: owners.iter().map(|&o| route(o).0).min().unwrap_or(0),
                paths: owners
                    .iter()
                    .fold(0u64, |p, &o| p.saturating_add(route(o).1)),
                references: fewest,
            });
        }
        rep.globals.sort_by_key(|g| {
            (
                std::cmp::Reverse(g.reads.first().map(rank).unwrap_or(0)),
                std::cmp::Reverse(g.total_reads),
                g.rva,
            )
        });
        Ok(rep)
    }

    /// Every access to the `size` bytes at `rva`: made directly or through a pointer to it
    /// (computed from an address up to [`FIELD_REACH`] below, or from `base` however far,
    /// passed to a callee, or returned by a getter), with each read judged as `impact` judges
    /// reads outside a cut. An indexed access (`[rcx+rax*8+0x10]`, an array of records) counts
    /// when one of its elements covers the bytes. Up to `limit` reads, the riskiest first.
    pub fn reads(
        &self,
        rva: u32,
        size: u32,
        limit: usize,
        base: Option<u32>,
    ) -> Result<ReadsReport> {
        let size = size.max(1);
        let pe = &self.pe;
        let file_value = |addr: u32, width: u32| -> u64 {
            pe.slice_at_rva(addr, width.min(8) as usize)
                .map(|b| {
                    let mut v = [0u8; 8];
                    v[..b.len()].copy_from_slice(b);
                    u64::from_le_bytes(v)
                })
                .unwrap_or(0)
        };
        let near = rva.saturating_sub(FIELD_REACH);
        // Without `base`, the nearest global below whose address code takes may start a table
        // holding the target, when no other address between them is taken: its elements
        // count when their stride is known.
        let nearest = match base {
            None => self.nearest_base(rva, near)?,
            Some(_) => None,
        };
        let implicit = match &nearest {
            Some(n) => self.table_may_reach(n.rva, rva)?.then_some(n.rva),
            None => None,
        };
        let mut followed = HashSet::new();
        let mut reach = TableReach::default();
        let mut funcs: Vec<u32> = self
            .conn
            .prepare_cached(
                "SELECT DISTINCT from_func FROM xrefs WHERE (to_rva BETWEEN ?1 AND ?2 OR to_rva=?3 \
                 OR to_rva=?4) AND from_func IS NOT NULL AND kind IN ('read','write','lea','imm')",
            )?
            .query_map(
                [
                    near,
                    rva.saturating_add(size - 1),
                    base.unwrap_or(near),
                    implicit.unwrap_or(near),
                ],
                |r| r.get(0),
            )?
            .collect::<rusqlite::Result<_>>()?;
        let mut seen: HashSet<u32> = funcs.iter().copied().collect();
        let mut callers = self.conn.prepare_cached(
            "SELECT DISTINCT from_func FROM xrefs WHERE to_rva=?1 AND kind IN ('call','jmp') \
             AND from_func IS NOT NULL",
        )?;
        let mut px = Pointers::new(self);
        let mut info = InstructionInfoFactory::new();
        let mut fmt = crate::disasm::formatter();
        let mut writes = Vec::new();
        let mut escapes = Vec::new();
        let mut read_uses: Vec<(u32, MemUse)> = Vec::new();
        let mut getter_calls = self.conn.prepare_cached(
            "SELECT from_func, from_rva FROM xrefs WHERE to_rva=?1 AND kind='call' AND from_func IS NOT NULL",
        )?;
        let mut i = 0;
        while i < funcs.len() {
            let f = funcs[i];
            i += 1;
            let a = px.analyze(f);
            if let Some(addr) = a.returns_loaded().filter(|&g| overlaps(g, 8, rva, size)) {
                // Judge the caller's use of RAX, retaining the actual read in the getter too.
                for row in getter_calls
                    .query_map([f], |r| Ok((r.get::<_, u32>(0)?, r.get::<_, u32>(1)?)))?
                {
                    let (caller, site) = row?;
                    read_uses.push((
                        addr,
                        MemUse {
                            func: caller,
                            site,
                            base: Base::Global(addr),
                            off: 0,
                            stride: 0,
                            width: 8,
                            read: true,
                            write: false,
                            value: None,
                            via: Some((f, f)),
                        },
                    ));
                    if seen.insert(caller) {
                        funcs.push(caller);
                    }
                }
            }
            if a.returns_global().is_some() {
                for c in callers
                    .query_map([f], |r| r.get::<_, u32>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?
                {
                    if seen.insert(c) {
                        funcs.push(c);
                    }
                }
            }
            for u in &a.uses {
                let Some(addr) = global_addr(u.base, u.off) else {
                    continue;
                };
                // An array's element counts from a start near the target, at `base`, or at the
                // nearest address-taken global below when the stride is known; and, but from
                // `base`, only when no address between its start and the target is taken (a
                // neighbouring array's elements end where the next object starts).
                let from_base = matches!(u.base, Base::Global(g) if Some(g) == base);
                let from_nearest =
                    matches!(u.base, Base::Global(g) if Some(g) == implicit) && u.stride > 1;
                if !covers(addr as i64, u.stride, u.width, rva, size)
                    || u.stride != 0 && addr < near && !from_base && !from_nearest
                    || u.stride != 0 && addr < rva && !from_base && !reach.ok(self, addr, rva)?
                {
                    continue;
                }
                if u.stride != 0 && addr < near && from_nearest {
                    followed.insert(u.site);
                }
                let el = element(addr as i64, u.stride, u.width, rva);
                if u.write {
                    writes.push(ReadsWrite {
                        rva: u.site,
                        va: self.va(u.site),
                        func_rva: u.func,
                        at: self.site_label(u.func, u.site),
                        field: el.map_or(addr.saturating_sub(rva), |e| e.1),
                        width: u.width,
                        value: u.value,
                        via: u.via.map(|(vf, vs)| self.site_label(vf, vs)),
                        stride: u.stride,
                        element: el.map(|e| e.0),
                    });
                }
                if u.read {
                    read_uses.push((addr, u.clone()));
                }
            }
            for x in &a.escapes {
                if let Some(addr) = global_addr(x.base, x.off)
                    && overlaps(addr, 1, rva, size)
                {
                    escapes.push((x.site, self.site_label(x.func, x.site)));
                }
            }
        }
        writes.sort_by_key(|w| w.rva);
        writes.dedup_by_key(|w| w.rva);
        escapes.sort();
        escapes.dedup();
        read_uses.sort_by_key(|(_, u)| u.site);
        read_uses.dedup_by_key(|(_, u)| u.site);
        let mut reads = Vec::new();
        for (ra, u) in &read_uses {
            let body = px.body(u.func);
            let mut r = self.judge(&body, u.func, u.site, &mut info, &mut fmt);
            let el = element(*ra as i64, u.stride, u.width, rva);
            r.field = el.map_or(ra.saturating_sub(rva), |e| e.1);
            r.element = el.map(|e| e.0);
            r.via = u.via.map(|(vf, vs)| self.site_label(vf, vs));
            r.stride = u.stride;
            let has = |f: &str| r.flags.iter().any(|x| x == f);
            if file_value(*ra, u.width) == 0
                && (has("pointer") || has("call"))
                && !has("null_checked")
            {
                r.flags.push("null_pointer".into());
            }
            reads.push(r);
        }
        reads.sort_by_key(|r| (std::cmp::Reverse(rank(r)), r.rva));
        let total_reads = reads.len();
        reads.truncate(limit);
        let nearest_base = nearest
            .map(|n| NearestBase {
                followed: followed.len() as u32,
                ..n
            })
            .filter(|n| writes.is_empty() || n.followed > 0);
        Ok(ReadsReport {
            rva,
            va: self.va(rva),
            name: self.data_label(rva),
            size,
            initial: pe
                .slice_at_rva(rva, 8)
                .filter(|b| b.len() == 8)
                .map(|b| u64::from_le_bytes(b.try_into().unwrap())),
            writes,
            escapes: escapes.into_iter().map(|e| e.1).collect(),
            reads,
            total_reads,
            getters: self
                .getters(rva, size)?
                .into_iter()
                .map(|mut g| {
                    g.callers.truncate(limit);
                    g
                })
                .collect(),
            nearest_base,
        })
    }

    /// The nearest global below `below`, in `rva`'s section, whose address an instruction
    /// takes.
    /// Whether a table starting at `base` may reach `rva`: no address between them is taken by
    /// code (`lea`, an absolute immediate) or pointed to by data, which would start another
    /// object.
    pub(crate) fn table_may_reach(&self, base: u32, rva: u32) -> Result<bool> {
        Ok(!self
            .conn
            .prepare_cached(
                "SELECT 1 FROM xrefs WHERE kind IN ('lea','imm','ptr') AND to_rva>?1 AND to_rva<?2",
            )?
            .exists([base, rva])?)
    }

    pub(crate) fn nearest_base(&self, rva: u32, below: u32) -> Result<Option<NearestBase>> {
        let Some(sec) = self.pe.section_for_rva(rva) else {
            return Ok(None);
        };
        let Some(b) = self
            .conn
            .prepare_cached(
                "SELECT MAX(to_rva) FROM xrefs WHERE kind='lea' AND to_rva>=?1 AND to_rva<?2",
            )?
            .query_row([sec.virtual_address, below], |r| r.get::<_, Option<u32>>(0))?
        else {
            return Ok(None);
        };
        let leas = self
            .conn
            .prepare_cached("SELECT COUNT(*) FROM xrefs WHERE kind='lea' AND to_rva=?1")?
            .query_row([b], |r| r.get(0))?;
        Ok(Some(NearestBase {
            rva: b,
            va: self.va(b),
            name: self.data_label(b),
            distance: rva - b,
            leas,
            followed: 0,
        }))
    }

    /// Add everything the cut reaches to `depth` (calls, vtables it installs, function
    /// addresses it takes), breadth-first, but not what `keep_out` refuses, noting each edge
    /// followed. Returns whether `max` stopped it.
    fn grow_reach(
        &self,
        cut: &mut Vec<u32>,
        in_cut: &mut HashSet<u32>,
        depth: u32,
        max: usize,
        keep_out: &mut impl FnMut(u32) -> bool,
        edges: &mut Vec<(u32, u32)>,
    ) -> Result<bool> {
        let eo = EdgeOptions {
            vtables: true,
            globals: true,
            data_refs: true,
            ..Default::default()
        };
        let mut queue: VecDeque<(u32, u32)> = cut.iter().map(|&f| (f, 0)).collect();
        while let Some((f, d)) = queue.pop_front() {
            if d >= depth {
                continue;
            }
            for (t, _, _) in self.edges_out(f, false, &eo)? {
                if in_cut.contains(&t) {
                    edges.push((f, t));
                    continue;
                }
                if self.function_at(t).is_none() || keep_out(t) {
                    continue;
                }
                edges.push((f, t));
                if cut.len() >= max {
                    return Ok(true);
                }
                in_cut.insert(t);
                cut.push(t);
                queue.push_back((t, d + 1));
            }
        }
        Ok(false)
    }

    /// Add every function whose callers are all in the cut and that nothing else references
    /// (no data pointer, address take or vtable slot), until nothing changes, but not what
    /// `keep_out` refuses, noting the calls between cut functions. Returns whether `max`
    /// stopped it.
    fn grow_exclusive(
        &self,
        cut: &mut Vec<u32>,
        in_cut: &mut HashSet<u32>,
        max: usize,
        keep_out: &mut impl FnMut(u32) -> bool,
        edges: &mut Vec<(u32, u32)>,
    ) -> Result<bool> {
        let mut callees = self.conn.prepare_cached(
            "SELECT DISTINCT to_rva FROM xrefs WHERE from_func=?1 AND kind IN ('call','jmp')",
        )?;
        let mut refs = self
            .conn
            .prepare_cached("SELECT from_func, kind FROM xrefs WHERE to_rva=?1")?;
        let mut slots = self
            .conn
            .prepare_cached("SELECT 1 FROM vtable_slots WHERE func_rva=?1 LIMIT 1")?;
        let mut candidates: Vec<u32> = Vec::new();
        let mut next = 0;
        loop {
            for &f in &cut[next..] {
                let to: Vec<u32> = callees
                    .query_map([f], |r| r.get(0))?
                    .collect::<rusqlite::Result<_>>()?;
                edges.extend(to.iter().map(|&t| (f, t)));
                candidates.extend(to.into_iter().filter(|t| !in_cut.contains(t)));
            }
            next = cut.len();
            candidates.sort_unstable();
            candidates.dedup();
            let mut added = false;
            for &c in &candidates {
                if in_cut.contains(&c) || self.function_at(c).is_none() || keep_out(c) {
                    continue;
                }
                let rows: Vec<(Option<u32>, String)> = refs
                    .query_map([c], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<_>>()?;
                let only_cut = rows.iter().all(|(from, kind)| {
                    matches!(kind.as_str(), "call" | "jmp")
                        && from.is_some_and(|f| in_cut.contains(&f))
                });
                if !only_cut || slots.exists([c])? {
                    continue;
                }
                if cut.len() >= max {
                    return Ok(true);
                }
                in_cut.insert(c);
                cut.push(c);
                added = true;
            }
            candidates.retain(|c| !in_cut.contains(c));
            if !added {
                return Ok(false);
            }
        }
    }

    /// How widely `f` is used: the functions calling it or taking its address, the data slots
    /// holding it (vtables, function tables), and the functions reading or calling through
    /// those slots or through globals code stores it into (right after taking its address,
    /// or through a small setter called there).
    pub fn references(&self, f: u32) -> Result<usize> {
        let mut refs = self
            .conn
            .prepare_cached("SELECT from_rva, kind, from_func FROM xrefs WHERE to_rva=?1")?;
        let rows: Vec<(u32, String, Option<u32>)> = refs
            .query_map([f], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        // Functions as their RVA, data slots as `-1 - rva`.
        let mut users: HashSet<i64> = HashSet::new();
        let mut slots: BTreeSet<u32> = BTreeSet::new();
        let mut takes: Vec<(u32, u32)> = Vec::new();
        for (from, kind, func) in rows {
            match (kind.as_str(), func) {
                ("call" | "jmp", Some(c)) => {
                    users.insert(c as i64);
                }
                ("lea" | "imm", Some(c)) => {
                    users.insert(c as i64);
                    takes.push((c, from));
                }
                ("ptr", _) => {
                    users.insert(-1 - from as i64);
                    slots.insert(from);
                }
                _ => {}
            }
        }
        let mut writes = self.conn.prepare_cached(
            "SELECT DISTINCT to_rva FROM xrefs WHERE from_func=?1 AND kind='write' \
             AND from_rva BETWEEN ?2 AND ?3",
        )?;
        let mut calls = self.conn.prepare_cached(
            "SELECT DISTINCT to_rva FROM xrefs WHERE from_func=?1 AND kind IN ('call','jmp') \
             AND from_rva BETWEEN ?2 AND ?3",
        )?;
        let mut stored: BTreeSet<u32> = BTreeSet::new();
        let mut checked: HashSet<u32> = HashSet::new();
        for (c, site) in takes {
            let after = site.saturating_add(STORE_AFTER);
            let mut globals: Vec<u32> = writes
                .query_map([c, site, after], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            for setter in calls
                .query_map([c, site, after], |r| r.get::<_, u32>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?
            {
                let w: Vec<u32> = writes
                    .query_map([setter, 0, u32::MAX], |r| r.get(0))?
                    .collect::<rusqlite::Result<_>>()?;
                if w.len() <= SETTER_WRITES {
                    globals.extend(w);
                }
            }
            for g in globals {
                if writable(&self.pe, g)
                    && !slots.contains(&g)
                    && checked.insert(g)
                    && self.global_targets(g)?.contains(&f)
                {
                    stored.insert(g);
                }
            }
        }
        slots.extend(stored);
        let mut readers = self.conn.prepare_cached(
            "SELECT DISTINCT from_func FROM xrefs WHERE to_rva=?1 \
             AND kind IN ('read','icall','ijmp') AND from_func IS NOT NULL",
        )?;
        for g in slots {
            for r in readers.query_map([g], |r| r.get::<_, u32>(0))? {
                users.insert(r? as i64);
            }
        }
        Ok(users.len())
    }

    /// The name a call instruction reaches (import, or function through thunks).
    fn call_name(&self, ins: &Instruction) -> Option<String> {
        if ins.is_ip_rel_memory_operand() {
            let slot = self.pe.ptr_to_rva(ins.ip_rel_memory_address())?;
            return self.pe.iat_by_rva.get(&slot).map(|s| s.to_string());
        }
        if !matches!(ins.op0_kind(), OpKind::NearBranch64 | OpKind::NearBranch32) {
            return None;
        }
        let t = self.thunk_final(self.pe.ptr_to_rva(ins.near_branch_target())?);
        Some(match self.pe.iat_by_rva.get(&t) {
            Some(imp) => imp.to_string(),
            None => self.func_label(t),
        })
    }

    fn judge(
        &self,
        body: &Body,
        f: u32,
        site: u32,
        info: &mut InstructionInfoFactory,
        fmt: &mut IntelFormatter,
    ) -> ImpactRead {
        let va = self.va(site);
        let mut r = ImpactRead {
            rva: site,
            va,
            func_rva: f,
            at: self.site_label(f, site),
            field: 0,
            via: None,
            stride: 0,
            element: None,
            insn: String::new(),
            flags: Vec::new(),
            waits: Vec::new(),
            compared: None,
        };
        let at = body.insns.partition_point(|i| i.ip() < va);
        let Some(ins) = body.insns.get(at).filter(|i| i.ip() == va) else {
            return r;
        };
        fmt.format(ins, &mut r.insn);
        // The innermost loop around the read, and what it waits with.
        if let Some(&(h, b)) = body
            .loops
            .iter()
            .filter(|&&(h, b)| h <= va && va <= b)
            .min_by_key(|&&(h, b)| b - h)
        {
            for i in body.insns.iter().filter(|i| h <= i.ip() && i.ip() <= b) {
                let w = if i.mnemonic() == Mnemonic::Pause {
                    Some("pause".to_string())
                } else if matches!(
                    i.flow_control(),
                    FlowControl::Call | FlowControl::IndirectCall
                ) {
                    self.call_name(i).filter(|n| is_wait_name(n))
                } else {
                    None
                };
                if let Some(w) = w {
                    let w = w.rsplit('!').next().unwrap_or(&w).to_string();
                    if !r.waits.contains(&w) {
                        r.waits.push(w);
                    }
                }
            }
            r.flags.push(
                if r.waits.is_empty() {
                    "loop"
                } else {
                    "wait_loop"
                }
                .into(),
            );
        }
        if matches!(
            ins.flow_control(),
            FlowControl::IndirectCall | FlowControl::IndirectBranch
        ) {
            r.flags.push("call".into());
        } else if let Some(c) = compared(ins) {
            r.flags.push("compare".into());
            r.compared = Some(c);
        } else if is_load(ins) {
            // Tested against zero just before: `cmp [g], 0`, or an earlier load of the same
            // memory that is tested, with nothing changing the address in between.
            let addr_regs = [ins.memory_base(), ins.memory_index()]
                .map(|r| r.full_register())
                .into_iter()
                .filter(|&r| r != Register::None && r != Register::RIP)
                .collect::<Vec<_>>();
            for j in (at.saturating_sub(16)..at).rev() {
                let p = &body.insns[j];
                if matches!(
                    p.flow_control(),
                    FlowControl::UnconditionalBranch
                        | FlowControl::IndirectBranch
                        | FlowControl::Return
                ) {
                    break;
                }
                if same_memory(p, ins) {
                    let checked = (p.mnemonic() == Mnemonic::Cmp && compared(p) == Some(0))
                        || (is_load(p) && {
                            let (flag, _, end) = follow(&body.insns, j, info);
                            flag == Some("null_checked") && end < at
                        });
                    if checked {
                        r.flags.push("null_checked".into());
                        break;
                    }
                }
                if info.info(p).used_registers().iter().any(|u| {
                    addr_regs.contains(&u.register().full_register())
                        && matches!(
                            u.access(),
                            OpAccess::Write
                                | OpAccess::CondWrite
                                | OpAccess::ReadWrite
                                | OpAccess::ReadCondWrite
                        )
                }) {
                    break;
                }
            }
        }
        if is_load(ins) || ins.flow_control() == FlowControl::Call {
            let (flag, c, _) = follow(&body.insns, at, info);
            if let Some(flag) = flag
                && !r.flags.iter().any(|x| x == flag)
            {
                r.flags.push(flag.into());
            }
            if let Some(c) = c {
                r.flags.push("compare".into());
                r.compared = Some(c);
            }
        }
        r
    }
}

/// `cmp`/`test` against an immediate: the constant at the compared operand's width.
fn compared(i: &Instruction) -> Option<u64> {
    if !matches!(i.mnemonic(), Mnemonic::Cmp | Mnemonic::Test) {
        return None;
    }
    let n = (0..i.op_count()).find(|&n| {
        matches!(
            i.op_kind(n),
            OpKind::Immediate8
                | OpKind::Immediate16
                | OpKind::Immediate32
                | OpKind::Immediate8to32
                | OpKind::Immediate8to64
                | OpKind::Immediate32to64
        )
    })?;
    let width = if i.op0_kind() == OpKind::Memory {
        i.memory_size().size()
    } else {
        i.op0_register().size()
    };
    Some(mask(i.immediate(n), width))
}

/// `mov reg, [mem]`.
fn is_load(i: &Instruction) -> bool {
    i.mnemonic() == Mnemonic::Mov
        && i.op_count() == 2
        && i.op0_kind() == OpKind::Register
        && i.op1_kind() == OpKind::Memory
}

/// Both access the same memory operand (the same `[rip+g]`, or the same registers and
/// displacement).
fn same_memory(a: &Instruction, b: &Instruction) -> bool {
    let mem = |i: &Instruction| (0..i.op_count()).any(|n| i.op_kind(n) == OpKind::Memory);
    if !mem(a) || !mem(b) {
        return false;
    }
    if a.is_ip_rel_memory_operand() || b.is_ip_rel_memory_operand() {
        return a.is_ip_rel_memory_operand()
            && b.is_ip_rel_memory_operand()
            && a.ip_rel_memory_address() == b.ip_rel_memory_address();
    }
    a.memory_base() == b.memory_base()
        && a.memory_index() == b.memory_index()
        && a.memory_index_scale() == b.memory_index_scale()
        && a.memory_displacement64() == b.memory_displacement64()
        && a.memory_segment() == b.memory_segment()
}

/// What happens to the value the load at `insns[at]` puts in a register, following it and its
/// copies along straight-line code (over calls, which keep it in non-volatile registers):
/// `null_checked` (tested against zero: `test r, r`, `and`/`or r, r`, `cmp r, 0`), `pointer`
/// (dereferenced) or `call` (called through), whichever comes first; the constant it is
/// compared with; and where it stopped.
fn follow(
    insns: &[Instruction],
    at: usize,
    info: &mut InstructionInfoFactory,
) -> (Option<&'static str>, Option<u64>, usize) {
    let mut holders = vec![if insns[at].flow_control() == FlowControl::Call {
        Register::RAX
    } else {
        insns[at].op0_register().full_register()
    }];
    let mut cmp = None;
    for (k, next) in insns.iter().enumerate().skip(at + 1).take(24) {
        let held = |n: u32| {
            next.op_kind(n) == OpKind::Register
                && holders.contains(&next.op_register(n).full_register())
        };
        let zero_test = (matches!(
            next.mnemonic(),
            Mnemonic::Test | Mnemonic::And | Mnemonic::Or
        ) && next.op_count() == 2
            && held(0)
            && next.op1_kind() == OpKind::Register
            && next.op0_register() == next.op1_register())
            || (next.mnemonic() == Mnemonic::Cmp && held(0) && compared(next) == Some(0));
        if zero_test {
            return (Some("null_checked"), cmp, k);
        }
        let mem = (0..next.op_count()).any(|i| next.op_kind(i) == OpKind::Memory);
        let addr = holders.contains(&next.memory_base().full_register())
            || holders.contains(&next.memory_index().full_register());
        if mem && addr && next.mnemonic() != Mnemonic::Lea {
            return (Some("pointer"), cmp, k);
        }
        if matches!(
            next.flow_control(),
            FlowControl::IndirectCall | FlowControl::IndirectBranch
        ) && held(0)
        {
            return (Some("call"), cmp, k);
        }
        if held(0)
            && let Some(c) = compared(next)
        {
            cmp = Some(c);
        }
        // A 64-bit copy holds it too; any other write to a holder ends it there.
        let copy = (next.mnemonic() == Mnemonic::Mov
            && next.op_count() == 2
            && next.op0_kind() == OpKind::Register
            && next.op0_register().is_gpr64()
            && held(1)
            && next.op1_register().is_gpr64())
        .then(|| next.op0_register());
        match next.flow_control() {
            FlowControl::Next => {}
            FlowControl::Call => {
                holders.retain(|r| {
                    !matches!(
                        r,
                        Register::RAX
                            | Register::RCX
                            | Register::RDX
                            | Register::R8
                            | Register::R9
                            | Register::R10
                            | Register::R11
                    )
                });
            }
            _ => return (None, cmp, k),
        }
        let written: Vec<Register> = info
            .info(next)
            .used_registers()
            .iter()
            .filter(|u| {
                matches!(
                    u.access(),
                    OpAccess::Write
                        | OpAccess::CondWrite
                        | OpAccess::ReadWrite
                        | OpAccess::ReadCondWrite
                )
            })
            .map(|u| u.register().full_register())
            .collect();
        holders.retain(|r| !written.contains(r));
        if let Some(c) = copy {
            holders.push(c);
        }
        if holders.is_empty() {
            return (None, cmp, k);
        }
    }
    (None, cmp, insns.len())
}
