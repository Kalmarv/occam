//! `occam bin analyze`: a whole-binary structural pass run once per index and stored beside it
//! in `an_*` tables. It scans every function on all cores for thin accessors, callback
//! registrations and lock or atomic operations, partitions the functions into subsystems
//! (Louvain over call, callback, shared-global, vtable and string edges, with high-degree hubs
//! left out and oversized communities split again), labels each subsystem and records the
//! imports it uses, and materializes the cross-subsystem couplings (globals written in one and
//! read in another, locks, callbacks, getters).
//!
//! The tables are dropped and rebuilt by `--force`, rebuilt when [`ANALYSIS_VERSION`] changes,
//! and vanish with the index when it is rebuilt. `clusters`, `couplings` and `seams` run the
//! pass first when it is missing.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::Instant;

use anyhow::Result;
use iced_x86::InstructionInfoFactory;
use rusqlite::params;
use serde::{Deserialize, Serialize};

use crate::db::BinDb;
use crate::deps::writable;
use crate::func_scan::{ArgSync, Callee, FnFacts, FuncTable, Role, SyncSite, scan_function};
use crate::graphs::sccs;
use crate::louvain::{Graph, communities};
use crate::pointers::decode_body;

/// Bump when the `an_*` tables or how they are derived change; older ones are rebuilt.
pub const ANALYSIS_VERSION: i64 = 2;

/// Functions with at least this many distinct callers are hubs (allocators, asserts, string
/// and lock helpers): they join no subsystem and carry no clustering or taint-reach edges.
pub const HUB_CALLERS: usize = 100;
/// Functions calling at least this many distinct functions are hubs too (dispatchers,
/// registration tables).
pub const HUB_CALLEES: usize = 300;
/// Functions called from at least this many other subsystems are shared infrastructure (a
/// pool allocator, a resource-creation wrapper): the DLLs they reach count towards their
/// callers in their own subsystem only, not towards every subsystem calling them.
pub const SHARED_CLUSTERS: usize = 8;
/// Communities with more functions are split again.
pub const MAX_CLUSTER: usize = 1500;
/// Globals accessed by more functions (vtables with more slots and installers, strings with
/// more referencing functions) add no clustering edges.
const GLOBAL_MAX_ACCESSORS: usize = 64;
const VTABLE_MAX_MEMBERS: usize = 256;
const STRING_MAX_REFS: usize = 32;
/// Objects touched by more subsystems are broadcast state, not couplings.
pub const COUPLING_MAX_CLUSTERS: usize = 32;
/// Tags kept per kind per cluster.
const TAGS: usize = 5;

pub(crate) const ANALYSIS_SCHEMA: &str = r#"
-- Written by `occam bin analyze` (meta key `analysis`: version and stats); rebuilt with `analyze --force` and with the index.
-- Thin accessors. kind: getter (returns a value reached from the global: `how` is rax, xmm0 or the out pointer) | setter (stores register argument `how` into it). global_rva is the first address read or written, offset the part of it from the global's own `lea`/`rip` operand. path as `occam bin reads` renders it, with raw `DAT_<va>` labels.
CREATE TABLE IF NOT EXISTS an_accessors(func_rva INTEGER PRIMARY KEY, kind TEXT NOT NULL, global_rva INTEGER NOT NULL, offset INTEGER NOT NULL, loads INTEGER NOT NULL, how TEXT NOT NULL, path TEXT NOT NULL);
-- Function addresses taken (`lea r, [fn]`) and where each first went. how: global (stored at sink_rva) | field (stored into memory through a register) | stack | arg (passed in register argument `arg` to callee_rva, a function or an import slot; NULL for an indirect call) | taken (none of these in the function).
CREATE TABLE IF NOT EXISTS an_callbacks(site_rva INTEGER PRIMARY KEY, func_rva INTEGER NOT NULL, target_rva INTEGER NOT NULL, how TEXT NOT NULL, sink_rva INTEGER, callee_rva INTEGER, arg INTEGER);
-- Atomic and synchronizing operations on globals. role: inc | dec | set | clear | rmw | acquire | release | wait | wake | init | store (see docs/json-schemas.md, occam.bin.couplings). op: the mnemonic or import. via: the wrapper function given the global's address that does the operation on it (through its register arguments, any number of calls deep). Plain constant stores into a lock object are kept: `clear` for a store of 0 to an object something sets atomically, else `store`.
CREATE TABLE IF NOT EXISTS an_sync(site_rva INTEGER NOT NULL, func_rva INTEGER NOT NULL, global_rva INTEGER NOT NULL, role TEXT NOT NULL, op TEXT NOT NULL, via INTEGER);
-- Lock objects: the globals in an_sync grouped into runs at most 8 bytes apart and 64 bytes long (a lock's words, a lock table), from global_rva for span bytes. Distinct functions per role. unpaired: each pair (inc/dec, set/clear, acquire/release, wait/wake) with one side only, noted when an rmw of unknown direction may be the other; asymmetric: some pair is one-sided and no rmw could pair it. initial: the first 8 bytes in the file (NULL when zero-filled).
CREATE TABLE IF NOT EXISTS an_locks(global_rva INTEGER PRIMARY KEY, span INTEGER NOT NULL, initial INTEGER, functions INTEGER NOT NULL, n_inc INTEGER NOT NULL, n_dec INTEGER NOT NULL, n_set INTEGER NOT NULL, n_clear INTEGER NOT NULL, n_rmw INTEGER NOT NULL, n_acquire INTEGER NOT NULL, n_release INTEGER NOT NULL, n_wait INTEGER NOT NULL, n_wake INTEGER NOT NULL, n_init INTEGER NOT NULL, n_store INTEGER NOT NULL, asymmetric INTEGER NOT NULL, unpaired TEXT);
-- Direct calls and tail jumps between functions, thunks followed, self-calls dropped.
CREATE TABLE IF NOT EXISTS an_calls(caller INTEGER NOT NULL, callee INTEGER NOT NULL, sites INTEGER NOT NULL, PRIMARY KEY(caller, callee)) WITHOUT ROWID;
-- Import slots each function uses (calls, jumps and pointer loads, thunks followed).
CREATE TABLE IF NOT EXISTS an_imports(func_rva INTEGER NOT NULL, iat_rva INTEGER NOT NULL, sites INTEGER NOT NULL, PRIMARY KEY(func_rva, iat_rva)) WITHOUT ROWID;
-- Every function: its subsystem (NULL for hubs and functions with no clustering edge), whether it is a hub, distinct callers and callees, callers outside its subsystem, and the distinct other subsystems calling it (8 or more: shared, see an_cluster_taint).
CREATE TABLE IF NOT EXISTS an_members(func_rva INTEGER PRIMARY KEY, cluster INTEGER, hub INTEGER NOT NULL, callers INTEGER NOT NULL, callees INTEGER NOT NULL, ext_callers INTEGER NOT NULL, caller_clusters INTEGER NOT NULL);
-- Subsystems, largest first. internal_calls / external_calls: call edges inside it and crossing its boundary.
CREATE TABLE IF NOT EXISTS an_clusters(id INTEGER PRIMARY KEY, size INTEGER NOT NULL, label TEXT NOT NULL, internal_calls INTEGER NOT NULL, external_calls INTEGER NOT NULL);
-- What names a subsystem. kind: string (a literal its functions reference; rva of the string) | rtti (a class whose vtable they install or fill; rva of the vtable) | import (an import they use; rva of the slot). count: functions; score: count weighted by how specific it is to the subsystem.
CREATE TABLE IF NOT EXISTS an_cluster_tags(cluster INTEGER NOT NULL, kind TEXT NOT NULL, rva INTEGER NOT NULL, text TEXT NOT NULL, count INTEGER NOT NULL, score REAL NOT NULL);
-- The DLLs a subsystem uses: dll (lowercase, no extension), functions calling it directly, their sites, and functions reaching it through direct calls that pass through no hub and enter no shared function (called from 8+ other subsystems) from another subsystem.
CREATE TABLE IF NOT EXISTS an_cluster_taint(cluster INTEGER NOT NULL, dll TEXT NOT NULL, functions INTEGER NOT NULL, sites INTEGER NOT NULL, reach INTEGER NOT NULL);
-- Cross-subsystem edges. kind: global_rw (rva written in from_cluster, read in to_cluster) | getter_flow (written in from_cluster, read through a getter called in to_cluster) | lock_sync (giving operations in from_cluster, taking ones in to_cluster) | callback_reg (from_cluster takes the address of function rva in to_cluster). writers / readers: functions on each side (registration sites for callback_reg); clusters: subsystems touching the object; detail: roles for locks, where the address went for callbacks.
CREATE TABLE IF NOT EXISTS an_couplings(kind TEXT NOT NULL, rva INTEGER NOT NULL, from_cluster INTEGER NOT NULL, to_cluster INTEGER NOT NULL, writers INTEGER NOT NULL, readers INTEGER NOT NULL, clusters INTEGER NOT NULL, detail TEXT);
"#;

const ANALYSIS_INDEXES: &str = r#"
CREATE INDEX IF NOT EXISTS an_accessors_global ON an_accessors(global_rva);
CREATE INDEX IF NOT EXISTS an_callbacks_target ON an_callbacks(target_rva);
CREATE INDEX IF NOT EXISTS an_sync_global ON an_sync(global_rva);
CREATE INDEX IF NOT EXISTS an_calls_callee ON an_calls(callee);
CREATE INDEX IF NOT EXISTS an_members_cluster ON an_members(cluster);
CREATE INDEX IF NOT EXISTS an_cluster_tags_cluster ON an_cluster_tags(cluster);
CREATE INDEX IF NOT EXISTS an_cluster_taint_cluster ON an_cluster_taint(cluster);
CREATE INDEX IF NOT EXISTS an_couplings_from ON an_couplings(from_cluster);
CREATE INDEX IF NOT EXISTS an_couplings_to ON an_couplings(to_cluster);
"#;

const TABLES: [&str; 11] = [
    "an_accessors",
    "an_callbacks",
    "an_sync",
    "an_locks",
    "an_calls",
    "an_imports",
    "an_members",
    "an_clusters",
    "an_cluster_tags",
    "an_cluster_taint",
    "an_couplings",
];

#[derive(Clone, Debug, Default)]
pub struct AnalyzeOptions {
    /// Worker threads (0: every core).
    pub threads: usize,
    /// Rebuild even when the stored analysis is current.
    pub force: bool,
}

/// What the pass found and how long it took (stored in meta `analysis`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AnalyzeReport {
    pub version: i64,
    /// Read from the index: no analysis ran.
    pub cached: bool,
    pub threads: usize,
    pub functions: usize,
    pub call_edges: usize,
    pub getters: usize,
    pub setters: usize,
    pub callbacks: usize,
    pub sync_sites: usize,
    pub locks: usize,
    pub asymmetric_locks: usize,
    pub hubs: usize,
    /// Non-hub functions called from [`SHARED_CLUSTERS`] or more other subsystems.
    pub shared: usize,
    pub clusters: usize,
    pub clustered_functions: usize,
    pub largest_cluster: usize,
    pub couplings: usize,
    /// Globals and locks touched by more than [`COUPLING_MAX_CLUSTERS`] subsystems.
    pub broadcast_objects: usize,
    pub ms_load: f64,
    pub ms_scan: f64,
    pub ms_cluster: f64,
    pub ms_write: f64,
    pub ms_total: f64,
}

/// Everything the pass reads from the index, in memory.
struct Loaded {
    /// Non-thunk functions, sorted: node ids are positions in it.
    nodes: Vec<u32>,
    sizes: Vec<u32>,
    ranges: Vec<Vec<(u32, u32)>>,
    table: FuncTable,
    /// `(caller, callee)` node ids with site counts.
    calls: BTreeMap<(u32, u32), u32>,
    /// `(node, iat_rva)` with site counts.
    imports: BTreeMap<(u32, u32), u32>,
    /// Global rva -> (readers, writers) node ids.
    globals: BTreeMap<u32, (Vec<u32>, Vec<u32>)>,
    /// String rva -> node ids referencing it.
    strings: BTreeMap<u32, Vec<u32>>,
    string_text: HashMap<u32, String>,
    /// Vtable rva -> (class, member node ids: slots and installers).
    vtables: BTreeMap<u32, (Option<String>, Vec<u32>)>,
}

impl Loaded {
    fn id(&self, rva: u32) -> Option<u32> {
        self.nodes.binary_search(&rva).ok().map(|i| i as u32)
    }
}

/// A function's facts with its node id.
struct Scanned {
    facts: Vec<FnFacts>,
}

fn dll_stem(dll: &str) -> String {
    let l = dll.to_ascii_lowercase();
    l.strip_suffix(".dll").unwrap_or(&l).to_string()
}

/// The C and C++ runtimes: used everywhere, so they name no subsystem.
fn generic_dll(stem: &str) -> bool {
    stem.starts_with("api-ms-win-crt-")
        || stem.starts_with("vcruntime")
        || stem.starts_with("msvcp")
        || stem.starts_with("ucrtbase")
}

/// A literal fit to name something: at least 4 characters of letters, digits and common
/// punctuation, at least half letters, with a run of 4 letters holding a vowel and no
/// letter-by-letter case alternation or unbalanced brackets (index "strings" that are really
/// data, such as `|IEcE`, `fff?` or `XhiuihhpvTXfBPDuSG`, fail).
fn readable(t: &str) -> bool {
    let t = t.trim();
    let n = t.chars().count();
    if n < 4
        || !t
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || " _./:%-()[],=!?'#<>".contains(c))
    {
        return false;
    }
    let letters = t.chars().filter(|c| c.is_ascii_alphabetic()).count();
    if letters * 2 < n {
        return false;
    }
    // Data read as text alternates case letter by letter (`TXfBPDuSG`): more than one lone
    // lowercase letter between capitals.
    let b = t.as_bytes();
    let lone = b
        .windows(3)
        .filter(|w| {
            w[0].is_ascii_uppercase() && w[1].is_ascii_lowercase() && w[2].is_ascii_uppercase()
        })
        .count();
    let count = |c: char| t.chars().filter(|&x| x == c).count();
    lone < 2
        && count('[') == count(']')
        && count('(') == count(')')
        && t.split(|c: char| !c.is_ascii_alphabetic())
            .any(|w| w.len() >= 4 && w.chars().any(|c| "aeiouAEIOU".contains(c)))
}

impl BinDb {
    /// The stored analysis report, when current.
    pub fn analysis_report(&self) -> Result<Option<AnalyzeReport>> {
        let Some(s) = self.meta("analysis")? else {
            return Ok(None);
        };
        let Ok(mut r) = serde_json::from_str::<AnalyzeReport>(&s) else {
            return Ok(None);
        };
        if r.version != ANALYSIS_VERSION {
            return Ok(None);
        }
        let n: i64 = self.conn.query_row(
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND name LIKE 'an_%'",
            [],
            |r| r.get(0),
        )?;
        if (n as usize) < TABLES.len() {
            return Ok(None);
        }
        r.cached = true;
        Ok(Some(r))
    }

    /// Run the pass unless a current one is stored (or `force`).
    pub fn analyze(&self, opts: &AnalyzeOptions) -> Result<AnalyzeReport> {
        if !opts.force
            && let Some(r) = self.analysis_report()?
        {
            return Ok(r);
        }
        let threads = if opts.threads == 0 {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
        } else {
            opts.threads
        };
        let t0 = Instant::now();
        let mut rep = AnalyzeReport {
            version: ANALYSIS_VERSION,
            threads,
            ..Default::default()
        };
        let loaded = self.load_for_analysis()?;
        rep.ms_load = t0.elapsed().as_secs_f64() * 1e3;
        let t = Instant::now();
        let scanned = scan_all(self, &loaded, threads);
        rep.ms_scan = t.elapsed().as_secs_f64() * 1e3;
        let t = Instant::now();
        let derived = derive(self, &loaded, &scanned, &mut rep);
        rep.ms_cluster = t.elapsed().as_secs_f64() * 1e3;
        let t = Instant::now();
        self.write_analysis(&loaded, &scanned, &derived)?;
        rep.ms_write = t.elapsed().as_secs_f64() * 1e3;
        rep.ms_total = t0.elapsed().as_secs_f64() * 1e3;
        self.conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES ('analysis', ?1)",
            [serde_json::to_string(&rep)?],
        )?;
        Ok(rep)
    }

    fn load_for_analysis(&self) -> Result<Loaded> {
        let _snap = self.read_snapshot()?;
        let pe = &self.pe;
        let mut nodes = Vec::new();
        let mut sizes = Vec::new();
        let mut entries = Vec::new();
        let mut thunks = HashMap::new();
        {
            let mut st = self
                .conn
                .prepare("SELECT rva, end_rva, kind, thunk_target FROM functions ORDER BY rva")?;
            let mut rows = st.query([])?;
            while let Some(r) = rows.next()? {
                let (rva, end, kind, tt): (u32, u32, String, Option<u32>) =
                    (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?);
                entries.push(rva);
                if kind == "thunk" {
                    if let Some(t) = tt {
                        thunks.insert(rva, t);
                    }
                    continue;
                }
                nodes.push(rva);
                sizes.push(end.saturating_sub(rva));
            }
        }
        let table = FuncTable { entries, thunks };
        let id = |rva: u32| nodes.binary_search(&rva).ok().map(|i| i as u32);
        let mut ranges: Vec<Vec<(u32, u32)>> = vec![Vec::new(); nodes.len()];
        {
            let mut st = self
                .conn
                .prepare("SELECT rva, end_rva, func_rva FROM ranges ORDER BY func_rva, rva")?;
            let mut rows = st.query([])?;
            while let Some(r) = rows.next()? {
                let (b, e, f): (u32, u32, u32) = (r.get(0)?, r.get(1)?, r.get(2)?);
                if let Some(i) = id(f) {
                    ranges[i as usize].push((b, e));
                }
            }
        }
        for (i, r) in ranges.iter_mut().enumerate() {
            if r.is_empty() {
                r.push((nodes[i], nodes[i] + sizes[i]));
            }
        }
        let string_text: HashMap<u32, String> = {
            let mut st = self.conn.prepare("SELECT rva, text FROM strings")?;
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?
        };
        let mut calls: BTreeMap<(u32, u32), u32> = BTreeMap::new();
        let mut imports: BTreeMap<(u32, u32), u32> = BTreeMap::new();
        let mut globals: BTreeMap<u32, (Vec<u32>, Vec<u32>)> = BTreeMap::new();
        let mut strings: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        {
            let mut st = self.conn.prepare(
                "SELECT from_func, to_rva, kind FROM xrefs WHERE from_func IS NOT NULL \
                 AND kind IN ('call','jmp','read','write','icall','ijmp','lea')",
            )?;
            let mut rows = st.query([])?;
            while let Some(r) = rows.next()? {
                let (from, to, kind): (u32, u32, String) = (r.get(0)?, r.get(1)?, r.get(2)?);
                let Some(f) = id(from) else { continue };
                if pe.iat_by_rva.contains_key(&to) {
                    *imports.entry((f, to)).or_default() += 1;
                    continue;
                }
                match kind.as_str() {
                    "call" | "jmp" => {
                        let t = table.final_target(to);
                        if pe.iat_by_rva.contains_key(&t) {
                            *imports.entry((f, t)).or_default() += 1;
                        } else if let Some(c) = id(t)
                            && c != f
                        {
                            *calls.entry((f, c)).or_default() += 1;
                        }
                    }
                    "read" | "write" | "lea" => {
                        if string_text.contains_key(&to) {
                            strings.entry(to).or_default().push(f);
                        } else if kind != "lea" && writable(pe, to) {
                            let e = globals.entry(to).or_default();
                            if kind == "read" { &mut e.0 } else { &mut e.1 }.push(f);
                        }
                    }
                    _ => {}
                }
            }
        }
        for v in strings.values_mut() {
            v.sort_unstable();
            v.dedup();
        }
        for (r, w) in globals.values_mut() {
            r.sort_unstable();
            r.dedup();
            w.sort_unstable();
            w.dedup();
        }
        let mut vtables: BTreeMap<u32, (Option<String>, Vec<u32>)> = BTreeMap::new();
        {
            let mut st = self.conn.prepare("SELECT rva, class FROM vtables")?;
            let mut rows = st.query([])?;
            while let Some(r) = rows.next()? {
                vtables.insert(r.get(0)?, (r.get(1)?, Vec::new()));
            }
            for q in [
                "SELECT vtable_rva, func_rva FROM vtable_slots",
                "SELECT vtable_rva, func_rva FROM vtable_installs",
            ] {
                let mut st = self.conn.prepare(q)?;
                let mut rows = st.query([])?;
                while let Some(r) = rows.next()? {
                    let (v, f): (u32, u32) = (r.get(0)?, r.get(1)?);
                    if let (Some(e), Some(i)) = (vtables.get_mut(&v), id(table.final_target(f))) {
                        e.1.push(i);
                    }
                }
            }
            for e in vtables.values_mut() {
                e.1.sort_unstable();
                e.1.dedup();
            }
        }
        Ok(Loaded {
            nodes,
            sizes,
            ranges,
            table,
            calls,
            imports,
            globals,
            strings,
            string_text,
            vtables,
        })
    }
}

fn scan_all(db: &BinDb, l: &Loaded, threads: usize) -> Scanned {
    let n = l.nodes.len();
    let chunk = n.div_ceil(threads.max(1) * 16).max(256);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let pe = &db.pe;
    let mut parts: Vec<(usize, Vec<FnFacts>)> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..threads.max(1))
            .map(|_| {
                s.spawn(|| {
                    let mut info = InstructionInfoFactory::new();
                    let mut out = Vec::new();
                    loop {
                        let i = next.fetch_add(chunk, std::sync::atomic::Ordering::Relaxed);
                        if i >= n {
                            break;
                        }
                        let end = (i + chunk).min(n);
                        let mut v = Vec::with_capacity(end - i);
                        for k in i..end {
                            let body = decode_body(pe, &l.ranges[k]);
                            v.push(scan_function(
                                pe,
                                &l.table,
                                &body.insns,
                                l.sizes[k],
                                &mut info,
                            ));
                        }
                        out.push((i, v));
                    }
                    out
                })
            })
            .collect();
        hs.into_iter()
            .flat_map(|h| h.join().expect("analysis thread panicked"))
            .collect()
    });
    parts.sort_by_key(|p| p.0);
    Scanned {
        facts: parts.into_iter().flat_map(|p| p.1).collect(),
    }
}

/// One lock or atomic global's operations.
#[derive(Clone, Default)]
struct LockAgg {
    sites: Vec<(u32, u32, Role, String, Option<u32>)>,
}

/// Everything derived from the scan, ready to write.
struct Derived {
    sync: BTreeMap<u32, LockAgg>,
    /// Lock objects: start -> (span, operations).
    locks: BTreeMap<u32, (u32, LockAgg)>,
    hub: Vec<bool>,
    callers: Vec<u32>,
    callees: Vec<u32>,
    /// Node -> cluster id (1-based), 0 for none.
    cluster: Vec<u32>,
    ext_callers: Vec<u32>,
    caller_clusters: Vec<u32>,
    clusters: Vec<ClusterRow>,
    tags: Vec<(u32, &'static str, u32, String, u32, f64)>,
    taint: Vec<(u32, String, u32, u32, u32)>,
    couplings: Vec<CouplingRow>,
}

struct ClusterRow {
    id: u32,
    size: u32,
    label: String,
    internal: u32,
    external: u32,
}

/// Fold operations done through register arguments into the callers that pass a global's
/// address: a wrapper's operation on `[rcx+8]` becomes one on `g+8` at each call passing `&g`.
fn sync_through_wrappers(l: &Loaded, s: &Scanned) -> Vec<(u32, SyncSite)> {
    let mut summary: HashMap<u32, BTreeSet<ArgSync>> = HashMap::new();
    for (i, f) in s.facts.iter().enumerate() {
        if !f.arg_sync.is_empty() {
            summary.insert(l.nodes[i], f.arg_sync.iter().cloned().collect());
        }
    }
    // Arguments passed on: a function passing its own argument to a wrapper is one too.
    for _ in 0..4 {
        let mut grew = false;
        for (i, f) in s.facts.iter().enumerate() {
            let me = l.nodes[i];
            for p in &f.arg_pass {
                let Some(callee) = summary.get(&p.callee) else {
                    continue;
                };
                let add: Vec<ArgSync> = callee
                    .iter()
                    .filter(|a| a.arg == p.arg)
                    .map(|a| ArgSync {
                        arg: p.from,
                        disp: a.disp + p.disp,
                        role: a.role,
                        op: a.op.clone(),
                    })
                    .collect();
                let mine = summary.entry(me).or_default();
                for a in add {
                    grew |= mine.insert(a);
                }
            }
        }
        if !grew {
            break;
        }
    }
    let mut out = Vec::new();
    for (i, f) in s.facts.iter().enumerate() {
        for ga in &f.global_args {
            let Some(sum) = summary.get(&ga.callee) else {
                continue;
            };
            for a in sum.iter().filter(|a| a.arg == ga.arg) {
                let Some(g) = u32::try_from(ga.global as i64 + a.disp).ok() else {
                    continue;
                };
                out.push((
                    i as u32,
                    SyncSite {
                        site: ga.site,
                        global: g,
                        role: a.role,
                        op: a.op.clone(),
                        via: Some(ga.callee),
                    },
                ));
            }
        }
    }
    out
}

fn derive(db: &BinDb, l: &Loaded, s: &Scanned, rep: &mut AnalyzeReport) -> Derived {
    let n = l.nodes.len();
    rep.functions = n;
    rep.call_edges = l.calls.len();
    // --- Locks and atomics.
    let mut sync: BTreeMap<u32, LockAgg> = BTreeMap::new();
    for (i, f) in s.facts.iter().enumerate() {
        for x in &f.sync {
            sync.entry(x.global).or_default().sites.push((
                x.site,
                i as u32,
                x.role,
                x.op.clone(),
                x.via,
            ));
        }
    }
    for (i, x) in sync_through_wrappers(l, s) {
        sync.entry(x.global)
            .or_default()
            .sites
            .push((x.site, i, x.role, x.op, x.via));
    }
    // Lock objects: synchronized words at most 8 bytes apart, spanning at most 64 bytes.
    let mut locks: BTreeMap<u32, (u32, LockAgg)> = BTreeMap::new();
    let mut run: Option<(u32, u32)> = None;
    for (&g, a) in &sync {
        let start = match run {
            Some((start, last)) if g - last <= 8 && g - start < 64 => start,
            _ => g,
        };
        run = Some((start, g));
        let e = locks.entry(start).or_default();
        e.0 = g - start + 8;
        e.1.sites.extend(a.sites.iter().cloned());
    }
    // Plain constant stores into a lock object: a store of 0 releases it when something sets
    // it atomically (test-and-set), else it is a reset or an initial value.
    for (i, f) in s.facts.iter().enumerate() {
        for st in &f.stores {
            let Some((_, (_, a))) = locks
                .range_mut(..=st.global)
                .next_back()
                .filter(|(start, (span, _))| st.global < **start + *span)
            else {
                continue;
            };
            let role = if st.zero && a.sites.iter().any(|x| x.2 == Role::Set) {
                Role::Clear
            } else {
                Role::Store
            };
            let site = (st.site, i as u32, role, "mov".to_string(), None);
            a.sites.push(site.clone());
            sync.entry(st.global).or_default().sites.push(site);
        }
    }
    let dedup = |a: &mut LockAgg| {
        a.sites
            .sort_by(|x, y| (x.0, x.2, &x.3).cmp(&(y.0, y.2, &y.3)));
        a.sites
            .dedup_by(|x, y| x.0 == y.0 && x.2 == y.2 && x.3 == y.3);
    };
    sync.values_mut().for_each(dedup);
    locks.values_mut().for_each(|(_, a)| dedup(a));
    rep.sync_sites = sync.values().map(|a| a.sites.len()).sum();
    rep.locks = locks.len();
    // --- Degrees and hubs.
    let mut callers = vec![0u32; n];
    let mut callees = vec![0u32; n];
    for &(a, b) in l.calls.keys() {
        callees[a as usize] += 1;
        callers[b as usize] += 1;
    }
    let hub: Vec<bool> = (0..n)
        .map(|i| callers[i] as usize >= HUB_CALLERS || callees[i] as usize >= HUB_CALLEES)
        .collect();
    rep.hubs = hub.iter().filter(|&&h| h).count();
    rep.getters = s.facts.iter().filter(|f| f.getter.is_some()).count();
    rep.setters = s.facts.iter().filter(|f| f.setter.is_some()).count();
    rep.callbacks = s.facts.iter().map(|f| f.callbacks.len()).sum();
    // --- Clustering graph: functions, then one node per shared global, vtable and string.
    let mut edges: Vec<(u32, u32, f64)> = Vec::new();
    for &(a, b) in l.calls.keys() {
        if !hub[a as usize] && !hub[b as usize] {
            edges.push((a, b, 1.0));
        }
    }
    for (i, f) in s.facts.iter().enumerate() {
        for c in &f.callbacks {
            if let Some(t) = l.id(l.table.final_target(c.target))
                && t as usize != i
                && !hub[i]
                && !hub[t as usize]
            {
                edges.push((i as u32, t, 1.0));
            }
        }
    }
    let mut next = n as u32;
    let mut star =
        |members: &mut dyn Iterator<Item = u32>, max: usize, edges: &mut Vec<(u32, u32, f64)>| {
            let m: Vec<u32> = members.filter(|&f| !hub[f as usize]).collect();
            if m.len() < 2 || m.len() > max {
                return;
            }
            for f in m {
                edges.push((f, next, 1.0));
            }
            next += 1;
        };
    for (r, w) in l.globals.values() {
        let mut all: Vec<u32> = r.iter().chain(w).copied().collect();
        all.sort_unstable();
        all.dedup();
        star(&mut all.into_iter(), GLOBAL_MAX_ACCESSORS, &mut edges);
    }
    for (_, m) in l.vtables.values() {
        star(&mut m.iter().copied(), VTABLE_MAX_MEMBERS, &mut edges);
    }
    for m in l.strings.values() {
        star(&mut m.iter().copied(), STRING_MAX_REFS, &mut edges);
    }
    let total = next as usize;
    let graph = Graph::new(total, &edges);
    drop(edges);
    let comm = communities(&graph);
    // Split oversized communities (counting functions only) until they fit or stop splitting.
    let mut groups: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for (v, &c) in comm.iter().enumerate() {
        groups.entry(c).or_default().push(v as u32);
    }
    let mut work: Vec<(Vec<u32>, u32)> = groups.into_values().map(|g| (g, 0)).collect();
    let mut leaves: Vec<Vec<u32>> = Vec::new();
    while let Some((g, depth)) = work.pop() {
        let funcs = g.iter().filter(|&&v| (v as usize) < n).count();
        if funcs <= MAX_CLUSTER || depth >= 8 {
            leaves.push(g);
            continue;
        }
        let sub = graph.induced(&g);
        let c = communities(&sub);
        let mut parts: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for (i, &k) in c.iter().enumerate() {
            parts.entry(k).or_default().push(g[i]);
        }
        if parts.len() == 1 {
            leaves.push(g);
            continue;
        }
        work.extend(parts.into_values().map(|p| (p, depth + 1)));
    }
    let mut clusters: Vec<Vec<u32>> = leaves
        .into_iter()
        .map(|g| {
            g.into_iter()
                .filter(|&v| (v as usize) < n && !hub[v as usize])
                .collect::<Vec<u32>>()
        })
        .filter(|g| g.len() >= 2)
        .collect();
    for c in clusters.iter_mut() {
        c.sort_unstable();
    }
    clusters.sort_by(|a, b| b.len().cmp(&a.len()).then(a[0].cmp(&b[0])));
    let mut cluster = vec![0u32; n];
    for (k, c) in clusters.iter().enumerate() {
        for &f in c {
            cluster[f as usize] = k as u32 + 1;
        }
    }
    rep.clusters = clusters.len();
    rep.clustered_functions = clusters.iter().map(Vec::len).sum();
    rep.largest_cluster = clusters.first().map_or(0, Vec::len);
    // --- Boundary calls and entries.
    let mut ext_callers = vec![0u32; n];
    let mut internal = vec![0u32; clusters.len() + 1];
    let mut external = vec![0u32; clusters.len() + 1];
    for &(a, b) in l.calls.keys() {
        let (ca, cb) = (cluster[a as usize], cluster[b as usize]);
        if ca != 0 && ca == cb {
            internal[ca as usize] += 1;
        } else {
            external[ca as usize] += 1;
            external[cb as usize] += 1;
            ext_callers[b as usize] += 1;
        }
    }
    // --- Shared functions: called from many other subsystems.
    let calls: Vec<(u32, u32)> = l.calls.keys().copied().collect();
    let caller_clusters = caller_clusters(&calls, &cluster);
    let shared: Vec<bool> = (0..n)
        .map(|i| !hub[i] && caller_clusters[i] as usize >= SHARED_CLUSTERS)
        .collect();
    rep.shared = shared.iter().filter(|&&s| s).count();
    // --- Taint: DLLs used directly, and reached through non-hub calls that enter no shared
    // function from another subsystem.
    let mut dlls: Vec<String> = Vec::new();
    let mut dll_of: HashMap<u32, usize> = HashMap::new();
    for (&slot, imp) in &db.pe.iat_by_rva {
        let stem = dll_stem(imp.split_once('!').map_or(imp.as_str(), |p| p.0));
        let k = dlls.iter().position(|d| *d == stem).unwrap_or_else(|| {
            dlls.push(stem);
            dlls.len() - 1
        });
        dll_of.insert(slot, k);
    }
    let words = dlls.len().div_ceil(64).max(1);
    let mut direct = vec![0u64; n * words];
    for &(f, slot) in l.imports.keys() {
        if let Some(&k) = dll_of.get(&slot) {
            direct[f as usize * words + k / 64] |= 1 << (k % 64);
        }
    }
    let reach_f = dll_reach(&calls, &hub, &shared, &cluster, &direct, words);
    drop(calls);
    let mut taint = Vec::new();
    let mut sites_by: HashMap<(u32, usize), (HashSet<u32>, u32)> = HashMap::new();
    for (&(f, slot), &sites) in &l.imports {
        let c = cluster[f as usize];
        if let (true, Some(&k)) = (c != 0, dll_of.get(&slot)) {
            let e = sites_by.entry((c, k)).or_default();
            e.0.insert(f);
            e.1 += sites;
        }
    }
    for (k, c) in clusters.iter().enumerate() {
        let id = k as u32 + 1;
        let mut reach = vec![0u32; dlls.len()];
        for &f in c {
            let fw = f as usize * words;
            for (d, r) in reach.iter_mut().enumerate() {
                if reach_f[fw + d / 64] >> (d % 64) & 1 == 1 {
                    *r += 1;
                }
            }
        }
        for (d, name) in dlls.iter().enumerate() {
            let (fns, sites) = sites_by
                .get(&(id, d))
                .map_or((0, 0), |(s, n)| (s.len() as u32, *n));
            if reach[d] > 0 || fns > 0 {
                taint.push((id, name.clone(), fns, sites, reach[d]));
            }
        }
    }
    // --- Tags.
    let mut tags = Vec::new();
    let tag = |kind: &'static str,
               per: &mut dyn Iterator<Item = (u32, String, &Vec<u32>)>,
               tags: &mut Vec<(u32, &'static str, u32, String, u32, f64)>| {
        let mut by: HashMap<u32, Vec<(f64, u32, u32, String)>> = HashMap::new();
        for (rva, text, fns) in per {
            let mut count: BTreeMap<u32, u32> = BTreeMap::new();
            for &f in fns {
                let c = cluster[f as usize];
                if c != 0 {
                    *count.entry(c).or_default() += 1;
                }
            }
            let total = fns.len().max(1) as f64;
            for (c, k) in count {
                let score = k as f64 * (k as f64 / total);
                by.entry(c).or_default().push((score, k, rva, text.clone()));
            }
        }
        for (c, mut v) in by {
            v.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.2.cmp(&b.2)));
            for (score, k, rva, text) in v.into_iter().take(TAGS) {
                tags.push((c, kind, rva, text, k, score));
            }
        }
    };
    tag(
        "string",
        &mut l.strings.iter().filter_map(|(&r, f)| {
            let t = l.string_text.get(&r)?;
            readable(t).then(|| (r, t.clone(), f))
        }),
        &mut tags,
    );
    tag(
        "rtti",
        &mut l
            .vtables
            .iter()
            .filter_map(|(&r, (class, m))| Some((r, class.clone()?, m))),
        &mut tags,
    );
    let mut users: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for &(f, slot) in l.imports.keys() {
        users.entry(slot).or_default().push(f);
    }
    tag(
        "import",
        &mut users.iter().filter_map(|(&slot, f)| {
            let name = db.pe.iat_by_rva.get(&slot)?;
            let (dll, n) = name.split_once('!')?;
            let dll = dll_stem(dll);
            (!generic_dll(&dll)).then(|| (slot, format!("{dll}!{n}"), f))
        }),
        &mut tags,
    );
    tags.sort_by(|a, b| {
        (a.0, a.1)
            .cmp(&(b.0, b.1))
            .then(b.5.total_cmp(&a.5))
            .then(a.2.cmp(&b.2))
    });
    let label_of = |id: u32, c: &[u32]| -> String {
        let best = |kind: &str| {
            tags.iter()
                .filter(|t| t.0 == id && t.1 == kind)
                .max_by(|a, b| a.5.total_cmp(&b.5).then(b.2.cmp(&a.2)))
        };
        if let Some(t) = best("rtti") {
            return t.3.clone();
        }
        if let Some(t) = best("string") {
            let s: String = t.3.split_whitespace().collect::<Vec<_>>().join(" ");
            let s: String = s.chars().take(48).collect();
            return format!("\"{s}\"");
        }
        if let Some(t) = best("import") {
            return t.3.clone();
        }
        let top = c
            .iter()
            .max_by_key(|&&f| (ext_callers[f as usize], std::cmp::Reverse(f)))
            .copied()
            .unwrap_or(c[0]);
        format!("FUN_{:x}", db.va(l.nodes[top as usize]))
    };
    let rows: Vec<ClusterRow> = clusters
        .iter()
        .enumerate()
        .map(|(k, c)| ClusterRow {
            id: k as u32 + 1,
            size: c.len() as u32,
            label: label_of(k as u32 + 1, c),
            internal: internal[k + 1],
            external: external[k + 1],
        })
        .collect();
    // --- Couplings.
    let couplings = couplings(l, s, &locks, &cluster, rep);
    rep.couplings = couplings.len();
    rep.asymmetric_locks = locks.values().filter(|(_, a)| lock_counts(a).1).count();
    Derived {
        sync,
        locks,
        hub,
        callers,
        callees,
        cluster,
        ext_callers,
        caller_clusters,
        clusters: rows,
        tags,
        taint,
        couplings,
    }
}

/// Per function, the distinct subsystems other than its own its callers are in.
fn caller_clusters(calls: &[(u32, u32)], cluster: &[u32]) -> Vec<u32> {
    let mut seen: HashSet<(u32, u32)> = HashSet::new();
    let mut k = vec![0u32; cluster.len()];
    for &(a, b) in calls {
        let ca = cluster[a as usize];
        if ca != 0 && ca != cluster[b as usize] && seen.insert((b, ca)) {
            k[b as usize] += 1;
        }
    }
    k
}

/// Per function, `words` bitset words of the DLLs it uses (`direct`) or reaches through
/// calls that touch no hub and enter no shared function from another subsystem.
fn dll_reach(
    calls: &[(u32, u32)],
    hub: &[bool],
    shared: &[bool],
    cluster: &[u32],
    direct: &[u64],
    words: usize,
) -> Vec<u64> {
    let n = hub.len();
    let mut succ: Vec<Vec<u32>> = vec![Vec::new(); n];
    for &(a, b) in calls {
        let (ai, bi) = (a as usize, b as usize);
        if hub[ai] || hub[bi] || (shared[bi] && cluster[ai] != cluster[bi]) {
            continue;
        }
        succ[ai].push(b);
    }
    // Over the components, callees complete first.
    let (comp, ncomp) = sccs(&succ);
    let mut members: Vec<Vec<u32>> = vec![Vec::new(); ncomp];
    for (v, &c) in comp.iter().enumerate() {
        members[c as usize].push(v as u32);
    }
    let mut reach_c = vec![0u64; ncomp * words];
    for c in 0..ncomp {
        let mut acc = vec![0u64; words];
        for &v in &members[c] {
            for w in 0..words {
                acc[w] |= direct[v as usize * words + w];
            }
            for &t in &succ[v as usize] {
                let tc = comp[t as usize] as usize;
                if tc != c {
                    for w in 0..words {
                        acc[w] |= reach_c[tc * words + w];
                    }
                }
            }
        }
        reach_c[c * words..(c + 1) * words].copy_from_slice(&acc);
    }
    let mut out = vec![0u64; n * words];
    for v in 0..n {
        let c = comp[v] as usize;
        out[v * words..(v + 1) * words].copy_from_slice(&reach_c[c * words..(c + 1) * words]);
    }
    out
}

/// Distinct functions per role; whether one side of a pair has no functions and no `rmw`
/// (direction unknown) could be it; and every one-sided pair, noted when `rmw` may pair it.
fn lock_counts(a: &LockAgg) -> ([u32; 11], bool, Vec<String>) {
    let mut per: BTreeMap<Role, BTreeSet<u32>> = BTreeMap::new();
    for s in &a.sites {
        per.entry(s.2).or_default().insert(s.1);
    }
    let mut counts = [0u32; 11];
    for (k, r) in Role::ALL.iter().enumerate() {
        counts[k] = per.get(r).map_or(0, |s| s.len() as u32);
    }
    let get = |r: Role| per.get(&r).map_or(0, |s| s.len());
    let rmw = get(Role::Rmw) > 0;
    let mut unpaired = Vec::new();
    for (x, y) in Role::PAIRS {
        let (have, missing) = match (get(x), get(y)) {
            (0, 0) | (1.., 1..) => continue,
            (_, 0) => (x, y),
            (0, _) => (y, x),
        };
        let maybe = if rmw { " (rmw may pair it)" } else { "" };
        unpaired.push(format!(
            "{} without {}{maybe}",
            have.as_str(),
            missing.as_str()
        ));
    }
    (counts, !rmw && !unpaired.is_empty(), unpaired)
}

type CouplingRow = (&'static str, u32, u32, u32, u32, u32, u32, String);

fn couplings(
    l: &Loaded,
    s: &Scanned,
    locks: &BTreeMap<u32, (u32, LockAgg)>,
    cluster: &[u32],
    rep: &mut AnalyzeReport,
) -> Vec<CouplingRow> {
    let mut out: Vec<CouplingRow> = Vec::new();
    let count = |fns: &mut dyn Iterator<Item = u32>| -> BTreeMap<u32, u32> {
        let mut m: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
        for f in fns {
            let c = cluster[f as usize];
            if c != 0 {
                m.entry(c).or_default().insert(f);
            }
        }
        m.into_iter().map(|(c, s)| (c, s.len() as u32)).collect()
    };
    // Callers of each accessor.
    let mut callers_of: HashMap<u32, Vec<u32>> = HashMap::new();
    for &(a, b) in l.calls.keys() {
        callers_of.entry(b).or_default().push(a);
    }
    let mut getter_callers: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let mut setter_callers: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for (i, f) in s.facts.iter().enumerate() {
        let cs = callers_of.get(&(i as u32)).cloned().unwrap_or_default();
        if let Some(g) = &f.getter
            && let Ok(at) = u32::try_from(g.path.first())
        {
            getter_callers
                .entry(at)
                .or_default()
                .extend(cs.iter().copied());
        } else if let Some(st) = &f.setter
            && let Ok(at) = u32::try_from(st.global as i64 + st.offset)
        {
            setter_callers.entry(at).or_default().extend(cs);
        }
    }
    let keys: BTreeSet<u32> = l
        .globals
        .keys()
        .chain(getter_callers.keys())
        .chain(setter_callers.keys())
        .copied()
        .collect();
    let empty = Vec::new();
    for g in keys {
        let (r, w) = l.globals.get(&g).map_or((&empty, &empty), |(r, w)| (r, w));
        let gc = getter_callers.get(&g).unwrap_or(&empty);
        let sc = setter_callers.get(&g).unwrap_or(&empty);
        let wc = count(&mut w.iter().chain(sc).copied());
        if wc.is_empty() {
            continue;
        }
        let rc = count(&mut r.iter().copied());
        let gcc = count(&mut gc.iter().copied());
        let touching: BTreeSet<u32> = wc
            .keys()
            .chain(rc.keys())
            .chain(gcc.keys())
            .copied()
            .collect();
        if touching.len() < 2 {
            continue;
        }
        if touching.len() > COUPLING_MAX_CLUSTERS {
            rep.broadcast_objects += 1;
            continue;
        }
        let t = touching.len() as u32;
        for (&a, &nw) in &wc {
            for (&b, &nr) in &rc {
                if a != b {
                    out.push(("global_rw", g, a, b, nw, nr, t, String::new()));
                }
            }
            for (&b, &nr) in &gcc {
                if a != b && !rc.contains_key(&b) {
                    out.push(("getter_flow", g, a, b, nw, nr, t, String::new()));
                }
            }
        }
    }
    for (&g, (_, a)) in locks {
        // `rmw` (direction unknown) fills a side only when no operation names it.
        let side = |want: fn(Role) -> bool| {
            let explicit = a.sites.iter().any(|x| x.2 != Role::Rmw && want(x.2));
            count(
                &mut a
                    .sites
                    .iter()
                    .filter(|x| want(x.2) && (x.2 != Role::Rmw || !explicit))
                    .map(|x| x.1),
            )
        };
        let give = side(|r| r.sides().1);
        let take = side(|r| r.sides().0);
        let touching: BTreeSet<u32> = give.keys().chain(take.keys()).copied().collect();
        if touching.len() < 2 {
            continue;
        }
        if touching.len() > COUPLING_MAX_CLUSTERS {
            rep.broadcast_objects += 1;
            continue;
        }
        let roles: BTreeSet<&str> = a.sites.iter().map(|x| x.2.as_str()).collect();
        let detail = roles.into_iter().collect::<Vec<_>>().join(",");
        for (&x, &nw) in &give {
            for (&y, &nr) in &take {
                if x != y {
                    out.push((
                        "lock_sync",
                        g,
                        x,
                        y,
                        nw,
                        nr,
                        touching.len() as u32,
                        detail.clone(),
                    ));
                }
            }
        }
    }
    let mut cb: BTreeMap<(u32, u32, u32), (u32, BTreeSet<String>)> = BTreeMap::new();
    for (i, f) in s.facts.iter().enumerate() {
        let a = cluster[i];
        for c in &f.callbacks {
            let Some(t) = l.id(l.table.final_target(c.target)) else {
                continue;
            };
            let b = cluster[t as usize];
            if a == 0 || b == 0 || a == b {
                continue;
            }
            let how = match (c.how, c.sink, c.callee, c.arg) {
                ("global", Some(g), _, _) => format!("global 0x{g:x}"),
                ("arg", _, Some(Callee::Func(r) | Callee::Import(r)), Some(k)) => {
                    format!("arg {k} to 0x{r:x}")
                }
                (h, ..) => h.to_string(),
            };
            let e = cb.entry((l.nodes[t as usize], a, b)).or_default();
            e.0 += 1;
            e.1.insert(how);
        }
    }
    for ((t, a, b), (n, how)) in cb {
        let detail = how.into_iter().take(4).collect::<Vec<_>>().join("; ");
        out.push(("callback_reg", t, a, b, n, 1, 2, detail));
    }
    out
}

impl BinDb {
    fn write_analysis(&self, l: &Loaded, s: &Scanned, d: &Derived) -> Result<()> {
        let c = &self.conn;
        c.execute_batch("BEGIN IMMEDIATE")?;
        let res = (|| -> Result<()> {
            for t in TABLES {
                c.execute_batch(&format!("DROP TABLE IF EXISTS {t};"))?;
            }
            c.execute_batch(ANALYSIS_SCHEMA)?;
            let va = |r: u32| self.va(r);
            {
                let mut st =
                    c.prepare("INSERT INTO an_accessors VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)")?;
                for (i, f) in s.facts.iter().enumerate() {
                    if let Some(g) = &f.getter {
                        let Ok(at) = u32::try_from(g.path.first()) else {
                            continue;
                        };
                        st.execute(params![
                            l.nodes[i],
                            "getter",
                            at,
                            g.path.steps[0].off,
                            g.path.loads(),
                            g.how.text(),
                            g.path.render_with(format!("DAT_{:x}", va(g.path.global)))
                        ])?;
                    } else if let Some(x) = &f.setter {
                        let Ok(at) = u32::try_from(x.global as i64 + x.offset) else {
                            continue;
                        };
                        let path = match x.offset {
                            0 => format!("DAT_{:x}", va(x.global)),
                            o if o > 0 => format!("DAT_{:x}+0x{o:x}", va(x.global)),
                            o => format!("DAT_{:x}-0x{:x}", va(x.global), o.unsigned_abs()),
                        };
                        st.execute(params![
                            l.nodes[i],
                            "setter",
                            at,
                            x.offset,
                            0,
                            crate::getters::ARG_NAMES[x.arg as usize],
                            path
                        ])?;
                    }
                }
            }
            {
                let mut st = c.prepare(
                    "INSERT OR IGNORE INTO an_callbacks VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                )?;
                for (i, f) in s.facts.iter().enumerate() {
                    for cb in &f.callbacks {
                        st.execute(params![
                            cb.site,
                            l.nodes[i],
                            l.table.final_target(cb.target),
                            cb.how,
                            cb.sink,
                            cb.callee.and_then(Callee::rva),
                            cb.arg
                        ])?;
                    }
                }
            }
            {
                let mut st = c.prepare("INSERT INTO an_sync VALUES (?1, ?2, ?3, ?4, ?5, ?6)")?;
                for (&g, a) in &d.sync {
                    for x in &a.sites {
                        st.execute(params![
                            x.0,
                            l.nodes[x.1 as usize],
                            g,
                            x.2.as_str(),
                            x.3,
                            x.4
                        ])?;
                    }
                }
                let mut lk = c.prepare(
                    "INSERT INTO an_locks VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
                )?;
                for (&g, (span, a)) in &d.locks {
                    let (n, asym, unpaired) = lock_counts(a);
                    let fns: BTreeSet<u32> = a.sites.iter().map(|x| x.1).collect();
                    let initial = self
                        .pe
                        .slice_at_rva(g, 8)
                        .filter(|b| b.len() == 8)
                        .map(|b| i64::from_le_bytes(b.try_into().unwrap()));
                    lk.execute(params![
                        g,
                        span,
                        initial,
                        fns.len() as i64,
                        n[0],
                        n[1],
                        n[2],
                        n[3],
                        n[4],
                        n[5],
                        n[6],
                        n[7],
                        n[8],
                        n[9],
                        n[10],
                        asym,
                        (!unpaired.is_empty()).then(|| unpaired.join("; "))
                    ])?;
                }
            }
            {
                let mut st = c.prepare("INSERT INTO an_calls VALUES (?1, ?2, ?3)")?;
                for (&(a, b), &n) in &l.calls {
                    st.execute(params![l.nodes[a as usize], l.nodes[b as usize], n])?;
                }
                let mut st = c.prepare("INSERT INTO an_imports VALUES (?1, ?2, ?3)")?;
                for (&(f, slot), &n) in &l.imports {
                    st.execute(params![l.nodes[f as usize], slot, n])?;
                }
            }
            {
                let mut st =
                    c.prepare("INSERT INTO an_members VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)")?;
                for i in 0..l.nodes.len() {
                    let cl = d.cluster[i];
                    st.execute(params![
                        l.nodes[i],
                        (cl != 0).then_some(cl),
                        d.hub[i],
                        d.callers[i],
                        d.callees[i],
                        d.ext_callers[i],
                        d.caller_clusters[i]
                    ])?;
                }
                let mut st = c.prepare("INSERT INTO an_clusters VALUES (?1, ?2, ?3, ?4, ?5)")?;
                for r in &d.clusters {
                    st.execute(params![r.id, r.size, r.label, r.internal, r.external])?;
                }
                let mut st =
                    c.prepare("INSERT INTO an_cluster_tags VALUES (?1, ?2, ?3, ?4, ?5, ?6)")?;
                for t in &d.tags {
                    st.execute(params![t.0, t.1, t.2, t.3, t.4, t.5])?;
                }
                let mut st =
                    c.prepare("INSERT INTO an_cluster_taint VALUES (?1, ?2, ?3, ?4, ?5)")?;
                for t in &d.taint {
                    st.execute(params![t.0, t.1, t.2, t.3, t.4])?;
                }
                let mut st =
                    c.prepare("INSERT INTO an_couplings VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)")?;
                for x in &d.couplings {
                    st.execute(params![
                        x.0,
                        x.1,
                        x.2,
                        x.3,
                        x.4,
                        x.5,
                        x.6,
                        (!x.7.is_empty()).then_some(&x.7)
                    ])?;
                }
            }
            c.execute_batch(ANALYSIS_INDEXES)?;
            Ok(())
        })();
        match res {
            Ok(()) => {
                c.execute_batch("COMMIT")?;
                Ok(())
            }
            Err(e) => {
                let _ = c.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DLL reach on a synthetic graph: `s` (cluster 1) uses DLL 0 and is called by `l` in its
    /// own cluster and by `callers` functions each in a cluster of its own; `x` (cluster 90)
    /// calls `y` (cluster 91, one caller cluster), which uses DLL 1; `z` calls hub `h`, which
    /// uses DLL 0.
    fn reach_with(callers: u32) -> (Vec<u32>, Vec<u64>, [usize; 4]) {
        let (s, l, x, y, z, h) = (0u32, 1, 2, 3, 4, 5);
        let first = 6;
        let n = (first + callers) as usize;
        let mut cluster = vec![0u32; n];
        cluster[s as usize] = 1;
        cluster[l as usize] = 1;
        cluster[x as usize] = 90;
        cluster[y as usize] = 91;
        cluster[z as usize] = 92;
        let mut calls = vec![(l, s), (x, y), (z, h)];
        for i in 0..callers {
            cluster[(first + i) as usize] = 2 + i;
            calls.push((first + i, s));
        }
        let mut hub = vec![false; n];
        hub[h as usize] = true;
        let mut direct = vec![0u64; n];
        direct[s as usize] = 1;
        direct[y as usize] = 2;
        direct[h as usize] = 1;
        let k = caller_clusters(&calls, &cluster);
        let shared: Vec<bool> = (0..n)
            .map(|i| !hub[i] && k[i] as usize >= SHARED_CLUSTERS)
            .collect();
        let reach = dll_reach(&calls, &hub, &shared, &cluster, &direct, 1);
        (k, reach, [s as usize, l as usize, x as usize, z as usize])
    }

    #[test]
    fn shared_functions_keep_their_dlls_inside_their_own_subsystem() {
        let (k, reach, [s, l, x, z]) = reach_with(10);
        assert_eq!(k[s], 10);
        assert_eq!(reach[s], 1, "the direct user keeps its DLL");
        assert_eq!(reach[l], 1, "so does its own subsystem");
        for (c, r) in reach.iter().enumerate().skip(6) {
            assert_eq!(
                *r, 0,
                "caller {c} inherits nothing through the shared function"
            );
        }
        assert_eq!(
            reach[x], 2,
            "a subsystem-specific callee still carries its DLL across"
        );
        assert_eq!(reach[z], 0, "hubs carry nothing");
    }

    #[test]
    fn functions_called_from_few_subsystems_still_carry_their_dlls() {
        let n = SHARED_CLUSTERS as u32 - 1;
        let (k, reach, [s, ..]) = reach_with(n);
        assert_eq!(k[s], n);
        for (c, r) in reach.iter().enumerate().skip(6) {
            assert_eq!(*r, 1, "caller {c}");
        }
    }

    #[test]
    fn readable_strings_name_things_and_data_does_not() {
        for ok in [
            "water_draw",
            "SfxLoudness_VolOffsetMax_%s",
            "DesiredBlendInDuration",
            "platform:/data/grassPivotPositionTables",
            "[Warning] Cache is locked! Skipping!",
        ] {
            assert!(readable(ok), "{ok}");
        }
        for bad in [
            "3DUe]ejGjham]jPtnoguRtjl-r",
            "|IEcE",
            "zmt",
            "fff?",
            "UHO~",
            " (08",
            "XhiuihhpvTXfBPDuSG[KLI-",
            "1234",
        ] {
            assert!(!readable(bad), "{bad}");
        }
    }

    #[test]
    fn runtime_dlls_are_generic() {
        assert!(generic_dll("api-ms-win-crt-math-l1-1-0"));
        assert!(generic_dll("vcruntime140"));
        assert!(!generic_dll("d3d12_xs"));
        assert!(!generic_dll("api-ms-win-core-synch-l1-1-0"));
    }
}
