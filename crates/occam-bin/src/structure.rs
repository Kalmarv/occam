//! `occam bin clusters` and `occam bin couplings`: queries over the subsystems and
//! cross-subsystem couplings `occam bin analyze` stores.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::analyze::{AnalyzeOptions, AnalyzeReport, COUPLING_MAX_CLUSTERS};
use crate::db::BinDb;

/// DLLs that put code on the GPU / console side of the CPU boundary when `--taint` is not
/// given (substrings of the DLL name, case-insensitive).
pub const PLATFORM_DLLS: [&str; 7] = [
    "d3d12",
    "xg_xs",
    "acphal",
    "xapu",
    "chad",
    "xboxbvh",
    "fidelityfx",
];

pub(crate) fn dll_matches(dll: &str, patterns: &[String]) -> bool {
    let d = dll.to_ascii_lowercase();
    patterns.iter().any(|p| d.contains(&p.to_ascii_lowercase()))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClusterRef {
    pub id: u32,
    pub label: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClusterTag {
    pub rva: u32,
    pub va: u64,
    pub text: String,
    /// Functions of the cluster referencing it.
    pub count: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClusterTaint {
    pub dll: String,
    /// Functions calling it directly.
    pub functions: u32,
    pub sites: u32,
    /// Functions reaching it through direct calls not passing through a hub.
    pub reach: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClusterEntry {
    pub rva: u32,
    pub va: u64,
    pub name: String,
    /// Distinct callers outside the cluster.
    pub ext_callers: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Cluster {
    pub id: u32,
    pub label: String,
    pub size: u32,
    pub internal_calls: u32,
    pub external_calls: u32,
    /// `internal_calls / (internal_calls + external_calls)`.
    pub cohesion: f64,
    pub strings: Vec<ClusterTag>,
    pub rtti: Vec<ClusterTag>,
    pub imports: Vec<ClusterTag>,
    /// Most used first.
    pub taint: Vec<ClusterTaint>,
    pub entries: Vec<ClusterEntry>,
}

#[derive(Clone, Debug, Default)]
pub struct ClustersOptions {
    pub taint: Vec<String>,
    pub filter: Option<String>,
    pub limit: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClustersReport {
    pub analysis: AnalyzeReport,
    /// Clusters matching the filters (before `--limit`); with `--taint`, those using the
    /// DLLs most come first.
    pub total: usize,
    pub clusters: Vec<Cluster>,
}

#[derive(Clone, Debug, Default)]
pub struct CouplingsOptions {
    /// A cluster id, or text its label contains.
    pub cluster: Option<String>,
    /// DLL patterns defining the boundary; given, only couplings crossing it are listed.
    pub taint: Vec<String>,
    pub locks_only: bool,
    pub limit: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Coupling {
    pub kind: String,
    pub rva: u32,
    pub va: u64,
    pub name: String,
    pub from: ClusterRef,
    pub to: ClusterRef,
    pub writers: u32,
    pub readers: u32,
    /// Clusters touching the object.
    pub clusters: u32,
    /// Objects coupling the same two clusters the same way, folded into this, the best one.
    pub objects: u32,
    /// One side uses the boundary DLLs and the other does not.
    pub crosses: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asymmetric: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub score: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LockSite {
    pub rva: u32,
    pub va: u64,
    pub func_rva: u32,
    pub at: String,
    pub role: String,
    pub op: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Lock {
    pub rva: u32,
    pub va: u64,
    /// Bytes of the lock object: its synchronized words at most 8 bytes apart.
    pub span: u32,
    pub name: String,
    /// The first 8 bytes in the file as hex; absent for zero-initialized memory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initial: Option<String>,
    pub functions: u32,
    /// Distinct functions per role (roles with none left out).
    pub roles: BTreeMap<String, u32>,
    pub asymmetric: bool,
    pub unpaired: Vec<String>,
    pub crosses: bool,
    pub clusters: Vec<ClusterRef>,
    /// Up to 8, taking and giving roles first.
    pub sites: Vec<LockSite>,
    pub total_sites: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CouplingsReport {
    /// DLL patterns `crosses` is measured against.
    pub boundary: Vec<String>,
    /// `--taint` was given: only crossing couplings and locks are listed.
    pub crossing_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cluster: Option<ClusterRef>,
    /// Couplings after folding, before `--limit`.
    pub total: usize,
    pub couplings: Vec<Coupling>,
    pub total_locks: usize,
    pub locks: Vec<Lock>,
}

impl BinDb {
    fn cluster_labels(&self) -> Result<HashMap<u32, String>> {
        let mut st = self.conn.prepare("SELECT id, label FROM an_clusters")?;
        Ok(st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?)
    }

    /// Clusters whose DLLs (direct or reached) match any pattern.
    fn tainted_clusters(&self, patterns: &[String]) -> Result<HashSet<u32>> {
        let mut st = self
            .conn
            .prepare("SELECT cluster, dll FROM an_cluster_taint")?;
        let rows: Vec<(u32, String)> = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows
            .into_iter()
            .filter(|(_, d)| dll_matches(d, patterns))
            .map(|(c, _)| c)
            .collect())
    }

    /// The clusters a `--cluster` argument names: an id, or label text.
    pub(crate) fn clusters_named(&self, spec: &str) -> Result<Vec<ClusterRef>> {
        let labels = self.cluster_labels()?;
        if let Ok(id) = spec.trim().parse::<u32>() {
            return match labels.get(&id) {
                Some(l) => Ok(vec![ClusterRef {
                    id,
                    label: l.clone(),
                }]),
                None => bail!("no cluster {id}"),
            };
        }
        let s = spec.to_ascii_lowercase();
        let mut v: Vec<ClusterRef> = labels
            .into_iter()
            .filter(|(_, l)| l.to_ascii_lowercase().contains(&s))
            .map(|(id, label)| ClusterRef { id, label })
            .collect();
        v.sort_by_key(|c| c.id);
        if v.is_empty() {
            bail!("no cluster label contains '{spec}' (see `occam bin clusters`)");
        }
        Ok(v)
    }

    pub fn clusters(&self, opts: &ClustersOptions) -> Result<ClustersReport> {
        let analysis = self.analyze(&AnalyzeOptions::default())?;
        let _snap = self.read_snapshot()?;
        let mut tags: HashMap<u32, Vec<(String, ClusterTag)>> = HashMap::new();
        {
            let mut st = self.conn.prepare(
                "SELECT cluster, kind, rva, text, count FROM an_cluster_tags ORDER BY cluster, kind, score DESC, rva",
            )?;
            let mut rows = st.query([])?;
            while let Some(r) = rows.next()? {
                let rva: u32 = r.get(2)?;
                tags.entry(r.get(0)?).or_default().push((
                    r.get(1)?,
                    ClusterTag {
                        rva,
                        va: self.va(rva),
                        text: r.get(3)?,
                        count: r.get(4)?,
                    },
                ));
            }
        }
        let mut taint: HashMap<u32, Vec<ClusterTaint>> = HashMap::new();
        {
            let mut st = self.conn.prepare(
                "SELECT cluster, dll, functions, sites, reach FROM an_cluster_taint ORDER BY cluster, functions DESC, reach DESC, dll",
            )?;
            let mut rows = st.query([])?;
            while let Some(r) = rows.next()? {
                taint.entry(r.get(0)?).or_default().push(ClusterTaint {
                    dll: r.get(1)?,
                    functions: r.get(2)?,
                    sites: r.get(3)?,
                    reach: r.get(4)?,
                });
            }
        }
        let filter = opts.filter.as_deref().map(str::to_ascii_lowercase);
        let mut st = self.conn.prepare(
            "SELECT id, size, label, internal_calls, external_calls FROM an_clusters ORDER BY id",
        )?;
        let rows: Vec<(u32, u32, String, u32, u32)> = st
            .query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })?
            .collect::<rusqlite::Result<_>>()?;
        let mut entries = self.conn.prepare(
            "SELECT func_rva, ext_callers FROM an_members WHERE cluster=?1 ORDER BY ext_callers DESC, func_rva LIMIT 5",
        )?;
        let mut matching = Vec::new();
        for (id, size, label, internal, external) in rows {
            let t = taint.remove(&id).unwrap_or_default();
            let tg = tags.remove(&id).unwrap_or_default();
            if !opts.taint.is_empty() && !t.iter().any(|x| dll_matches(&x.dll, &opts.taint)) {
                continue;
            }
            if let Some(f) = &filter
                && !label.to_ascii_lowercase().contains(f)
                && !tg
                    .iter()
                    .any(|(_, x)| x.text.to_ascii_lowercase().contains(f))
            {
                continue;
            }
            matching.push((id, size, label, internal, external, t, tg));
        }
        // With `--taint`, the clusters using those DLLs most come first.
        if !opts.taint.is_empty() {
            let usage = |t: &[ClusterTaint]| {
                t.iter()
                    .filter(|x| dll_matches(&x.dll, &opts.taint))
                    .fold((0u32, 0u32), |(f, r), x| (f + x.functions, r + x.reach))
            };
            matching.sort_by(|a, b| usage(&b.5).cmp(&usage(&a.5)).then(a.0.cmp(&b.0)));
        }
        let total = matching.len();
        let mut out = Vec::new();
        for (id, size, label, internal, external, t, tg) in matching.into_iter().take(opts.limit) {
            let pick = |kind: &str| -> Vec<ClusterTag> {
                tg.iter()
                    .filter(|(k, _)| k == kind)
                    .map(|(_, x)| x.clone())
                    .collect()
            };
            let es: Vec<ClusterEntry> = entries
                .query_map([id], |r| Ok((r.get::<_, u32>(0)?, r.get::<_, u32>(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?
                .into_iter()
                .map(|(rva, ext)| ClusterEntry {
                    rva,
                    va: self.va(rva),
                    name: self.func_label(rva),
                    ext_callers: ext,
                })
                .collect();
            out.push(Cluster {
                id,
                label,
                size,
                internal_calls: internal,
                external_calls: external,
                cohesion: if internal + external == 0 {
                    0.0
                } else {
                    internal as f64 / (internal + external) as f64
                },
                strings: pick("string"),
                rtti: pick("rtti"),
                imports: pick("import"),
                taint: t,
                entries: es,
            });
        }
        Ok(ClustersReport {
            analysis,
            total,
            clusters: out,
        })
    }

    pub fn couplings(&self, opts: &CouplingsOptions) -> Result<CouplingsReport> {
        self.analyze(&AnalyzeOptions::default())?;
        let _snap = self.read_snapshot()?;
        let labels = self.cluster_labels()?;
        let cref = |id: u32| ClusterRef {
            id,
            label: labels.get(&id).cloned().unwrap_or_default(),
        };
        let crossing_only = !opts.taint.is_empty();
        let boundary: Vec<String> = if crossing_only {
            opts.taint.clone()
        } else {
            PLATFORM_DLLS.iter().map(|s| s.to_string()).collect()
        };
        let tainted = self.tainted_clusters(&boundary)?;
        let wanted: Option<Vec<ClusterRef>> = opts
            .cluster
            .as_deref()
            .map(|s| self.clusters_named(s))
            .transpose()?;
        let wanted_ids: Option<HashSet<u32>> =
            wanted.as_ref().map(|v| v.iter().map(|c| c.id).collect());
        let in_scope = |a: u32, b: u32| {
            wanted_ids
                .as_ref()
                .is_none_or(|w| w.contains(&a) || w.contains(&b))
        };
        // Locks.
        let mut asym: HashMap<u32, bool> = HashMap::new();
        let mut spans: BTreeMap<u32, u32> = BTreeMap::new();
        let mut lock_rows = Vec::new();
        {
            let mut st = self.conn.prepare(
                "SELECT global_rva, span, initial, functions, n_inc, n_dec, n_set, n_clear, n_rmw, n_acquire, n_release, n_wait, n_wake, n_init, n_store, asymmetric, unpaired FROM an_locks",
            )?;
            let mut rows = st.query([])?;
            while let Some(r) = rows.next()? {
                let g: u32 = r.get(0)?;
                let span: u32 = r.get(1)?;
                let a: bool = r.get(15)?;
                asym.insert(g, a);
                spans.insert(g, span);
                let mut roles = BTreeMap::new();
                for (k, role) in crate::func_scan::Role::ALL.iter().enumerate() {
                    let n: u32 = r.get(4 + k)?;
                    if n > 0 {
                        roles.insert(role.as_str().to_string(), n);
                    }
                }
                let initial: Option<i64> = r.get(2)?;
                let unpaired: Option<String> = r.get(16)?;
                lock_rows.push((
                    g,
                    initial,
                    r.get::<_, u32>(3)?,
                    roles,
                    a,
                    unpaired
                        .map(|u| u.split("; ").map(str::to_string).collect::<Vec<String>>())
                        .unwrap_or_default(),
                ));
            }
        }
        let mut lock_clusters: HashMap<u32, BTreeSet<u32>> = HashMap::new();
        {
            let mut st = self.conn.prepare(
                "SELECT DISTINCT s.global_rva, m.cluster FROM an_sync s JOIN an_members m ON m.func_rva = s.func_rva WHERE m.cluster IS NOT NULL",
            )?;
            let mut rows = st.query([])?;
            while let Some(r) = rows.next()? {
                let g: u32 = r.get(0)?;
                // The lock object holding this word.
                if let Some((&start, _)) =
                    spans.range(..=g).next_back().filter(|(s, n)| g < **s + **n)
                {
                    lock_clusters.entry(start).or_default().insert(r.get(1)?);
                }
            }
        }
        // Couplings.
        let mut st = self.conn.prepare(
            "SELECT kind, rva, from_cluster, to_cluster, writers, readers, clusters, detail FROM an_couplings",
        )?;
        let mut rows = st.query([])?;
        let mut all: Vec<Coupling> = Vec::new();
        while let Some(r) = rows.next()? {
            let kind: String = r.get(0)?;
            if opts.locks_only && kind != "lock_sync" {
                continue;
            }
            let (rva, a, b): (u32, u32, u32) = (r.get(1)?, r.get(2)?, r.get(3)?);
            if !in_scope(a, b) {
                continue;
            }
            let crosses = tainted.contains(&a) != tainted.contains(&b);
            if crossing_only && !crosses {
                continue;
            }
            let touching: u32 = r.get(6)?;
            let asymmetric =
                (kind == "lock_sync").then(|| asym.get(&rva).copied().unwrap_or(false));
            let weight = match kind.as_str() {
                "lock_sync" => 3.0,
                "callback_reg" => 2.0,
                "getter_flow" => 1.5,
                _ => 1.0,
            };
            // Two clusters sharing an object score 1 per unit of weight; more share it less.
            let score = weight
                * if crosses { 2.0 } else { 1.0 }
                * if asymmetric == Some(true) { 1.5 } else { 1.0 }
                * 2.0
                / touching.max(2) as f64;
            all.push(Coupling {
                kind,
                rva,
                va: self.va(rva),
                name: String::new(),
                from: cref(a),
                to: cref(b),
                writers: r.get(4)?,
                readers: r.get(5)?,
                clusters: touching,
                objects: 0,
                crosses,
                asymmetric,
                detail: r.get(7)?,
                score,
            });
        }
        all.sort_by(|x, y| {
            y.score
                .total_cmp(&x.score)
                .then(x.rva.cmp(&y.rva))
                .then(x.from.id.cmp(&y.from.id))
                .then(x.to.id.cmp(&y.to.id))
        });
        // Rows of one kind between the same two clusters fold into the best of them.
        let key = |c: &Coupling| (c.kind.clone(), c.from.id, c.to.id);
        let mut objects: HashMap<(String, u32, u32), u32> = HashMap::new();
        for c in &all {
            *objects.entry(key(c)).or_default() += 1;
        }
        let mut seen = HashSet::new();
        all.retain(|c| seen.insert(key(c)));
        let total = all.len();
        all.truncate(opts.limit);
        for c in all.iter_mut() {
            c.objects = objects[&key(c)];
            c.name = if c.kind == "callback_reg" {
                self.func_label(c.rva)
            } else {
                self.data_label(c.rva)
            };
        }
        let couplings = all;
        // Locks: asymmetric ones and those several (but not most) clusters share.
        let mut locks: Vec<(f64, Lock)> = Vec::new();
        for (g, initial, fns, roles, a, unpaired) in lock_rows {
            let cs: Vec<u32> = lock_clusters
                .get(&g)
                .map(|s| s.iter().copied().collect())
                .unwrap_or_default();
            if let Some(w) = &wanted_ids
                && !cs.iter().any(|c| w.contains(c))
            {
                continue;
            }
            let crosses =
                cs.iter().any(|c| tainted.contains(c)) && cs.iter().any(|c| !tainted.contains(c));
            if crossing_only && !crosses {
                continue;
            }
            if (unpaired.is_empty() && cs.len() < 2) || cs.len() > COUPLING_MAX_CLUSTERS {
                continue;
            }
            // One-sided outranks possibly one-sided (an rmw may pair it) outranks paired;
            // fewer clusters sharing it is more specific.
            let score = if a {
                4.0
            } else if !unpaired.is_empty() {
                2.0
            } else {
                1.0
            } * if crosses { 2.0 } else { 1.0 }
                * 2.0
                / cs.len().max(2) as f64;
            locks.push((
                score,
                Lock {
                    rva: g,
                    va: self.va(g),
                    span: spans[&g],
                    name: String::new(),
                    initial: initial.map(|v| format!("0x{:x}", v as u64)),
                    functions: fns,
                    roles,
                    asymmetric: a,
                    unpaired,
                    crosses,
                    clusters: cs.into_iter().map(cref).collect(),
                    sites: Vec::new(),
                    total_sites: 0,
                },
            ));
        }
        locks.sort_by(|x, y| {
            y.0.total_cmp(&x.0)
                .then(y.1.functions.cmp(&x.1.functions))
                .then(x.1.rva.cmp(&y.1.rva))
        });
        let total_locks = locks.len();
        let mut site_q = self.conn.prepare(
            "SELECT site_rva, func_rva, role, op, via FROM an_sync WHERE global_rva >= ?1 AND global_rva < ?1 + ?2 ORDER BY site_rva",
        )?;
        let mut out_locks = Vec::new();
        for (_, mut lock) in locks.into_iter().take(opts.limit) {
            let mut sites: Vec<(u32, u32, String, String, Option<u32>)> = site_q
                .query_map([lock.rva, lock.span], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })?
                .collect::<rusqlite::Result<_>>()?;
            lock.total_sites = sites.len();
            // The first site of each role first, so every side shows.
            let mut seen = HashSet::new();
            let (mut first, rest): (Vec<_>, Vec<_>) =
                sites.drain(..).partition(|s| seen.insert(s.2.clone()));
            first.extend(rest);
            lock.name = self.data_label(lock.rva);
            lock.sites = first
                .into_iter()
                .take(8)
                .map(|(site, func, role, op, via)| LockSite {
                    rva: site,
                    va: self.va(site),
                    func_rva: func,
                    at: self.site_label(func, site),
                    role,
                    op,
                    via: via.map(|v| self.func_label(v)),
                })
                .collect();
            out_locks.push(lock);
        }
        Ok(CouplingsReport {
            boundary,
            crossing_only,
            cluster: wanted.and_then(|v| (v.len() == 1).then(|| v[0].clone())),
            total,
            couplings,
            total_locks,
            locks: out_locks,
        })
    }
}
