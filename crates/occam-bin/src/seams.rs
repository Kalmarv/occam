//! `occam bin seams`: whole-binary cut points between code that reaches given imports or
//! internal sink functions and code that does not, generalizing `split-imports` from one root
//! to every function.
//!
//! Over the direct call graph `analyze` stores (calls and tail jumps), a function is tainted
//! when it reaches an entry: a function using a matching import, or a sink (a leaf: its own
//! calls are dropped). In the post-dominator tree of the tainted functions towards the
//! entries, a function's subtree is every function whose every call path to an entry passes
//! through it: replacing that one function (a gate) leaves all of them, and the pure code they
//! call, free of the matches. Gates are ranked by that whole mass: the functions gated plus the
//! pure functions above the gate. Separately, `pure_roots` are the largest match-free call
//! trees called from tainted code.
//!
//! Candidates are ranked by HyperLogLog estimates of closure sizes, then measured exactly.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::analyze::AnalyzeOptions;
use crate::db::BinDb;
use crate::graphs::{dominators, sccs};
use crate::structure::ClusterRef;

#[derive(Clone, Debug)]
pub struct SeamsOptions {
    /// Import filters: an import matches when its DLL or its name contains one.
    pub by: Vec<String>,
    /// Internal functions that taint like a matching import (their own calls are dropped).
    pub sinks: Vec<u32>,
    /// Functions treated as absent: not walked, not counted, not entries.
    pub stop: Vec<u32>,
    /// Gates and pure roots smaller than this (functions) are left out.
    pub min_size: usize,
    pub limit: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SeamFunction {
    pub rva: u32,
    pub va: u64,
    pub name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SeamRoot {
    pub rva: u32,
    pub va: u64,
    pub name: String,
    /// Estimated functions it reaches.
    pub closure_estimate: u64,
    /// The functions its every path to an entry passes, from it down to the gate.
    pub chain: Vec<SeamFunction>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Gate {
    pub rva: u32,
    pub va: u64,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cluster: Option<ClusterRef>,
    /// It uses a matching import itself.
    pub entry: bool,
    /// It is one of the given sinks.
    pub sink: bool,
    /// Functions whose every path to an entry passes through it.
    pub gated: usize,
    /// Match-free functions those reach without passing through it.
    pub pure_above: usize,
    /// `gated + pure_above`.
    pub size: usize,
    /// Functions it reaches itself.
    pub closure: usize,
    /// Matching imports in its closure, most used first (up to 6).
    pub imports: Vec<String>,
    /// Sinks in its closure (up to 6, by address).
    pub sinks: Vec<SeamFunction>,
    /// The gated functions nothing else gated calls, largest closure first (up to 3).
    pub roots: Vec<SeamRoot>,
    pub total_roots: usize,
    /// The next gate below it (its immediate post-dominator), if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<SeamFunction>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PureRoot {
    pub rva: u32,
    pub va: u64,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cluster: Option<ClusterRef>,
    /// Functions it reaches, none of them tainted.
    pub closure: usize,
    /// Tainted functions calling it.
    pub tainted_callers: usize,
    pub caller: SeamFunction,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SeamsReport {
    pub by: Vec<String>,
    /// The sinks given, thunks followed.
    pub sinks: Vec<SeamFunction>,
    pub stop: Vec<u32>,
    pub min_size: usize,
    pub functions: usize,
    /// Functions reaching an entry.
    pub tainted: usize,
    /// Entries: functions using a matching import themselves, and sinks.
    pub entries: usize,
    pub gates: Vec<Gate>,
    pub total_gates: usize,
    pub pure_roots: Vec<PureRoot>,
    pub total_pure_roots: usize,
    /// `limit` left out a gate or pure root that qualifies, or may have: candidates are
    /// ranked by an estimate and only the first few times `limit` measured.
    pub truncated: bool,
}

/// A 64-register HyperLogLog sketch (about 13% error).
#[derive(Clone, Copy)]
struct Hll([u8; 64]);

impl Hll {
    const EMPTY: Hll = Hll([0; 64]);

    fn add(&mut self, x: u32) {
        let mut z = (x as u64).wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let j = (z & 63) as usize;
        let rank = ((z >> 6).trailing_zeros().min(58) + 1) as u8;
        self.0[j] = self.0[j].max(rank);
    }

    fn merge(&mut self, o: &Hll) {
        for (a, b) in self.0.iter_mut().zip(o.0.iter()) {
            *a = (*a).max(*b);
        }
    }

    fn count(&self) -> f64 {
        let m = 64.0f64;
        let sum: f64 = self.0.iter().map(|&r| (-(r as f64)).exp2()).sum();
        let e = 0.709 * m * m / sum;
        let zeros = self.0.iter().filter(|&&r| r == 0).count();
        if e <= 2.5 * m && zeros > 0 {
            m * (m / zeros as f64).ln()
        } else {
            e
        }
    }
}

fn import_matches(name: &str, by: &[String]) -> bool {
    let (dll, n) = name.split_once('!').unwrap_or(("", name));
    let (dll, n) = (dll.to_ascii_lowercase(), n.to_ascii_lowercase());
    by.iter()
        .any(|p| dll.contains(p.as_str()) || n.contains(p.as_str()))
}

impl BinDb {
    pub fn seams(&self, opts: &SeamsOptions) -> Result<SeamsReport> {
        if opts.by.is_empty() && opts.sinks.is_empty() {
            bail!("nothing to cut towards: give import filters, sinks or both");
        }
        self.analyze(&AnalyzeOptions::default())?;
        let _snap = self.read_snapshot()?;
        let by: Vec<String> = opts.by.iter().map(|b| b.to_ascii_lowercase()).collect();
        let mut nodes: Vec<u32> = Vec::new();
        let mut cluster: Vec<u32> = Vec::new();
        {
            let mut st = self
                .conn
                .prepare("SELECT func_rva, cluster FROM an_members ORDER BY func_rva")?;
            let mut rows = st.query([])?;
            while let Some(r) = rows.next()? {
                nodes.push(r.get(0)?);
                cluster.push(r.get::<_, Option<u32>>(1)?.unwrap_or(0));
            }
        }
        let n = nodes.len();
        let id = |rva: u32| nodes.binary_search(&rva).ok();
        let stop: HashSet<usize> = opts
            .stop
            .iter()
            .filter_map(|&s| id(self.thunk_final(s)))
            .collect();
        let mut sinks: Vec<usize> = opts
            .sinks
            .iter()
            .filter_map(|&s| id(self.thunk_final(s)))
            .filter(|s| !stop.contains(s))
            .collect();
        sinks.sort_unstable_by_key(|&s| nodes[s]);
        sinks.dedup();
        let sink_set: HashSet<usize> = sinks.iter().copied().collect();
        let mut succ: Vec<Vec<u32>> = vec![Vec::new(); n];
        let mut pred: Vec<Vec<u32>> = vec![Vec::new(); n];
        {
            let mut st = self.conn.prepare("SELECT caller, callee FROM an_calls")?;
            let mut rows = st.query([])?;
            while let Some(r) = rows.next()? {
                let (Some(a), Some(b)) = (id(r.get(0)?), id(r.get(1)?)) else {
                    continue;
                };
                if stop.contains(&a) || stop.contains(&b) || sink_set.contains(&a) {
                    continue;
                }
                succ[a].push(b as u32);
                pred[b].push(a as u32);
            }
        }
        // Entries and their matching imports.
        let mut uses: HashMap<usize, Vec<(String, u32)>> = HashMap::new();
        {
            let mut st = self
                .conn
                .prepare("SELECT func_rva, iat_rva, sites FROM an_imports")?;
            let mut rows = st.query([])?;
            while let Some(r) = rows.next()? {
                let Some(f) = id(r.get(0)?) else { continue };
                if stop.contains(&f) {
                    continue;
                }
                let slot: u32 = r.get(1)?;
                if let Some(name) = self.pe.iat_by_rva.get(&slot)
                    && import_matches(name, &by)
                {
                    uses.entry(f).or_default().push((name.clone(), r.get(2)?));
                }
            }
        }
        let mut entries: Vec<u32> = uses.keys().chain(&sinks).map(|&f| f as u32).collect();
        entries.sort_unstable();
        entries.dedup();
        // Tainted: reaches an entry.
        let mut tainted = vec![false; n];
        let mut q: VecDeque<u32> = entries.iter().copied().collect();
        for &e in &entries {
            tainted[e as usize] = true;
        }
        while let Some(v) = q.pop_front() {
            for &p in &pred[v as usize] {
                if !tainted[p as usize] {
                    tainted[p as usize] = true;
                    q.push_back(p);
                }
            }
        }
        // Closure sketches over the call graph's components (callees complete first).
        let (comp, ncomp) = sccs(&succ);
        let mut by_comp: Vec<Vec<u32>> = vec![Vec::new(); ncomp];
        for (v, &c) in comp.iter().enumerate() {
            if !stop.contains(&v) {
                by_comp[c as usize].push(v as u32);
            }
        }
        let mut sk = vec![Hll::EMPTY; ncomp];
        for c in 0..ncomp {
            let mut h = Hll::EMPTY;
            for &v in &by_comp[c] {
                h.add(v);
                for &t in &succ[v as usize] {
                    let tc = comp[t as usize] as usize;
                    if tc != c {
                        h.merge(&sk[tc]);
                    }
                }
            }
            sk[c] = h;
        }
        let closure_sketch = |v: usize| &sk[comp[v] as usize];
        // Post-dominators towards the imports: dominators of the reversed tainted graph from a
        // sink every entry leads to.
        let sink = n;
        let mut rsucc: Vec<Vec<u32>> = pred;
        rsucc.push(entries.clone());
        let dom = dominators(&rsucc, sink);
        let ipdom = |v: usize| {
            dom.idom[v]
                .map(|p| p as usize)
                .filter(|&p| p != sink && p != v)
        };
        let mut kids: Vec<Vec<u32>> = vec![Vec::new(); n + 1];
        for &v in dom.preorder.iter().skip(1) {
            if let Some(p) = dom.idom[v as usize] {
                kids[p as usize].push(v);
            }
        }
        let mut gated = vec![1usize; n + 1];
        // Each gate's union of its gated functions' closures.
        let mut union: HashMap<u32, Hll> = HashMap::new();
        for &v in dom.preorder.iter().skip(1).rev() {
            let vi = v as usize;
            let mut u = *closure_sketch(vi);
            for &k in &kids[vi] {
                gated[vi] += gated[k as usize];
                u.merge(&union[&k]);
            }
            union.insert(v, u);
        }
        // Rank gates by the estimated mass they separate, then measure the best exactly.
        let mut cands: Vec<(f64, u32)> = dom
            .preorder
            .iter()
            .skip(1)
            .filter(|&&v| gated[v as usize] > 1)
            .map(|&v| {
                let est = union[&v].count() - closure_sketch(v as usize).count();
                (est.max(gated[v as usize] as f64 - 1.0), v)
            })
            .collect();
        cands.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
        let total_gates = cands.len();
        let keep = opts.limit.saturating_mul(4).max(40);
        // Candidates past the measured ones might qualify too: the list may be incomplete.
        let mut truncated = cands.len() > keep;
        cands.truncate(keep);
        let func = |v: usize| SeamFunction {
            rva: nodes[v],
            va: self.va(nodes[v]),
            name: self.func_label(nodes[v]),
        };
        let labels: HashMap<u32, String> = {
            let mut st = self.conn.prepare("SELECT id, label FROM an_clusters")?;
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?
        };
        let cref = |v: usize| {
            (cluster[v] != 0).then(|| ClusterRef {
                id: cluster[v],
                label: labels.get(&cluster[v]).cloned().unwrap_or_default(),
            })
        };
        let mut mark = vec![u32::MAX; n];
        let mut epoch = 0u32;
        let mut measured: Vec<(usize, usize, usize, usize)> = Vec::new();
        for &(_, g) in &cands {
            let g = g as usize;
            // The gated set.
            let mut members = Vec::new();
            let mut st = vec![g as u32];
            while let Some(v) = st.pop() {
                members.push(v);
                st.extend(kids[v as usize].iter().copied());
            }
            epoch += 1;
            let in_set = epoch;
            for &m in &members {
                mark[m as usize] = in_set;
            }
            epoch += 1;
            let seen = epoch;
            let mut q: VecDeque<u32> = VecDeque::new();
            let mut pure = 0usize;
            for &m in &members {
                if m as usize != g {
                    q.push_back(m);
                }
            }
            while let Some(v) = q.pop_front() {
                for &t in &succ[v as usize] {
                    let ti = t as usize;
                    if ti == g || mark[ti] == in_set || mark[ti] == seen {
                        continue;
                    }
                    mark[ti] = seen;
                    pure += 1;
                    q.push_back(t);
                }
            }
            let gated_n = members.len() - 1;
            measured.push((g, gated_n, pure, gated_n + pure));
        }
        measured.sort_by(|a, b| b.3.cmp(&a.3).then(nodes[a.0].cmp(&nodes[b.0])));
        let mut gates: Vec<Gate> = Vec::new();
        let mut listed: Vec<(usize, usize)> = Vec::new();
        let post_dominates = |h: usize, mut v: usize| -> bool {
            while let Some(p) = ipdom(v) {
                if p == h {
                    return true;
                }
                v = p;
            }
            false
        };
        for (g, gated_n, pure, size) in measured {
            if size < opts.min_size {
                continue;
            }
            // A gate nested with a listed one and nearly as large is the same seam.
            if listed.iter().any(|&(h, hs)| {
                (post_dominates(h, g) || post_dominates(g, h)) && size * 10 >= hs * 9
            }) {
                continue;
            }
            if gates.len() >= opts.limit {
                truncated = true;
                break;
            }
            listed.push((g, size));
            // Its closure and the matching imports in it.
            let mut seen: HashSet<u32> = HashSet::from([g as u32]);
            let mut q: VecDeque<u32> = VecDeque::from([g as u32]);
            let mut imps: BTreeMap<String, u32> = BTreeMap::new();
            let mut gate_sinks: Vec<usize> = Vec::new();
            while let Some(v) = q.pop_front() {
                if sink_set.contains(&(v as usize)) {
                    gate_sinks.push(v as usize);
                }
                if let Some(u) = uses.get(&(v as usize)) {
                    for (name, sites) in u {
                        *imps.entry(name.clone()).or_default() += sites;
                    }
                }
                for &t in &succ[v as usize] {
                    if seen.insert(t) {
                        q.push_back(t);
                    }
                }
            }
            let mut imports: Vec<(String, u32)> = imps.into_iter().collect();
            imports.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
            // Roots: gated functions no other gated function calls.
            let mut members = HashSet::new();
            let mut st = vec![g as u32];
            while let Some(v) = st.pop() {
                members.insert(v);
                st.extend(kids[v as usize].iter().copied());
            }
            let mut roots: Vec<(u64, usize)> = members
                .iter()
                .filter(|&&m| m as usize != g)
                .filter(|&&m| !rsucc[m as usize].iter().any(|p| members.contains(p)))
                .map(|&m| {
                    (
                        closure_sketch(m as usize).count().round() as u64,
                        m as usize,
                    )
                })
                .collect();
            roots.sort_by(|a, b| b.0.cmp(&a.0).then(nodes[a.1].cmp(&nodes[b.1])));
            let total_roots = roots.len();
            let roots = roots
                .into_iter()
                .take(3)
                .map(|(est, r)| {
                    let mut chain = vec![func(r)];
                    let mut v = r;
                    while v != g && chain.len() < 16 {
                        match ipdom(v) {
                            Some(p) => {
                                chain.push(func(p));
                                v = p;
                            }
                            None => break,
                        }
                    }
                    let f = func(r);
                    SeamRoot {
                        rva: f.rva,
                        va: f.va,
                        name: f.name,
                        closure_estimate: est,
                        chain,
                    }
                })
                .collect();
            let f = func(g);
            gates.push(Gate {
                rva: f.rva,
                va: f.va,
                name: f.name,
                cluster: cref(g),
                entry: uses.contains_key(&g),
                sink: sink_set.contains(&g),
                gated: gated_n,
                pure_above: pure,
                size,
                closure: seen.len(),
                imports: imports.into_iter().take(6).map(|i| i.0).collect(),
                sinks: {
                    gate_sinks.sort_unstable_by_key(|&v| nodes[v]);
                    gate_sinks.into_iter().take(6).map(func).collect()
                },
                roots,
                total_roots,
                next: ipdom(g).map(func),
            });
        }
        // Pure roots: match-free functions called from tainted code.
        let mut pr: Vec<(f64, usize, usize)> = (0..n)
            .filter(|&v| !tainted[v] && !stop.contains(&v))
            .filter_map(|v| {
                let tc = rsucc[v].iter().filter(|&&p| tainted[p as usize]).count();
                (tc > 0).then(|| (closure_sketch(v).count(), v, tc))
            })
            .collect();
        pr.sort_by(|a, b| b.0.total_cmp(&a.0).then(nodes[a.1].cmp(&nodes[b.1])));
        let total_pure_roots = pr.len();
        let keep = opts.limit.saturating_mul(3).max(30);
        truncated |= pr.len() > keep;
        pr.truncate(keep);
        let mut exact: Vec<(usize, usize, usize)> = pr
            .into_iter()
            .map(|(_, v, tc)| {
                let mut seen: HashSet<u32> = HashSet::from([v as u32]);
                let mut q: VecDeque<u32> = VecDeque::from([v as u32]);
                while let Some(x) = q.pop_front() {
                    for &t in &succ[x as usize] {
                        if seen.insert(t) {
                            q.push_back(t);
                        }
                    }
                }
                (v, seen.len(), tc)
            })
            .filter(|e| e.1 >= opts.min_size)
            .collect();
        exact.sort_by(|a, b| b.1.cmp(&a.1).then(nodes[a.0].cmp(&nodes[b.0])));
        truncated |= exact.len() > opts.limit;
        let pure_roots = exact
            .into_iter()
            .take(opts.limit)
            .map(|(v, closure, tc)| {
                let f = func(v);
                let caller = rsucc[v]
                    .iter()
                    .copied()
                    .filter(|&p| tainted[p as usize])
                    .min_by_key(|&p| nodes[p as usize])
                    .map(|p| func(p as usize))
                    .unwrap_or_else(|| func(v));
                PureRoot {
                    rva: f.rva,
                    va: f.va,
                    name: f.name,
                    cluster: cref(v),
                    closure,
                    tainted_callers: tc,
                    caller,
                }
            })
            .collect();
        Ok(SeamsReport {
            by: opts.by.clone(),
            sinks: sinks.iter().map(|&v| func(v)).collect(),
            stop: opts.stop.clone(),
            min_size: opts.min_size,
            functions: n,
            tainted: tainted.iter().filter(|&&t| t).count(),
            entries: entries.len(),
            gates,
            total_gates,
            pure_roots,
            total_pure_roots,
            truncated,
        })
    }
}
