//! Which direct callees of a function bring in given imports or internal sink functions
//! (`occam bin split-imports`): each callee's call closure is `pure` (no matching import, no
//! sink) or `tainted`, with the functions that call the matching imports themselves and the
//! sinks it reaches (`entries`), and the deepest function every path to them passes through
//! (`cut`), the one call to remove to drop them all. Sinks are leaves: not walked into.
//!
//! Closures are [`BinDb::deps`] closures (direct calls and tail jumps); what they reach only
//! through indirect edges is counted per callee (see [`crate::completeness`]), not walked.

use std::collections::{BTreeMap, HashMap, HashSet};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::completeness::Completeness;
use crate::db::BinDb;
use crate::deps::{DepsOptions, Finding};
use crate::graphs::dominators;

#[derive(Clone, Debug)]
pub struct SplitOptions {
    /// Import filters: an import matches when its DLL or its name contains one, case-insensitively.
    pub by: Vec<String>,
    /// Internal functions that taint like a matching import (not walked into).
    pub sinks: Vec<u32>,
    pub depth: u32,
    /// Stop after walking this many functions (0: unlimited).
    pub max_functions: usize,
    /// Do not walk into these functions.
    pub stop: Vec<u32>,
    /// Entries listed per callee, and indirect sites listed for the whole closure.
    pub limit: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SplitFunction {
    pub rva: u32,
    pub va: u64,
    pub name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SplitImport {
    pub dll: String,
    pub name: String,
    /// Sites in the closure using it.
    pub sites: usize,
}

/// A function that uses matching imports itself, or a sink.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SplitEntry {
    pub rva: u32,
    pub va: u64,
    pub name: String,
    /// It is one of the given sinks.
    pub sink: bool,
    /// Matching imports it uses, `dll!name`, distinct, in first-use order (empty for a sink).
    pub imports: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SplitCallee {
    pub rva: u32,
    pub va: u64,
    pub name: String,
    /// `pure` or `tainted`.
    pub class: String,
    /// Functions in its closure.
    pub functions: usize,
    /// Indirect edges leaving its closure (unresolved calls, table dispatches, indirect tail
    /// jumps, callback escapes): what `pure` cannot vouch for.
    pub indirect: usize,
    /// Matching imports in its closure, most used first.
    pub imports: Vec<SplitImport>,
    /// Sinks in its closure, shallowest first.
    pub sinks: Vec<SplitFunction>,
    /// Up to the limit, shallowest first.
    pub entries: Vec<SplitEntry>,
    pub total_entries: usize,
    /// The deepest function every call path from the callee to an entry passes through.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cut: Option<SplitFunction>,
    /// The functions every such path passes through, from the callee down to `cut`.
    pub cut_chain: Vec<SplitFunction>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SplitReport {
    pub root: String,
    pub root_rva: u32,
    pub by: Vec<String>,
    /// The sinks given, thunks followed.
    pub sinks: Vec<SplitFunction>,
    pub depth: u32,
    /// Functions in the root's closure.
    pub functions: usize,
    /// The walk stopped at `max_functions`.
    pub closure_truncated: bool,
    pub pure: usize,
    pub tainted: usize,
    /// Direct callees in call order.
    pub callees: Vec<SplitCallee>,
    /// As for a callee, over the root's whole closure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cut: Option<SplitFunction>,
    pub cut_chain: Vec<SplitFunction>,
    /// Indirect edges leaving the root's closure.
    pub completeness: Completeness,
}

/// Functions reachable from `start` without entering `exclude`, and the functions every path
/// from `start` to one in `targets` passes through, from `start` down (empty when none is
/// reachable).
fn reach_and_chain(
    start: u32,
    adj: &HashMap<u32, Vec<u32>>,
    targets: &HashSet<u32>,
    exclude: u32,
) -> (Vec<u32>, Vec<u32>) {
    let mut ids: HashMap<u32, u32> = HashMap::from([(start, 0)]);
    let mut nodes: Vec<u32> = vec![start];
    let mut succ: Vec<Vec<u32>> = Vec::new();
    while succ.len() < nodes.len() {
        let f = nodes[succ.len()];
        let mut out = Vec::new();
        for &t in adj.get(&f).map(Vec::as_slice).unwrap_or(&[]) {
            if t == exclude {
                continue;
            }
            let id = *ids.entry(t).or_insert_with(|| {
                nodes.push(t);
                nodes.len() as u32 - 1
            });
            out.push(id);
        }
        succ.push(out);
    }
    // A sink after every target: the functions dominating it are on every path to one.
    let sink = nodes.len() as u32;
    let mut any = false;
    for (u, f) in nodes.iter().enumerate() {
        if targets.contains(f) {
            succ[u].push(sink);
            any = true;
        }
    }
    if !any {
        return (nodes, Vec::new());
    }
    succ.push(Vec::new());
    let idom = dominators(&succ, 0).idom;
    let mut chain = Vec::new();
    let mut cur = idom[sink as usize];
    while let Some(c) = cur {
        chain.push(nodes[c as usize]);
        if c == 0 {
            break;
        }
        cur = idom[c as usize];
    }
    chain.reverse();
    (nodes, chain)
}

fn matches(f: &Finding, by: &[String]) -> bool {
    let dll = f.dll.as_deref().unwrap_or("").to_ascii_lowercase();
    let name = f.name.as_deref().unwrap_or("").to_ascii_lowercase();
    f.dll.is_some()
        && by
            .iter()
            .any(|p| dll.contains(p.as_str()) || name.contains(p.as_str()))
}

impl BinDb {
    pub fn split_imports(&self, root: u32, opts: &SplitOptions) -> Result<SplitReport> {
        if opts.by.is_empty() && opts.sinks.is_empty() {
            bail!("nothing to split by: give import filters, sinks or both");
        }
        let by: Vec<String> = opts.by.iter().map(|b| b.to_ascii_lowercase()).collect();
        let mut sinks: Vec<u32> = Vec::new();
        for &s in &opts.sinks {
            let s = self.thunk_final(s);
            if !sinks.contains(&s) {
                sinks.push(s);
            }
        }
        let (rep, edges) = self.deps_walk(
            root,
            &DepsOptions {
                depth: opts.depth,
                max_functions: opts.max_functions,
                allocators: Vec::new(),
                stop: opts.stop.clone(),
                leaves: sinks.clone(),
            },
        )?;
        let root = rep.root_rva;
        let depth_of: HashMap<u32, u32> = rep.functions.iter().map(|f| (f.rva, f.depth)).collect();
        let mut adj: HashMap<u32, Vec<u32>> = HashMap::new();
        for &(a, b) in &edges {
            let v = adj.entry(a).or_default();
            if !v.contains(&b) {
                v.push(b);
            }
        }
        // Matching import uses per function.
        let mut uses: HashMap<u32, Vec<&Finding>> = HashMap::new();
        for f in rep
            .imports
            .iter()
            .chain(&rep.allocators)
            .filter(|f| matches(f, &by))
        {
            uses.entry(f.func_rva).or_default().push(f);
        }
        let sink_set: HashSet<u32> = sinks.iter().copied().collect();
        let entries: HashSet<u32> = uses
            .keys()
            .copied()
            .chain(sinks.iter().copied().filter(|s| depth_of.contains_key(s)))
            .collect();
        let func = |f: u32| SplitFunction {
            rva: f,
            va: self.va(f),
            name: self.func_label(f),
        };
        let describe = |closure: &[u32]| -> (Vec<SplitImport>, Vec<SplitEntry>) {
            let mut imports: BTreeMap<(String, String), usize> = BTreeMap::new();
            let mut ents: Vec<SplitEntry> = Vec::new();
            for &f in closure {
                let sink = sink_set.contains(&f);
                let list = uses.get(&f).map(Vec::as_slice).unwrap_or(&[]);
                if list.is_empty() && !sink {
                    continue;
                }
                let mut names: Vec<String> = Vec::new();
                for u in list {
                    let (d, n) = (
                        u.dll.clone().unwrap_or_default(),
                        u.name.clone().unwrap_or_default(),
                    );
                    *imports.entry((d.clone(), n.clone())).or_default() += 1;
                    let full = format!("{d}!{n}");
                    if !names.contains(&full) {
                        names.push(full);
                    }
                }
                ents.push(SplitEntry {
                    rva: f,
                    va: self.va(f),
                    name: self.func_label(f),
                    sink,
                    imports: names,
                });
            }
            ents.sort_by_key(|e| (depth_of.get(&e.rva).copied().unwrap_or(u32::MAX), e.rva));
            let mut imports: Vec<SplitImport> = imports
                .into_iter()
                .map(|((dll, name), sites)| SplitImport { dll, name, sites })
                .collect();
            imports.sort_by_key(|i| std::cmp::Reverse(i.sites));
            (imports, ents)
        };
        let mut callees: Vec<SplitCallee> = Vec::new();
        let mut direct: Vec<u32> = Vec::new();
        for &(a, b) in &edges {
            if a == root && b != root && !direct.contains(&b) {
                direct.push(b);
            }
        }
        for c in direct {
            let (closure, chain) = reach_and_chain(c, &adj, &entries, root);
            let set: HashSet<u32> = closure.iter().copied().collect();
            let indirect = self.completeness(&set, 0)?.total();
            let (imports, mut ents) = describe(&closure);
            let sinks_in: Vec<SplitFunction> = ents
                .iter()
                .filter(|e| e.sink)
                .map(|e| func(e.rva))
                .collect();
            let total_entries = ents.len();
            ents.truncate(opts.limit);
            callees.push(SplitCallee {
                rva: c,
                va: self.va(c),
                name: self.func_label(c),
                class: if total_entries == 0 {
                    "pure"
                } else {
                    "tainted"
                }
                .into(),
                functions: closure.len(),
                indirect,
                imports,
                sinks: sinks_in,
                entries: ents,
                total_entries,
                cut: chain.last().map(|&f| func(f)),
                cut_chain: chain.into_iter().map(func).collect(),
            });
        }
        let (closure, chain) = reach_and_chain(root, &adj, &entries, u32::MAX);
        let set: HashSet<u32> = closure.iter().copied().collect();
        let completeness = self.completeness(&set, opts.limit)?;
        let tainted = callees.iter().filter(|c| c.class == "tainted").count();
        Ok(SplitReport {
            root: rep.root,
            root_rva: root,
            by: opts.by.clone(),
            sinks: sinks.iter().map(|&s| func(s)).collect(),
            depth: opts.depth,
            functions: rep.functions.len(),
            closure_truncated: rep.closure_truncated,
            pure: callees.len() - tainted,
            tainted,
            callees,
            cut: chain.last().map(|&f| func(f)),
            cut_chain: chain.into_iter().map(func).collect(),
            completeness,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn graph(edges: &[(u32, u32)]) -> HashMap<u32, Vec<u32>> {
        let mut adj: HashMap<u32, Vec<u32>> = HashMap::new();
        for &(a, b) in edges {
            adj.entry(a).or_default().push(b);
        }
        adj
    }

    #[test]
    fn chain_ends_at_the_single_leaf_every_path_needs() {
        // 1 -> 2 -> 4 -> 6 (entry), 1 -> 3 -> 4, 3 -> 5 (pure)
        let adj = graph(&[(1, 2), (1, 3), (2, 4), (3, 4), (3, 5), (4, 6)]);
        let (reach, chain) = reach_and_chain(1, &adj, &[6].into(), u32::MAX);
        assert_eq!(reach.len(), 6);
        assert_eq!(chain, vec![1, 4, 6]);
    }

    #[test]
    fn two_entries_on_separate_branches_meet_at_their_fork() {
        let adj = graph(&[(1, 2), (2, 3), (2, 4), (3, 5), (4, 6)]);
        let (_, chain) = reach_and_chain(1, &adj, &[5, 6].into(), u32::MAX);
        assert_eq!(chain, vec![1, 2]);
    }

    #[test]
    fn no_entry_means_no_chain_and_the_excluded_root_is_not_entered() {
        let adj = graph(&[(2, 3), (3, 1), (1, 4)]);
        let (reach, chain) = reach_and_chain(2, &adj, &[4].into(), 1);
        assert_eq!(reach, vec![2, 3]);
        assert!(chain.is_empty());
    }

    #[test]
    fn cycles_do_not_break_the_chain() {
        let adj = graph(&[(1, 2), (2, 3), (3, 2), (3, 4)]);
        let (_, chain) = reach_and_chain(1, &adj, &[4].into(), u32::MAX);
        assert_eq!(chain, vec![1, 2, 3, 4]);
    }
}
