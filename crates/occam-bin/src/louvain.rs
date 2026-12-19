//! Louvain community detection (modularity, resolution 1) over a weighted undirected graph,
//! deterministic: nodes are visited in id order and ties keep the current community.

/// An undirected weighted graph in compressed adjacency form; each edge is listed at both
/// ends, self-loop weight kept apart.
pub(crate) struct Graph {
    off: Vec<usize>,
    adj: Vec<(u32, f64)>,
    selfw: Vec<f64>,
}

impl Graph {
    /// Build from `(a, b, weight)` edges over `n` nodes; duplicate edges add up.
    pub fn new(n: usize, edges: &[(u32, u32, f64)]) -> Self {
        let mut selfw = vec![0.0; n];
        let mut deg = vec![0usize; n];
        for &(a, b, _) in edges {
            if a != b {
                deg[a as usize] += 1;
                deg[b as usize] += 1;
            }
        }
        let mut off = vec![0usize; n + 1];
        for i in 0..n {
            off[i + 1] = off[i] + deg[i];
        }
        let mut fill = off.clone();
        let mut adj = vec![(0u32, 0.0f64); off[n]];
        for &(a, b, w) in edges {
            if a == b {
                selfw[a as usize] += w;
                continue;
            }
            adj[fill[a as usize]] = (b, w);
            fill[a as usize] += 1;
            adj[fill[b as usize]] = (a, w);
            fill[b as usize] += 1;
        }
        // Merge duplicates per node.
        let mut g = Graph { off, adj, selfw };
        g.dedup();
        g
    }

    fn dedup(&mut self) {
        let n = self.selfw.len();
        let mut out: Vec<(u32, f64)> = Vec::with_capacity(self.adj.len());
        let mut off = vec![0usize; n + 1];
        for i in 0..n {
            let row = &mut self.adj[self.off[i]..self.off[i + 1]];
            row.sort_unstable_by_key(|e| e.0);
            for &(v, w) in row.iter() {
                let fresh = out.len() == off[i];
                match out.last_mut() {
                    Some(last) if !fresh && last.0 == v => last.1 += w,
                    _ => out.push((v, w)),
                }
            }
            off[i + 1] = out.len();
        }
        self.adj = out;
        self.off = off;
    }

    pub fn len(&self) -> usize {
        self.selfw.len()
    }

    pub fn neighbors(&self, i: usize) -> &[(u32, f64)] {
        &self.adj[self.off[i]..self.off[i + 1]]
    }

    /// The subgraph on `nodes` (renumbered in the given order).
    pub fn induced(&self, nodes: &[u32]) -> Graph {
        let mut local = std::collections::HashMap::with_capacity(nodes.len());
        for (i, &v) in nodes.iter().enumerate() {
            local.insert(v, i as u32);
        }
        let mut edges = Vec::new();
        for (i, &v) in nodes.iter().enumerate() {
            let s = self.selfw[v as usize];
            if s > 0.0 {
                edges.push((i as u32, i as u32, s));
            }
            for &(u, w) in self.neighbors(v as usize) {
                if let Some(&j) = local.get(&u)
                    && (i as u32) < j
                {
                    edges.push((i as u32, j, w));
                }
            }
        }
        Graph::new(nodes.len(), &edges)
    }

    fn strength(&self, i: usize) -> f64 {
        self.neighbors(i).iter().map(|e| e.1).sum::<f64>() + 2.0 * self.selfw[i]
    }
}

/// One round of local moves; returns each node's community (renumbered densely) and whether
/// any node moved.
fn local_moves(g: &Graph) -> (Vec<u32>, bool) {
    let n = g.len();
    let k: Vec<f64> = (0..n).map(|i| g.strength(i)).collect();
    let m2: f64 = k.iter().sum();
    let mut comm: Vec<u32> = (0..n as u32).collect();
    if m2 <= 0.0 {
        return (comm, false);
    }
    let mut tot = k.clone();
    let mut wsum = vec![0.0f64; n];
    let mut touched: Vec<u32> = Vec::new();
    let mut moved_any = false;
    for _pass in 0..32 {
        let mut moved = 0usize;
        for i in 0..n {
            let ci = comm[i] as usize;
            for &(v, w) in g.neighbors(i) {
                let c = comm[v as usize] as usize;
                if wsum[c] == 0.0 {
                    touched.push(c as u32);
                }
                wsum[c] += w;
            }
            tot[ci] -= k[i];
            let gain = |c: usize, wsum: &[f64]| wsum[c] - tot[c] * k[i] / m2;
            let mut best = ci;
            let mut best_gain = gain(ci, &wsum);
            for &c in &touched {
                let c = c as usize;
                let gc = gain(c, &wsum);
                if gc > best_gain + 1e-12 {
                    best = c;
                    best_gain = gc;
                }
            }
            tot[best] += k[i];
            if best != ci {
                comm[i] = best as u32;
                moved += 1;
            }
            for &c in &touched {
                wsum[c as usize] = 0.0;
            }
            touched.clear();
        }
        if moved == 0 {
            break;
        }
        moved_any = true;
        if moved * 10_000 < n {
            break;
        }
    }
    // Renumber in order of first appearance.
    let mut map = vec![u32::MAX; n];
    let mut next = 0u32;
    for c in comm.iter_mut() {
        let m = &mut map[*c as usize];
        if *m == u32::MAX {
            *m = next;
            next += 1;
        }
        *c = *m;
    }
    (comm, moved_any)
}

/// Collapse each community into one node.
fn aggregate(g: &Graph, comm: &[u32]) -> Graph {
    let nc = comm.iter().map(|&c| c as usize + 1).max().unwrap_or(0);
    let mut edges: Vec<(u32, u32, f64)> = Vec::with_capacity(g.adj.len() / 2 + nc);
    for i in 0..g.len() {
        let ci = comm[i];
        if g.selfw[i] > 0.0 {
            edges.push((ci, ci, g.selfw[i]));
        }
        for &(v, w) in g.neighbors(i) {
            if (i as u32) < v {
                let cv = comm[v as usize];
                edges.push((ci.min(cv), ci.max(cv), w));
            }
        }
    }
    edges.sort_unstable_by_key(|e| (e.0, e.1));
    let mut merged: Vec<(u32, u32, f64)> = Vec::with_capacity(edges.len());
    for e in edges {
        match merged.last_mut() {
            Some(l) if l.0 == e.0 && l.1 == e.1 => l.2 += e.2,
            _ => merged.push(e),
        }
    }
    Graph::new(nc, &merged)
}

/// Each node's community (dense ids from 0).
pub(crate) fn communities(g: &Graph) -> Vec<u32> {
    let mut assign: Vec<u32> = (0..g.len() as u32).collect();
    let mut level: Option<Graph> = None;
    for _ in 0..16 {
        let cur = level.as_ref().unwrap_or(g);
        let (comm, moved) = local_moves(cur);
        if !moved {
            break;
        }
        for a in assign.iter_mut() {
            *a = comm[*a as usize];
        }
        let next = aggregate(cur, &comm);
        if next.len() == cur.len() {
            break;
        }
        level = Some(next);
    }
    assign
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_cliques_joined_by_one_edge_split() {
        let mut edges = Vec::new();
        for base in [0u32, 5] {
            for a in 0..5 {
                for b in a + 1..5 {
                    edges.push((base + a, base + b, 1.0));
                }
            }
        }
        edges.push((4, 5, 1.0));
        let c = communities(&Graph::new(10, &edges));
        assert!(c[..5].iter().all(|&x| x == c[0]));
        assert!(c[5..].iter().all(|&x| x == c[5]));
        assert_ne!(c[0], c[5]);
    }

    #[test]
    fn induced_keeps_inner_edges_only() {
        let g = Graph::new(4, &[(0, 1, 1.0), (1, 2, 2.0), (2, 3, 1.0), (1, 2, 1.0)]);
        let s = g.induced(&[1, 2]);
        assert_eq!(s.neighbors(0), &[(1, 3.0)]);
    }
}
