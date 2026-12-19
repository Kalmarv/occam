//! Graph algorithms over dense node ids with successor lists: dominator trees
//! (Lengauer-Tarjan) and strongly connected components (Tarjan), both iterative so call graphs
//! with hundreds of thousands of functions do not overflow the stack.

const NONE: u32 = u32::MAX;

/// A dominator tree over the nodes reachable from the root.
pub(crate) struct Dominators {
    /// Immediate dominator of each node (`idom[root] == Some(root)`, `None` when unreachable).
    pub idom: Vec<Option<u32>>,
    /// The reachable nodes in depth-first preorder from the root: every node comes after its
    /// immediate dominator.
    pub preorder: Vec<u32>,
}

/// Dominators of the graph `succ` from `root` (Lengauer-Tarjan with path compression).
pub(crate) fn dominators(succ: &[Vec<u32>], root: usize) -> Dominators {
    let n = succ.len();
    let mut num = vec![NONE; n];
    let mut vertex: Vec<u32> = Vec::new();
    let mut parent: Vec<u32> = Vec::new();
    num[root] = 0;
    vertex.push(root as u32);
    parent.push(NONE);
    let mut stack: Vec<(usize, usize)> = vec![(root, 0)];
    while let Some(&mut (u, ref mut i)) = stack.last_mut() {
        if let Some(&v) = succ[u].get(*i) {
            *i += 1;
            let v = v as usize;
            if num[v] == NONE {
                num[v] = vertex.len() as u32;
                vertex.push(v as u32);
                parent.push(num[u]);
                stack.push((v, 0));
            }
        } else {
            stack.pop();
        }
    }
    let m = vertex.len();
    let mut pred: Vec<Vec<u32>> = vec![Vec::new(); m];
    for (w, &u) in vertex.iter().enumerate() {
        for &v in &succ[u as usize] {
            let nv = num[v as usize];
            if nv != NONE {
                pred[nv as usize].push(w as u32);
            }
        }
    }
    let mut semi: Vec<u32> = (0..m as u32).collect();
    let mut label: Vec<u32> = (0..m as u32).collect();
    let mut ancestor = vec![NONE; m];
    let mut idom = vec![0u32; m];
    let mut bucket: Vec<Vec<u32>> = vec![Vec::new(); m];
    let mut path: Vec<u32> = Vec::new();
    let mut eval = |v: u32, ancestor: &mut [u32], label: &mut [u32], semi: &[u32]| -> u32 {
        if ancestor[v as usize] == NONE {
            return v;
        }
        path.clear();
        let mut x = v;
        while ancestor[ancestor[x as usize] as usize] != NONE {
            path.push(x);
            x = ancestor[x as usize];
        }
        for &y in path.iter().rev() {
            let a = ancestor[y as usize];
            if semi[label[a as usize] as usize] < semi[label[y as usize] as usize] {
                label[y as usize] = label[a as usize];
            }
            ancestor[y as usize] = ancestor[a as usize];
        }
        label[v as usize]
    };
    for w in (1..m).rev() {
        for &v in &pred[w] {
            let u = eval(v, &mut ancestor, &mut label, &semi);
            if semi[u as usize] < semi[w] {
                semi[w] = semi[u as usize];
            }
        }
        bucket[semi[w] as usize].push(w as u32);
        let p = parent[w];
        ancestor[w] = p;
        for v in std::mem::take(&mut bucket[p as usize]) {
            let u = eval(v, &mut ancestor, &mut label, &semi);
            idom[v as usize] = if semi[u as usize] < semi[v as usize] {
                u
            } else {
                p
            };
        }
    }
    for w in 1..m {
        if idom[w] != semi[w] {
            idom[w] = idom[idom[w] as usize];
        }
    }
    let mut out = vec![None; n];
    for (w, &v) in vertex.iter().enumerate() {
        out[v as usize] = Some(vertex[if w == 0 { 0 } else { idom[w] as usize }]);
    }
    Dominators {
        idom: out,
        preorder: vertex,
    }
}

/// Strongly connected components of `succ` (Tarjan). Each node's component id is returned,
/// numbered in the order components complete: every component reachable from another gets a
/// lower id, so walking ids upward visits callees before their callers.
pub(crate) fn sccs(succ: &[Vec<u32>]) -> (Vec<u32>, usize) {
    let n = succ.len();
    let mut index = vec![NONE; n];
    let mut low = vec![0u32; n];
    let mut comp = vec![NONE; n];
    let mut on_stack = vec![false; n];
    let mut stack: Vec<u32> = Vec::new();
    let mut next = 0u32;
    let mut ncomp = 0u32;
    let mut work: Vec<(u32, usize)> = Vec::new();
    for s in 0..n {
        if index[s] != NONE {
            continue;
        }
        work.push((s as u32, 0));
        while let Some(&mut (u, ref mut i)) = work.last_mut() {
            let ui = u as usize;
            if *i == 0 && index[ui] == NONE {
                index[ui] = next;
                low[ui] = next;
                next += 1;
                stack.push(u);
                on_stack[ui] = true;
            }
            if let Some(&v) = succ[ui].get(*i) {
                *i += 1;
                let vi = v as usize;
                if index[vi] == NONE {
                    work.push((v, 0));
                } else if on_stack[vi] {
                    low[ui] = low[ui].min(index[vi]);
                }
                continue;
            }
            work.pop();
            if let Some(&(p, _)) = work.last() {
                let pi = p as usize;
                low[pi] = low[pi].min(low[ui]);
            }
            if low[ui] == index[ui] {
                while let Some(w) = stack.pop() {
                    on_stack[w as usize] = false;
                    comp[w as usize] = ncomp;
                    if w == u {
                        break;
                    }
                }
                ncomp += 1;
            }
        }
    }
    (comp, ncomp as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn succ(n: usize, edges: &[(u32, u32)]) -> Vec<Vec<u32>> {
        let mut s = vec![Vec::new(); n];
        for &(a, b) in edges {
            s[a as usize].push(b);
        }
        s
    }

    #[test]
    fn diamond_and_loop_dominators() {
        // 0 -> 1 -> 3, 0 -> 2 -> 3, 3 -> 4 -> 3 (loop), 5 unreachable.
        let g = succ(6, &[(0, 1), (0, 2), (1, 3), (2, 3), (3, 4), (4, 3)]);
        let d = dominators(&g, 0);
        assert_eq!(
            d.idom,
            vec![Some(0), Some(0), Some(0), Some(0), Some(3), None]
        );
        assert_eq!(d.preorder[0], 0);
        assert_eq!(d.preorder.len(), 5);
    }

    #[test]
    fn classic_lengauer_tarjan_example() {
        // R=0 A=1 B=2 C=3 D=4 E=5 F=6 G=7 H=8 I=9 J=10 K=11 L=12 from the paper.
        let g = succ(
            13,
            &[
                (0, 1),
                (0, 2),
                (0, 3),
                (1, 4),
                (2, 1),
                (2, 4),
                (2, 5),
                (3, 6),
                (3, 7),
                (4, 12),
                (5, 8),
                (6, 9),
                (7, 9),
                (7, 10),
                (8, 5),
                (8, 11),
                (9, 11),
                (10, 9),
                (11, 9),
                (11, 0),
                (12, 8),
            ],
        );
        let d = dominators(&g, 0);
        let want = [0, 0, 0, 0, 0, 0, 3, 3, 0, 0, 7, 0, 4];
        for (v, w) in want.iter().enumerate() {
            assert_eq!(d.idom[v], Some(*w), "node {v}");
        }
    }

    #[test]
    fn components_complete_callees_first() {
        // 0 -> 1 <-> 2 -> 3, 4 alone.
        let g = succ(5, &[(0, 1), (1, 2), (2, 1), (2, 3)]);
        let (c, n) = sccs(&g);
        assert_eq!(n, 4);
        assert_eq!(c[1], c[2]);
        assert!(c[3] < c[1] && c[1] < c[0]);
    }
}
