//! Backward slicing of a lifted function (`--slice-ret`, `--slice-store`).
//!
//! The CFG is kept whole; values, phis and memory operations that cannot affect the criterion
//! are removed, and branches whose condition cannot affect it become `choice` terminators
//! (either successor). Every path of the original is a path of the slice computing the same
//! criterion values, so properties proved for all paths of the slice hold for the original.
//! Opaque operations, indirect calls, indirect jumps and every value listed
//! in `unsupported` are kept with everything they depend on.

use std::collections::{HashMap, HashSet};

use anyhow::{Result, bail};

use super::{IrFunction, SliceInfo, Term, Ty};

/// What the slice preserves.
#[derive(Clone, Debug)]
pub enum Criterion {
    /// The return registers at every `return`, and the whole exit state at tail calls and
    /// indirect jumps.
    Ret,
    /// The stores of the instruction at `addr` if it has any; otherwise the memory bytes
    /// `[addr, addr + bytes)` at every exit.
    Store { addr: u64, bytes: u64 },
}

/// Byte ranges `[lo, hi)` of memory still needed; `ALL` is the whole address space.
type Need = Vec<(u128, u128)>;
const ALL: (u128, u128) = (0, 1 << 64);

fn union(a: &mut Need, b: &Need) -> bool {
    let before = a.clone();
    a.extend_from_slice(b);
    a.sort_unstable();
    let mut out: Need = Vec::with_capacity(a.len());
    for &(lo, hi) in a.iter() {
        match out.last_mut() {
            Some(l) if lo <= l.1 => l.1 = l.1.max(hi),
            _ => out.push((lo, hi)),
        }
    }
    *a = out;
    *a != before
}

fn overlaps(a: &Need, lo: u128, hi: u128) -> bool {
    a.iter().any(|&(l, h)| l < hi && lo < h)
}

fn minus(a: &Need, lo: u128, hi: u128) -> Need {
    let mut out = Vec::with_capacity(a.len() + 1);
    for &(l, h) in a {
        if h <= lo || hi <= l {
            out.push((l, h));
            continue;
        }
        if l < lo {
            out.push((l, lo));
        }
        if hi < h {
            out.push((hi, h));
        }
    }
    out
}

#[derive(Clone, Copy)]
enum Def {
    Leaf,
    Phi(usize, usize),
    Op(usize, usize),
}

enum Work {
    Val(u32),
    Mem(u32, Need),
    Control(usize),
    Branch(usize),
}

struct Slicer<'f> {
    f: &'f IrFunction,
    def: HashMap<u32, Def>,
    ty: HashMap<u32, Ty>,
    konst: HashMap<u32, u64>,
    /// Blocks each block is control dependent on (`None`: unknown, keep every branch).
    cd: Option<Vec<Vec<usize>>>,
    kept: HashSet<u32>,
    need: HashMap<u32, Need>,
    controlled: HashSet<usize>,
    conds: HashSet<usize>,
    work: Vec<Work>,
    /// Kept memory phis; their control is added once their incoming values differ.
    mem_phis: Vec<u32>,
    phi_controlled: HashSet<u32>,
    /// Memory phis whose incoming values all resolve to one value.
    trivial: HashMap<u32, u32>,
}

impl Slicer<'_> {
    fn val(&mut self, v: u32) {
        if self.ty.get(&v) == Some(&Ty::Mem) {
            self.work.push(Work::Mem(v, vec![ALL]));
        } else {
            self.work.push(Work::Val(v));
        }
    }

    fn keep_op(&mut self, b: usize, k: usize) {
        let o = &self.f.blocks[b].ops[k];
        if o.op == "load" {
            let need = match self.konst.get(&o.args[1]) {
                Some(&a) => vec![(a as u128, a as u128 + o.bytes.unwrap_or(1) as u128)],
                None => vec![ALL],
            };
            self.work.push(Work::Mem(o.args[0], need));
            self.work.push(Work::Val(o.args[1]));
        } else {
            for a in o.args.clone() {
                self.val(a);
            }
        }
        self.work.push(Work::Control(b));
    }

    /// A phi's value depends on which predecessor edge was taken.
    fn phi_control(&mut self, b: usize) {
        self.work.push(Work::Control(b));
        for &p in &self.f.blocks[b].preds {
            self.work.push(Work::Branch(p as usize));
            self.work.push(Work::Control(p as usize));
        }
    }

    fn run(&mut self) {
        while let Some(w) = self.work.pop() {
            match w {
                Work::Val(v) => {
                    if !self.kept.insert(v) {
                        continue;
                    }
                    match self.def.get(&v).copied().unwrap_or(Def::Leaf) {
                        Def::Leaf => {}
                        Def::Op(b, k) => self.keep_op(b, k),
                        Def::Phi(b, i) => {
                            for inc in self.f.blocks[b].phis[i].incoming.clone() {
                                self.val(inc.value);
                            }
                            self.phi_control(b);
                        }
                    }
                }
                Work::Mem(m, r) => {
                    let first = !self.need.contains_key(&m);
                    let cur = self.need.entry(m).or_default();
                    if !union(cur, &r) && !first {
                        continue;
                    }
                    let cur = cur.clone();
                    match self.def.get(&m).copied().unwrap_or(Def::Leaf) {
                        Def::Leaf => {
                            self.kept.insert(m);
                        }
                        Def::Phi(b, i) => {
                            if self.kept.insert(m) {
                                self.mem_phis.push(m);
                            }
                            for inc in self.f.blocks[b].phis[i].incoming.clone() {
                                self.work.push(Work::Mem(inc.value, cur.clone()));
                            }
                        }
                        Def::Op(b, k) => {
                            let o = &self.f.blocks[b].ops[k];
                            let kept = self.kept.contains(&m);
                            match o.op {
                                "store" => {
                                    let range = self.konst.get(&o.args[1]).map(|&a| {
                                        (a as u128, a as u128 + o.bytes.unwrap_or(1) as u128)
                                    });
                                    let hits = match range {
                                        Some((lo, hi)) => overlaps(&cur, lo, hi),
                                        None => !cur.is_empty(),
                                    };
                                    let below = match range {
                                        Some((lo, hi)) if hits || kept => minus(&cur, lo, hi),
                                        _ => cur.clone(),
                                    };
                                    let (m0, addr, value) = (o.args[0], o.args[1], o.args[2]);
                                    if (hits || kept) && self.kept.insert(m) {
                                        self.work.push(Work::Val(addr));
                                        self.val(value);
                                        self.work.push(Work::Control(b));
                                    }
                                    self.work.push(Work::Mem(m0, below));
                                }
                                "call" if cur.is_empty() && !kept => {
                                    self.work.push(Work::Mem(o.args[0], cur));
                                }
                                // Calls read and write all memory; opaque and anything else
                                // is kept whole.
                                _ => self.work.push(Work::Val(m)),
                            }
                        }
                    }
                }
                Work::Control(b) => {
                    if !self.controlled.insert(b) {
                        continue;
                    }
                    match &self.cd {
                        Some(cd) => {
                            for y in cd[b].clone() {
                                self.work.push(Work::Branch(y));
                            }
                        }
                        None => {
                            for y in 0..self.f.blocks.len() {
                                self.work.push(Work::Branch(y));
                            }
                        }
                    }
                }
                Work::Branch(y) => {
                    let cond = match self.f.blocks[y].term {
                        Term::Branch { cond, .. } | Term::Switch { target: cond, .. } => cond,
                        _ => continue,
                    };
                    if self.conds.insert(y) {
                        self.work.push(Work::Val(cond));
                        self.work.push(Work::Control(y));
                    }
                }
            }
        }
    }

    /// Run to a fixpoint, adding the control of memory phis that merge different values.
    fn settle(&mut self) {
        loop {
            self.run();
            self.trivial.clear();
            loop {
                let mut changed = false;
                for p in self.mem_phis.clone() {
                    if self.trivial.contains_key(&p) {
                        continue;
                    }
                    let Some(&Def::Phi(b, i)) = self.def.get(&p) else {
                        continue;
                    };
                    let mut same = None;
                    let mut unique = true;
                    for inc in &self.f.blocks[b].phis[i].incoming {
                        let v = self.resolve(inc.value);
                        if v == p || same == Some(v) {
                            continue;
                        }
                        if same.is_some() {
                            unique = false;
                            break;
                        }
                        same = Some(v);
                    }
                    if unique && let Some(v) = same {
                        self.trivial.insert(p, v);
                        changed = true;
                    }
                }
                if !changed {
                    break;
                }
            }
            let mut pushed = false;
            for p in self.mem_phis.clone() {
                if !self.trivial.contains_key(&p)
                    && self.phi_controlled.insert(p)
                    && let Some(&Def::Phi(b, _)) = self.def.get(&p)
                {
                    self.phi_control(b);
                    pushed = true;
                }
            }
            if !pushed {
                break;
            }
        }
    }

    /// The kept definition a memory value stands for once unkept stores and calls and
    /// single-valued memory phis are skipped.
    fn resolve(&self, mut m: u32) -> u32 {
        loop {
            if let Some(&v) = self.trivial.get(&m) {
                m = v;
                continue;
            }
            if self.kept.contains(&m) {
                return m;
            }
            match self.def.get(&m) {
                Some(&Def::Op(b, k)) if matches!(self.f.blocks[b].ops[k].op, "store" | "call") => {
                    m = self.f.blocks[b].ops[k].args[0];
                }
                _ => return m,
            }
        }
    }
}

/// Control dependence from post-dominators (with a virtual exit after every block without
/// successors); `None` when some block cannot reach an exit.
fn control_dependence(f: &IrFunction) -> Option<Vec<Vec<usize>>> {
    let n = f.blocks.len();
    let exit = n;
    let succs: Vec<Vec<usize>> = f
        .blocks
        .iter()
        .map(|b| {
            let mut s: Vec<usize> = b.succs.iter().map(|e| e.block as usize).collect();
            s.dedup();
            s
        })
        .collect();
    // Reverse graph: exit -> exit blocks, x -> preds(x).
    let rsuccs = |x: usize| -> Vec<usize> {
        if x == exit {
            (0..n).filter(|&b| succs[b].is_empty()).collect()
        } else {
            f.blocks[x].preds.iter().map(|&p| p as usize).collect()
        }
    };
    let rpreds = |x: usize| -> Vec<usize> {
        if succs[x].is_empty() {
            vec![exit]
        } else {
            succs[x].clone()
        }
    };
    let mut post = Vec::with_capacity(n + 1);
    let mut state = vec![0u8; n + 1];
    let mut stack = vec![(exit, rsuccs(exit), 0usize)];
    state[exit] = 1;
    while let Some((x, ss, i)) = stack.last_mut() {
        if *i < ss.len() {
            let s = ss[*i];
            *i += 1;
            if state[s] == 0 {
                state[s] = 1;
                let next = rsuccs(s);
                stack.push((s, next, 0));
            }
        } else {
            post.push(*x);
            stack.pop();
        }
    }
    if post.len() != n + 1 {
        return None;
    }
    let mut order = vec![0usize; n + 1];
    for (i, &x) in post.iter().enumerate() {
        order[x] = i;
    }
    let mut ipdom = vec![usize::MAX; n + 1];
    ipdom[exit] = exit;
    let mut changed = true;
    while changed {
        changed = false;
        for &x in post.iter().rev().skip(1) {
            let mut new = usize::MAX;
            for p in rpreds(x) {
                if ipdom[p] == usize::MAX {
                    continue;
                }
                new = if new == usize::MAX {
                    p
                } else {
                    let (mut a, mut b) = (p, new);
                    while a != b {
                        while order[a] < order[b] {
                            a = ipdom[a];
                        }
                        while order[b] < order[a] {
                            b = ipdom[b];
                        }
                    }
                    a
                };
            }
            if ipdom[x] != new {
                ipdom[x] = new;
                changed = true;
            }
        }
    }
    let mut cd = vec![Vec::new(); n];
    for y in 0..n {
        if succs[y].len() < 2 {
            continue;
        }
        for &s in &succs[y] {
            let mut r = s;
            while r != ipdom[y] && r != exit {
                if !cd[r].contains(&y) {
                    cd[r].push(y);
                }
                r = ipdom[r];
            }
        }
    }
    Some(cd)
}

/// Slice `f` to what can affect `crit`.
pub fn slice(f: &IrFunction, crit: &Criterion) -> Result<IrFunction> {
    let mut def = HashMap::new();
    let mut ty = HashMap::new();
    let mut konst = HashMap::new();
    for i in &f.inputs {
        def.insert(i.id, Def::Leaf);
        ty.insert(i.id, i.ty);
    }
    for c in &f.consts {
        def.insert(c.id, Def::Leaf);
        ty.insert(c.id, c.ty);
        if let Ok(v) = u64::from_str_radix(c.value.trim_start_matches("0x"), 16) {
            konst.insert(c.id, v);
        }
    }
    for (b, blk) in f.blocks.iter().enumerate() {
        for (i, p) in blk.phis.iter().enumerate() {
            def.insert(p.id, Def::Phi(b, i));
            ty.insert(p.id, p.ty);
        }
        for (k, o) in blk.ops.iter().enumerate() {
            def.insert(o.id, Def::Op(b, k));
            ty.insert(o.id, o.ty);
        }
    }
    let cd = control_dependence(f);
    let exact = cd.is_some();
    let mut s = Slicer {
        f,
        def,
        ty,
        konst,
        cd,
        kept: HashSet::new(),
        need: HashMap::new(),
        controlled: HashSet::new(),
        conds: HashSet::new(),
        work: Vec::new(),
        mem_phis: Vec::new(),
        phi_controlled: HashSet::new(),
        trivial: HashMap::new(),
    };
    let ret_locs: Vec<&str> = f.abi.returns.iter().map(|r| r.loc.as_str()).collect();
    let mut store_va = None;
    let mut range = None;
    let store_ops: Vec<(usize, usize)> = match crit {
        Criterion::Store { addr, .. } => f
            .blocks
            .iter()
            .enumerate()
            .flat_map(|(b, blk)| {
                blk.ops
                    .iter()
                    .enumerate()
                    .filter(|(_, o)| o.op == "store" && o.va == *addr)
                    .map(move |(k, _)| (b, k))
            })
            .collect(),
        Criterion::Ret => Vec::new(),
    };
    // Which exit-state entries survive: the criterion's, and everything at an indirect jump.
    let mut state_keys: Vec<Vec<String>> = vec![Vec::new(); f.blocks.len()];
    for (b, blk) in f.blocks.iter().enumerate() {
        let (state, all) = match &blk.term {
            Term::Return { state, .. } => (Some(state), false),
            Term::TailCall { state, .. } => (Some(state), matches!(crit, Criterion::Ret)),
            Term::Indirect { state, target, .. } => {
                s.val(*target);
                (Some(state), true)
            }
            // A switch has no `choice` form: its target is always kept.
            Term::Switch { target, .. } => {
                s.val(*target);
                (None, false)
            }
            // The call stays with its register arguments; it never returns, so the memory it
            // reads cannot reach an exit and is not needed (indirect calls are kept whole below).
            Term::Noreturn { call, .. } => {
                match s.def.get(call) {
                    Some(&Def::Op(cb, k)) if f.blocks[cb].ops[k].op == "call" => {
                        let args = f.blocks[cb].ops[k].args.clone();
                        s.kept.insert(*call);
                        s.work.push(Work::Mem(args[0], Vec::new()));
                        for a in &args[1..] {
                            s.val(*a);
                        }
                    }
                    _ => s.val(*call),
                }
                s.work.push(Work::Control(b));
                (None, false)
            }
            // Reaching the exit is the question it asks: its conditions stay.
            Term::Unsupported { .. } | Term::LoopBoundExceeded { .. } => {
                s.work.push(Work::Control(b));
                (None, false)
            }
            _ => (None, false),
        };
        let Some(state) = state else { continue };
        s.work.push(Work::Control(b));
        for (loc, &v) in state {
            let wanted = all
                || match crit {
                    Criterion::Ret => ret_locs.contains(&loc.as_str()),
                    Criterion::Store { .. } => store_ops.is_empty() && loc == "mem",
                };
            if !wanted {
                continue;
            }
            state_keys[b].push(loc.clone());
            match crit {
                Criterion::Store { addr, bytes } if !all && store_ops.is_empty() => {
                    let lo = *addr as u128;
                    s.work.push(Work::Mem(v, vec![(lo, lo + *bytes as u128)]));
                }
                _ => s.val(v),
            }
        }
    }
    match crit {
        Criterion::Store { addr, bytes } if store_ops.is_empty() => {
            if *bytes == 0 {
                bail!("--slice-store needs a non-empty byte range");
            }
            range = Some([*addr, addr.saturating_add(*bytes)]);
        }
        Criterion::Store { addr, .. } => {
            store_va = Some(*addr);
            for &(b, k) in &store_ops {
                let o = &f.blocks[b].ops[k];
                s.kept.insert(o.id);
                s.work.push(Work::Mem(o.args[0], Vec::new()));
                s.work.push(Work::Val(o.args[1]));
                s.val(o.args[2]);
                s.work.push(Work::Control(b));
            }
        }
        Criterion::Ret => {}
    }
    // Never slice away what is not modeled exactly.
    for blk in &f.blocks {
        for o in &blk.ops {
            if matches!(o.op, "opaque" | "call_indirect" | "marker") {
                s.val(o.id);
            }
        }
    }
    for u in &f.unsupported {
        if let Some(v) = u.value {
            s.val(v);
        }
        s.work.push(Work::Control(u.block as usize));
    }
    s.settle();

    let mut out = f.clone();
    let is_mem = |v: u32| s.ty.get(&v) == Some(&Ty::Mem);
    let fix = |v: u32| if is_mem(v) { s.resolve(v) } else { v };
    let (mut removed_ops, mut removed_phis, mut choices) = (0, 0, 0);
    for (b, blk) in out.blocks.iter_mut().enumerate() {
        let n = blk.phis.len();
        blk.phis
            .retain(|p| s.kept.contains(&p.id) && !s.trivial.contains_key(&p.id));
        removed_phis += n - blk.phis.len();
        for p in blk.phis.iter_mut() {
            for inc in p.incoming.iter_mut() {
                inc.value = fix(inc.value);
            }
        }
        let n = blk.ops.len();
        blk.ops.retain(|o| s.kept.contains(&o.id));
        removed_ops += n - blk.ops.len();
        for o in blk.ops.iter_mut() {
            for a in o.args.iter_mut() {
                *a = fix(*a);
            }
        }
        match &mut blk.term {
            Term::Branch { va, then, els, .. } if !s.conds.contains(&b) => {
                choices += 1;
                blk.term = Term::Choice {
                    va: *va,
                    then: *then,
                    els: *els,
                };
            }
            Term::Return { state, .. }
            | Term::TailCall { state, .. }
            | Term::Indirect { state, .. } => {
                state.retain(|k, _| state_keys[b].contains(k));
                for v in state.values_mut() {
                    *v = fix(*v);
                }
            }
            Term::Switch { target, .. } => *target = fix(*target),
            _ => {}
        }
    }
    out.inputs.retain(|i| s.kept.contains(&i.id));
    out.consts.retain(|c| s.kept.contains(&c.id));
    let kept_ops = out.blocks.iter().map(|b| b.ops.len()).sum();
    out.stats.ops = kept_ops;
    out.stats.phis = out.blocks.iter().map(|b| b.phis.len()).sum();
    out.stats.values = out.inputs.len() + out.consts.len() + out.stats.ops + out.stats.phis;
    out.slice = Some(SliceInfo {
        criterion: match crit {
            Criterion::Ret => "ret",
            Criterion::Store { .. } => "store",
        },
        store_va,
        range,
        kept_ops,
        removed_ops,
        removed_phis,
        choices,
        control_dependence: exact,
    });
    super::validate(&out)?;
    Ok(out)
}
