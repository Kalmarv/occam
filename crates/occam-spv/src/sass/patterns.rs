//! The 29 SASS King pattern detectors (`patterns/NN-*.md`), as static matchers over a parsed
//! function. Each returns a [`Hit`] only when the signature is present.

use super::parse::{Inst, Reg, SassFunction, SassListing};
use super::{AuditOptions, Evidence, Finding, PatternInfo, Signal};
use std::collections::{BTreeMap, BTreeSet};

const fn p(id: u8, slug: &'static str, name: &'static str, category: &'static str) -> PatternInfo {
    PatternInfo {
        id,
        slug,
        name,
        category,
    }
}

/// The pattern catalog, indexed by `id - 1`.
pub static PATTERNS: [PatternInfo; 29] = [
    p(1, "warp-reduction", "Warp reduction", "collective"),
    p(2, "hmma-chain", "HMMA accumulator chain", "tensor_core"),
    p(3, "qmma-chain", "QMMA accumulator chain", "tensor_core"),
    p(
        4,
        "omma-chain",
        "OMMA block-scaled FP4 accumulator chain",
        "tensor_core",
    ),
    p(5, "ldsm-fragments", "LDSM fragment loading", "memory"),
    p(
        6,
        "async-copy-pipeline",
        "Async global-to-shared tile pipeline",
        "memory",
    ),
    p(7, "stsm-epilogue", "STSM matrix-store epilogue", "memory"),
    p(
        8,
        "divergence",
        "Divergence and reconvergence control",
        "control_flow",
    ),
    p(
        9,
        "register-spill",
        "Register spill and local-memory frame",
        "memory",
    ),
    p(
        10,
        "sparse-mma-metadata",
        "Sparse MMA metadata operand channel",
        "tensor_core",
    ),
    p(
        11,
        "vectorized-global",
        "Vectorized global memory access",
        "memory",
    ),
    p(
        12,
        "slowpath-mufu",
        "Slowpath arithmetic and MUFU helper lowering",
        "arithmetic",
    ),
    p(
        13,
        "mma-segmentation",
        "Production mini-GEMM audit segmentation",
        "audit_method",
    ),
    p(
        14,
        "loop-back-edges",
        "Loop back-edge and unroll classification",
        "control_flow",
    ),
    p(
        15,
        "function-separation",
        "Template-specialized SASS function separation",
        "audit_method",
    ),
    p(
        16,
        "bounds-early-exit",
        "Predicated bounds, early-exit, and tail-store guard",
        "control_flow",
    ),
    p(
        17,
        "shared-staging",
        "Scalar shared-memory staging and CTA barrier",
        "memory",
    ),
    p(
        18,
        "scoreboard-groups",
        "Scoreboard grouping and variable-latency waits",
        "scheduling",
    ),
    p(
        19,
        "uniform-dataflow",
        "Uniform-register dataflow and cross-file transfers",
        "register_dataflow",
    ),
    p(
        20,
        "addressing-spine",
        "Kernel argument and global descriptor addressing spine",
        "memory_addressing",
    ),
    p(
        21,
        "narrow-fragments",
        "Narrow-fragment operand channels",
        "tensor_core",
    ),
    p(
        22,
        "ffma-fusion",
        "FFMA fusion and arithmetic chain lowering",
        "arithmetic",
    ),
    p(
        23,
        "register-recycling",
        "Register lifetime recycling and semantic role changes",
        "register_allocation",
    ),
    p(
        24,
        "constant-materialization",
        "FP32 constant materialization and immediate-slot pressure",
        "arithmetic",
    ),
    p(
        25,
        "warp-primitives",
        "Warp shuffle, vote, match, and sync primitives",
        "collective",
    ),
    p(
        26,
        "local-call-abi",
        "Local CALL and helper ABI shape",
        "call_abi",
    ),
    p(
        27,
        "constant-cache-loads",
        "Read-only global constant-cache load path",
        "memory",
    ),
    p(
        28,
        "global-reduction",
        "Global reduction epilogue with REDG",
        "epilogue",
    ),
    p(29, "cold-trap", "Cold error and trap path", "control_flow"),
];

/// A detector's match before evidence capping.
struct Hit<'a> {
    signal: Signal,
    summary: String,
    metrics: BTreeMap<String, u64>,
    evidence: Vec<&'a Inst>,
}

impl<'a> Hit<'a> {
    fn new(signal: Signal, summary: String) -> Self {
        Self {
            signal,
            summary,
            metrics: BTreeMap::new(),
            evidence: Vec::new(),
        }
    }

    fn metric(mut self, k: impl Into<String>, v: usize) -> Self {
        self.metrics.insert(k.into(), v as u64);
        self
    }

    fn metrics(mut self, m: &BTreeMap<String, usize>) -> Self {
        for (k, v) in m {
            self.metrics.insert(k.clone(), *v as u64);
        }
        self
    }

    fn evidence(mut self, e: impl IntoIterator<Item = &'a Inst>) -> Self {
        self.evidence.extend(e);
        self
    }
}

fn to_finding(id: u8, hit: Hit<'_>, opts: &AuditOptions) -> Finding {
    let info = PATTERNS[usize::from(id) - 1];
    let mut ev = hit.evidence;
    ev.sort_by_key(|i| i.offset);
    ev.dedup_by_key(|i| i.offset);
    Finding {
        pattern: id,
        slug: info.slug,
        name: info.name,
        category: info.category,
        signal: hit.signal,
        summary: hit.summary,
        metrics: hit.metrics,
        evidence_total: ev.len(),
        evidence: ev
            .iter()
            .take(opts.evidence)
            .map(|i| Evidence {
                offset: i.offset,
                text: i.text(),
            })
            .collect(),
    }
}

struct Func<'a> {
    insts: &'a [Inst],
    /// Offset of the first unpredicated EXIT (end of the main body).
    main_exit: Option<u32>,
}

impl<'a> Func<'a> {
    fn new(f: &'a SassFunction) -> Self {
        let main_exit = f
            .instructions
            .iter()
            .find(|i| i.is("EXIT") && i.always())
            .map(|i| i.offset);
        Self {
            insts: &f.instructions,
            main_exit,
        }
    }

    fn all(&self, pred: impl Fn(&Inst) -> bool) -> Vec<&'a Inst> {
        self.insts.iter().filter(|i| pred(i)).collect()
    }

    /// Last instruction before index `k` that writes `r`.
    fn def_before(&self, k: usize, r: Reg) -> Option<&'a Inst> {
        self.insts[..k].iter().rev().find(|i| i.dest() == Some(r))
    }

    /// Indices after `k` that read `r`, up to and including the next redefinition.
    fn uses_after(&self, k: usize, r: Reg) -> Vec<usize> {
        let mut out = Vec::new();
        for (j, i) in self.insts.iter().enumerate().skip(k + 1) {
            if i.regs_read(true).contains(&r) {
                out.push(j);
            }
            if i.dest() == Some(r) {
                break;
            }
        }
        out
    }

    /// True when `offset` lies inside a BSSY..reconvergence region.
    fn in_bssy(&self, offset: u32) -> bool {
        self.insts
            .iter()
            .filter(|i| i.is("BSSY"))
            .any(|b| b.target.is_some_and(|t| b.offset < offset && offset < t))
    }
}

fn is_mma(i: &Inst) -> bool {
    matches!(i.base(), "HMMA" | "QMMA" | "OMMA" | "IMMA" | "DMMA")
}

fn bump(m: &mut BTreeMap<String, usize>, k: impl Into<String>) {
    *m.entry(k.into()).or_default() += 1;
}

fn join_counts(m: &BTreeMap<String, usize>, prefix: &str) -> String {
    let mut v: Vec<(&String, &usize)> = m.iter().filter(|(k, _)| k.starts_with(prefix)).collect();
    v.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    v.iter()
        .map(|(k, n)| format!("{} x{n}", &k[prefix.len()..]))
        .collect::<Vec<_>>()
        .join(", ")
}

fn imm(op: &str) -> Option<i64> {
    let s = op.trim();
    let (neg, s) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s),
    };
    let v = match s.strip_prefix("0x") {
        Some(h) => i64::from_str_radix(h, 16).ok()?,
        None => s.parse::<i64>().ok()?,
    };
    Some(if neg { -v } else { v })
}

/// True for an inline literal operand (integer, hex, or float such as `0.5`, `+INF`).
fn is_literal(op: &str) -> bool {
    let s = op.trim().trim_start_matches(['-', '+']);
    s.starts_with("0x") || s.parse::<f64>().is_ok() || matches!(s, "INF" | "QNAN" | "NAN")
}

/// `[R2.64+0x10]` → (R2, 0x10); `desc[UR4][R6.64+0xc]` → (R6, 0xc).
fn address(op: &str) -> Option<(Reg, i64, bool)> {
    let inner = op.rsplit('[').next()?.strip_suffix(']')?;
    let mut parts = inner.split('+');
    let base = Reg::parse(parts.next()?)?;
    let mut off = 0;
    let mut has_ur = false;
    for p in parts {
        if let Some(v) = imm(p) {
            off += v;
        } else if Reg::parse(p).is_some_and(|r| r.is_ur()) {
            has_ur = true;
        }
    }
    Some((base, off, has_ur))
}

/// Accumulator chains: consecutive MMAs whose C operand is the previous D (D==C in place).
/// Returns (chains of length >= 2, longest chain, in-place count, B `.reuse` count).
fn mma_chains(mmas: &[&Inst]) -> (usize, usize, usize, usize) {
    let (mut chains, mut longest, mut in_place, mut reuse) = (0, 0, 0, 0);
    let mut cur = 0usize;
    let mut prev_d: Option<Reg> = None;
    for m in mmas {
        let d = m.reg(0);
        let c = m.reg(3);
        if m.op(2).is_some_and(|o| o.contains(".reuse")) {
            reuse += 1;
        }
        let ip = d.is_some() && c == d;
        if ip {
            in_place += 1;
        }
        if ip && prev_d == d && cur > 0 {
            cur += 1;
        } else {
            if cur >= 2 {
                chains += 1;
            }
            cur = 1;
        }
        longest = longest.max(cur);
        prev_d = d;
    }
    if cur >= 2 {
        chains += 1;
    }
    (
        chains,
        if longest >= 2 { longest } else { 0 },
        in_place,
        reuse,
    )
}

fn mma_family<'a>(f: &Func<'a>, family: &str, id: u8) -> Option<Hit<'a>> {
    let mmas = f.all(|i| i.is(family) && !i.has_mod("SP"));
    if mmas.is_empty() {
        return None;
    }
    let mut shapes = BTreeMap::new();
    for m in &mmas {
        bump(&mut shapes, format!("op.{}", m.opcode));
    }
    let (chains, longest, in_place, reuse) = mma_chains(&mmas);
    let what = if id == 4 { "dense OMMA" } else { family };
    Some(
        Hit::new(
            Signal::Structure,
            format!(
                "{} {what} ({}); {chains} accumulator chain(s), longest {longest}; {in_place} in-place D==C, {reuse} B .reuse",
                mmas.len(),
                join_counts(&shapes, "op."),
            ),
        )
        .metric("instructions", mmas.len())
        .metric("chains", chains)
        .metric("longest_chain", longest)
        .metric("in_place", in_place)
        .metric("b_reuse", reuse)
        .metrics(&shapes)
        .evidence(mmas),
    )
}

// PATTERN-01
fn warp_reduction<'a>(f: &Func<'a>) -> Option<Hit<'a>> {
    let combine = |i: &Inst| {
        matches!(
            i.base(),
            "FADD"
                | "FMUL"
                | "FMNMX"
                | "FMNMX3"
                | "FFMA"
                | "IADD3"
                | "IADD"
                | "VIADD"
                | "IMNMX"
                | "VIMNMX"
                | "LOP3"
                | "DADD"
                | "HADD2"
                | "HMNMX2"
                | "IMAD"
        )
    };
    let mut stages = Vec::new();
    let mut masks = BTreeSet::new();
    for (k, i) in f.insts.iter().enumerate() {
        if !(i.is("SHFL") && i.has_mod("BFLY")) {
            continue;
        }
        let Some(dst) = i.reg(1) else { continue };
        let consumed = f
            .uses_after(k, dst)
            .first()
            .is_some_and(|&j| combine(&f.insts[j]));
        if consumed {
            stages.push(i);
            if let Some(m) = i.op(3).and_then(imm) {
                masks.insert(m);
            }
        }
    }
    let mut ev = Vec::new();
    let mut variants = BTreeMap::new();
    let mut to_r = 0;
    for (k, i) in f.insts.iter().enumerate() {
        if !i.is("REDUX") {
            continue;
        }
        bump(&mut variants, format!("op.{}", i.opcode));
        ev.push(i);
        if let Some(ur) = i.reg(0).filter(Reg::is_ur) {
            to_r += f
                .uses_after(k, ur)
                .iter()
                .filter(|&&j| f.insts[j].dest().is_some_and(|d| d.is_r()))
                .count();
        }
    }
    let redux: usize = variants.values().sum();
    if stages.len() < 2 && redux == 0 {
        return None;
    }
    let mut parts = Vec::new();
    if stages.len() >= 2 {
        let m: Vec<String> = masks.iter().rev().map(|m| format!("{m:#x}")).collect();
        parts.push(format!(
            "{} SHFL.BFLY+combine stage(s) over masks {}",
            stages.len(),
            m.join("/")
        ));
    }
    if redux > 0 {
        parts.push(format!(
            "{redux} REDUX ({}) with {to_r} per-thread consumer(s) of the UR result",
            join_counts(&variants, "op.")
        ));
    }
    Some(
        Hit::new(Signal::Structure, parts.join("; "))
            .metric("butterfly_stages", stages.len())
            .metric("butterfly_masks", masks.len())
            .metric("redux", redux)
            .metric("redux_ur_to_r_consumers", to_r)
            .metrics(&variants)
            .evidence(stages)
            .evidence(ev),
    )
}

// PATTERN-05
fn ldsm<'a>(f: &Func<'a>) -> Option<Hit<'a>> {
    let loads = f.all(|i| i.is("LDSM"));
    if loads.is_empty() {
        return None;
    }
    let mut m = BTreeMap::new();
    let mut fed = 0;
    let mut ur_base = 0;
    for l in &loads {
        bump(&mut m, format!("op.{}", l.opcode));
        if l.op(1).is_some_and(|a| address(a).is_some_and(|x| x.2)) {
            ur_base += 1;
        }
        let d = l.reg(0);
        if f.insts
            .iter()
            .filter(|i| is_mma(i) && i.offset > l.offset)
            .any(|i| i.reg(1) == d || i.reg(2) == d)
        {
            fed += 1;
        }
    }
    Some(
        Hit::new(
            Signal::Structure,
            format!(
                "{} LDSM ({}); {fed} feed an MMA A/B operand directly, {ur_base} use [R+UR] addressing",
                loads.len(),
                join_counts(&m, "op.")
            ),
        )
        .metric("ldsm", loads.len())
        .metric("fed_to_mma", fed)
        .metric("uniform_base", ur_base)
        .metrics(&m)
        .evidence(loads),
    )
}

// PATTERN-06
fn async_pipeline<'a>(f: &Func<'a>) -> Option<Hit<'a>> {
    let copies = f.all(|i| i.is("LDGSTS"));
    if copies.is_empty() {
        return None;
    }
    let commits = f.all(|i| i.is("LDGDEPBAR"));
    let waits = f.all(|i| i.is("DEPBAR"));
    let mut m = BTreeMap::new();
    for c in &copies {
        bump(&mut m, format!("op.{}", c.opcode));
    }
    let mut depths = BTreeSet::new();
    for w in &waits {
        if let Some(n) = w.op(1).and_then(imm) {
            depths.insert(n);
            bump(&mut m, format!("wait_le_{n}"));
        }
    }
    let markers = f
        .insts
        .iter()
        .filter(|i| i.is("LDS") && i.pred.as_deref() == Some("!PT"))
        .count();
    let d: Vec<String> = depths.iter().map(|n| n.to_string()).collect();
    Some(
        Hit::new(
            Signal::Structure,
            format!(
                "{} LDGSTS ({}), {} commit group(s) (LDGDEPBAR), {} DEPBAR.LE wait(s){}",
                copies.len(),
                join_counts(&m, "op."),
                commits.len(),
                waits.len(),
                if d.is_empty() {
                    String::new()
                } else {
                    format!(" with depths {}", d.join("/"))
                }
            ),
        )
        .metric("ldgsts", copies.len())
        .metric("commit_groups", commits.len())
        .metric("waits", waits.len())
        .metric("pre_copy_markers", markers)
        .metrics(&m)
        .evidence(copies)
        .evidence(commits)
        .evidence(waits),
    )
}

// PATTERN-07
fn stsm<'a>(f: &Func<'a>) -> Option<Hit<'a>> {
    let stores = f.all(|i| i.is("STSM"));
    if stores.is_empty() {
        return None;
    }
    let mut m = BTreeMap::new();
    let (mut with_bar, mut no_bar) = (0, 0);
    for s in &stores {
        bump(&mut m, format!("op.{}", s.opcode));
        for i in f.insts.iter().filter(|i| i.offset > s.offset) {
            if i.is("BAR") {
                with_bar += 1;
                break;
            }
            if i.is("LDS") && i.pred.as_deref() != Some("!PT") {
                no_bar += 1;
                break;
            }
        }
    }
    let narrowing = f
        .insts
        .iter()
        .filter(|i| matches!(i.base(), "F2F" | "F2FP") && i.offset < stores[0].offset)
        .count();
    Some(
        Hit::new(
            Signal::Structure,
            format!(
                "{} STSM ({}); {with_bar} followed by BAR before shared reload, {no_bar} reloaded by LDS with no BAR between; {narrowing} narrowing convert(s) before",
                stores.len(),
                join_counts(&m, "op.")
            ),
        )
        .metric("stsm", stores.len())
        .metric("barrier_storeback", with_bar)
        .metric("lds_without_barrier", no_bar)
        .metric("narrowing_converts", narrowing)
        .metrics(&m)
        .evidence(stores),
    )
}

// PATTERN-08
fn divergence<'a>(f: &Func<'a>) -> Option<Hit<'a>> {
    let bssy = f.all(|i| i.is("BSSY"));
    let bsync = f.all(|i| i.is("BSYNC"));
    let warpsync = f.all(|i| i.is("WARPSYNC"));
    let fwd = f.all(|i| i.is("BRA") && !i.always() && i.target.is_some_and(|t| t > i.offset));
    if bssy.is_empty() && warpsync.is_empty() && fwd.is_empty() {
        return None;
    }
    let largest = bssy
        .iter()
        .filter_map(|b| b.target.map(|t| (t.saturating_sub(b.offset) / 16) as usize))
        .max()
        .unwrap_or(0);
    let signal = if bssy.is_empty() {
        Signal::Structure
    } else {
        Signal::Cost
    };
    Some(
        Hit::new(
            signal,
            format!(
                "{} BSSY/{} BSYNC reconvergence region(s) (largest {largest} instructions), {} predicated forward branch(es), {} WARPSYNC",
                bssy.len(),
                bsync.len(),
                fwd.len(),
                warpsync.len()
            ),
        )
        .metric("bssy", bssy.len())
        .metric("bsync", bsync.len())
        .metric("largest_region_instructions", largest)
        .metric("predicated_forward_branches", fwd.len())
        .metric("warpsync", warpsync.len())
        .evidence(bssy)
        .evidence(warpsync)
        .evidence(fwd),
    )
}

/// Negative stack-pointer adjustment: `IADD3 R1, PT, PT, R1, -0x40, RZ`,
/// `IADD R1, R1, -0x128`, `VIADD R1, R1, 0xffffffc0`.
fn frame_bytes(i: &Inst) -> Option<u64> {
    if !matches!(i.base(), "IADD" | "IADD3" | "VIADD" | "IADD32I")
        || i.dest() != Some(Reg::R(1))
        || !i.regs_read(true).contains(&Reg::R(1))
    {
        return None;
    }
    i.operands.iter().skip(1).find_map(|o| match imm(o) {
        Some(v) if v < 0 => Some(v.unsigned_abs()),
        Some(v) if (0x8000_0000..=0xffff_ffff).contains(&v) => Some(0x1_0000_0000 - v as u64),
        _ => None,
    })
}

// PATTERN-09
fn register_spill<'a>(f: &Func<'a>) -> Option<Hit<'a>> {
    let frame = f.insts.iter().find_map(|i| frame_bytes(i).map(|b| (i, b)));
    let stl = f.all(|i| i.is("STL"));
    let ldl = f.all(|i| i.is("LDL"));
    if stl.is_empty() && ldl.is_empty() && frame.is_none() {
        return None;
    }
    let ldl_lu = ldl.iter().filter(|i| i.has_mod("LU")).count();
    let vector = stl
        .iter()
        .chain(&ldl)
        .filter(|i| i.has_mod("64") || i.has_mod("128"))
        .count();
    let addr_of = |i: &Inst| {
        let k = if i.is("STL") { 0 } else { 1 };
        i.op(k).and_then(address)
    };
    let sp_based = |i: &&&Inst| addr_of(i).is_some_and(|(b, _, ur)| b == Reg::R(1) && !ur);
    let indexed = stl.iter().chain(&ldl).filter(|i| !sp_based(i)).count();
    let sp_stl = stl.iter().filter(sp_based).count();
    let sp_ldl = ldl.iter().filter(sp_based).count();
    let r2ur_sp = f.all(|i| i.is("R2UR") && i.reg(1) == Some(Reg::R(1))).len();
    let mut kinds = Vec::new();
    // Spills store and reload fixed stack slots; local arrays are indexed off a computed base.
    if ldl_lu > 0 || (sp_stl > 0 && sp_ldl > 0) {
        kinds.push("register spill");
    }
    if indexed > 0 {
        kinds.push("runtime-indexed local array");
    }
    if kinds.is_empty() {
        kinds.push("local-memory frame");
    }
    let frame_txt = frame.map_or_else(
        || "no frame allocation seen".to_string(),
        |(_, b)| format!("{b:#x} B local frame"),
    );
    Some(
        Hit::new(
            Signal::Cost,
            format!(
                "{}: {frame_txt}; {} STL / {} LDL ({ldl_lu} LDL.LU, {vector} vector, {indexed} indexed)",
                kinds.join(" + "),
                stl.len(),
                ldl.len()
            ),
        )
        .metric("frame_bytes", frame.map_or(0, |f| f.1 as usize))
        .metric("stl", stl.len())
        .metric("ldl", ldl.len())
        .metric("ldl_lu", ldl_lu)
        .metric("vector_local", vector)
        .metric("indexed_local", indexed)
        .metric("r2ur_stack_pointer", r2ur_sp)
        .evidence(frame.map(|f| f.0))
        .evidence(stl)
        .evidence(ldl),
    )
}

// PATTERN-10
fn sparse_mma<'a>(f: &Func<'a>) -> Option<Hit<'a>> {
    let sp: Vec<(usize, &Inst)> = f
        .insts
        .iter()
        .enumerate()
        .filter(|(_, i)| is_mma(i) && i.has_mod("SP"))
        .collect();
    if sp.is_empty() {
        return None;
    }
    let mut m = BTreeMap::new();
    for &(k, i) in &sp {
        bump(&mut m, format!("op.{}", i.opcode));
        let src = i
            .reg(4)
            .filter(Reg::is_r)
            .and_then(|r| f.def_before(k, r))
            .map_or("unknown", |d| match d.base() {
                "MOV" | "HFMA2" | "IMAD" if d.operands.iter().skip(1).any(|o| is_literal(o)) => {
                    "immediate"
                }
                "LDG" => "global_load",
                "LDC" | "LDCU" => "constant_bank",
                "LDS" | "LDSM" => "shared_load",
                _ => "computed",
            });
        bump(&mut m, format!("metadata_from.{src}"));
    }
    let insts: Vec<&Inst> = sp.iter().map(|x| x.1).collect();
    let (chains, longest, _, _) = mma_chains(&insts);
    Some(
        Hit::new(
            Signal::Structure,
            format!(
                "{} sparse MMA ({}); metadata from {}; {chains} chain(s), longest {longest}",
                sp.len(),
                join_counts(&m, "op."),
                join_counts(&m, "metadata_from.")
            ),
        )
        .metric("sparse_mma", sp.len())
        .metric("chains", chains)
        .metrics(&m)
        .evidence(insts),
    )
}

fn global_width(i: &Inst) -> u32 {
    if i.has_mod("256") {
        256
    } else if i.has_mod("128") {
        128
    } else if i.has_mod("64") {
        64
    } else if i.has_mod("U16") || i.has_mod("S16") {
        16
    } else if i.has_mod("U8") || i.has_mod("S8") {
        8
    } else {
        32
    }
}

// PATTERN-11
fn vectorized_global<'a>(f: &Func<'a>) -> Option<Hit<'a>> {
    let mem = f.all(|i| matches!(i.base(), "LDG" | "STG"));
    if mem.is_empty() {
        return None;
    }
    let mut m = BTreeMap::new();
    for i in &mem {
        bump(
            &mut m,
            format!("{}.w{}", i.base().to_ascii_lowercase(), global_width(i)),
        );
    }
    // Scalar 32-bit accesses off one base register with 4-byte-consecutive offsets that
    // start on a 16-byte boundary: each run of four could be one 128-bit access when the
    // base is 16-byte aligned.
    // (LDG|STG, base register, its defining instruction, guard predicate) -> offsets.
    type Key<'k> = (&'k str, Reg, usize, Option<&'k str>);
    let mut groups: BTreeMap<Key<'_>, Vec<(i64, &Inst)>> = BTreeMap::new();
    for (k, i) in f.insts.iter().enumerate() {
        if !matches!(i.base(), "LDG" | "STG") || global_width(i) != 32 {
            continue;
        }
        let a = if i.is("STG") { i.op(0) } else { i.op(1) };
        let Some((base, off, _)) = a.and_then(address) else {
            continue;
        };
        let def = f.insts[..k]
            .iter()
            .rposition(|d| d.dest() == Some(base))
            .unwrap_or(usize::MAX);
        groups
            .entry((i.base(), base, def, i.pred.as_deref()))
            .or_default()
            .push((off, i));
    }
    let mut quads = 0;
    let mut ev = Vec::new();
    for v in groups.values_mut() {
        v.sort_by_key(|x| x.0);
        v.dedup_by_key(|x| x.0);
        let mut j = 0;
        while j + 3 < v.len() {
            let o = v[j].0;
            if o % 16 == 0 && (1..4).all(|t| v[j + t].0 == o + 4 * t as i64) {
                quads += 1;
                ev.extend(v[j..j + 4].iter().map(|x| x.1));
                j += 4;
            } else {
                j += 1;
            }
        }
    }
    let wide = mem.iter().filter(|i| global_width(i) >= 64).count();
    let signal = if quads > 0 {
        Signal::Cost
    } else {
        Signal::Structure
    };
    let mut summary = format!(
        "{} global access(es): {}; {wide} 64-bit or wider",
        mem.len(),
        join_counts(&m, "")
    );
    if quads > 0 {
        summary.push_str(&format!(
            "; {quads} run(s) of 4 scalar 32-bit accesses at consecutive offsets could be one 128-bit access if 16-byte aligned"
        ));
    }
    if ev.is_empty() {
        ev = mem
            .iter()
            .copied()
            .filter(|i| global_width(i) >= 64)
            .collect();
    }
    Some(
        Hit::new(signal, summary)
            .metric("global_accesses", mem.len())
            .metric("wide_accesses", wide)
            .metric("vectorizable_quads", quads)
            .metrics(&m)
            .evidence(ev),
    )
}

// PATTERN-12
fn slowpath<'a>(f: &Func<'a>) -> Option<Hit<'a>> {
    let mut m = BTreeMap::new();
    let mut ev = Vec::new();
    for i in f.insts {
        if i.is("MUFU") {
            bump(
                &mut m,
                format!("mufu.{}", i.mods().collect::<Vec<_>>().join(".")),
            );
            ev.push(i);
        }
    }
    let mufu: usize = m.values().sum();
    let guards =
        f.all(|i| i.base() == "FSETP" && i.operands.iter().any(|o| o.starts_with("1.17549435")));
    let scale = f
        .all(|i| i.is("FMUL") && i.operands.iter().any(|o| o == "16777216"))
        .len();
    let int_div = f.all(|i| i.is("I2F") && i.has_mod("RP"));
    let fp64 = f.all(|i| {
        matches!(
            i.base(),
            "DADD" | "DMUL" | "DFMA" | "DSETP" | "DMNMX" | "DMMA"
        ) || (matches!(i.base(), "F2F" | "I2F" | "F2I") && i.has_mod("F64"))
    });
    let local_calls =
        f.all(|i| i.is("CALL") && i.target.is_some_and(|t| f.main_exit.is_some_and(|e| t > e)));
    let helper_calls = f.all(|i| {
        i.is("CALL")
            && i.target_name
                .as_deref()
                .is_some_and(|n| n.contains("__cuda_"))
    });
    if mufu == 0
        && guards.is_empty()
        && int_div.is_empty()
        && fp64.is_empty()
        && local_calls.is_empty()
        && helper_calls.is_empty()
    {
        return None;
    }
    let mut parts = Vec::new();
    if mufu > 0 {
        parts.push(format!("{mufu} MUFU ({})", join_counts(&m, "mufu.")));
    }
    if !guards.is_empty() {
        parts.push(format!(
            "{} FP32 subnormal guard(s) (FSETP.GEU vs FLT_MIN, {scale} x2^24 rescale)",
            guards.len()
        ));
    }
    if !int_div.is_empty() {
        parts.push(format!(
            "{} integer-division reciprocal skeleton(s) (I2F.RP+MUFU.RCP)",
            int_div.len()
        ));
    }
    if !local_calls.is_empty() {
        parts.push(format!(
            "{} CALL to local slowpath after the main EXIT",
            local_calls.len()
        ));
    }
    if !helper_calls.is_empty() {
        parts.push(format!(
            "{} CALL to a named __cuda_* helper",
            helper_calls.len()
        ));
    }
    if !fp64.is_empty() {
        parts.push(format!(
            "{} FP64 instruction(s) (low throughput on GeForce Blackwell)",
            fp64.len()
        ));
    }
    let cost = !(local_calls.is_empty()
        && helper_calls.is_empty()
        && fp64.is_empty()
        && int_div.is_empty());
    Some(
        Hit::new(
            if cost {
                Signal::Cost
            } else {
                Signal::Structure
            },
            parts.join("; "),
        )
        .metric("mufu", mufu)
        .metric("subnormal_guards", guards.len())
        .metric("rescale_2p24", scale)
        .metric("int_div_skeletons", int_div.len())
        .metric("local_slowpath_calls", local_calls.len())
        .metric("helper_calls", helper_calls.len())
        .metric("fp64", fp64.len())
        .metrics(&m)
        .evidence(local_calls)
        .evidence(helper_calls)
        .evidence(int_div)
        .evidence(fp64)
        .evidence(guards)
        .evidence(ev),
    )
}

// PATTERN-13
fn mma_segmentation<'a>(f: &Func<'a>) -> Option<Hit<'a>> {
    if !f.insts.iter().any(is_mma) {
        return None;
    }
    type Class = (&'static str, fn(&Inst) -> bool);
    let classes: [Class; 9] = [
        ("g2s_copy", |i| i.is("LDGSTS")),
        ("async_wait", |i| i.is("DEPBAR") || i.is("LDGDEPBAR")),
        ("cta_barrier", |i| i.is("BAR")),
        ("shared_matrix_load", |i| i.is("LDSM")),
        ("tensor_compute", is_mma),
        ("shared_epilogue", |i| i.is("STSM")),
        ("global_store", |i| i.is("STG")),
        ("reduction", |i| {
            matches!(i.base(), "REDG" | "RED" | "ATOMG")
        }),
        ("cold_path", |i| i.is("BPT")),
    ];
    let mut segs: Vec<(u32, u32, usize, &str, &Inst)> = Vec::new();
    for (name, pred) in classes {
        let hits = f.all(pred);
        if let (Some(a), Some(b)) = (hits.first(), hits.last()) {
            segs.push((a.offset, b.offset, hits.len(), name, a));
        }
    }
    segs.sort_by_key(|s| s.0);
    let mut h = Hit::new(
        Signal::Structure,
        segs.iter()
            .map(|(a, b, n, name, _)| format!("{name}[{a:#x}..{b:#x} x{n}]"))
            .collect::<Vec<_>>()
            .join(" -> "),
    );
    for (_, _, n, name, first) in &segs {
        h = h.metric(format!("segment.{name}"), *n).evidence([*first]);
    }
    Some(h)
}

// PATTERN-14
fn loops<'a>(f: &Func<'a>) -> Option<Hit<'a>> {
    let back = f.all(|i| {
        matches!(i.base(), "BRA" | "JMP")
            && i.target
                .is_some_and(|t| t < i.offset || (t == i.offset && !i.always()))
    });
    let self_traps = f
        .all(|i| i.is("BRA") && i.always() && i.target == Some(i.offset))
        .len();
    if back.is_empty() {
        return None;
    }
    let largest = back
        .iter()
        .filter_map(|b| b.target.map(|t| ((b.offset - t) / 16 + 1) as usize))
        .max()
        .unwrap_or(0);
    Some(
        Hit::new(
            Signal::Structure,
            format!(
                "{} loop back-edge(s), largest body {largest} instructions ({self_traps} terminal self-branch excluded)",
                back.len()
            ),
        )
        .metric("back_edges", back.len())
        .metric("largest_body_instructions", largest)
        .metric("terminal_self_branches", self_traps)
        .evidence(back),
    )
}

// PATTERN-16
fn bounds_exit<'a>(f: &Func<'a>) -> Option<Hit<'a>> {
    let mut exits = Vec::new();
    let mut guarded = 0;
    for (k, i) in f.insts.iter().enumerate() {
        if !i.is("EXIT") || i.always() {
            continue;
        }
        exits.push(i);
        let p = i.pred.as_deref().and_then(Reg::parse);
        if let Some(d) = p.and_then(|p| f.def_before(k, p))
            && (d.base().ends_with("SETP") || d.is("LOP3") || d.is("PLOP3"))
        {
            guarded += 1;
        }
    }
    let stores = f.all(|i| matches!(i.base(), "STG" | "STS" | "STSM") && !i.always());
    if exits.is_empty() && stores.is_empty() {
        return None;
    }
    Some(
        Hit::new(
            Signal::Structure,
            format!(
                "{} predicated EXIT(s) ({guarded} behind an xSETP/LOP3 predicate), {} predicated store(s) (masked tail)",
                exits.len(),
                stores.len()
            ),
        )
        .metric("predicated_exits", exits.len())
        .metric("compare_guarded_exits", guarded)
        .metric("predicated_stores", stores.len())
        .evidence(exits)
        .evidence(stores),
    )
}

// PATTERN-17
fn shared_staging<'a>(f: &Func<'a>) -> Option<Hit<'a>> {
    let real_lds = |i: &Inst| i.is("LDS") && i.pred.as_deref() != Some("!PT");
    let sts = f.all(|i| i.is("STS"));
    let lds = f.all(real_lds);
    if sts.is_empty() && lds.is_empty() {
        return None;
    }
    let bar = f.all(|i| i.is("BAR"));
    let cga = f.all(|i| i.is("S2UR") && i.operands.iter().any(|o| o == "SR_CgaCtaId"));
    let mut staged = 0;
    let mut state = 0u8;
    for i in f.insts {
        state = match (state, i) {
            (_, i) if i.is("STS") => 1,
            (1, i) if i.is("BAR") => 2,
            (2, i) if real_lds(i) => {
                staged += 1;
                0
            }
            (s, _) => s,
        };
    }
    Some(
        Hit::new(
            Signal::Structure,
            format!(
                "{} STS, {} LDS, {} BAR; {staged} STS->BAR->LDS staging sequence(s){}",
                sts.len(),
                lds.len(),
                bar.len(),
                if cga.is_empty() {
                    ""
                } else {
                    "; shared base from S2UR SR_CgaCtaId"
                }
            ),
        )
        .metric("sts", sts.len())
        .metric("lds", lds.len())
        .metric("bar", bar.len())
        .metric("staging_sequences", staged)
        .metric("cga_shared_base", cga.len())
        .evidence(cga)
        .evidence(sts)
        .evidence(bar)
        .evidence(lds),
    )
}

// PATTERN-18
fn scoreboards<'a>(f: &Func<'a>) -> Option<Hit<'a>> {
    if !f.insts.iter().any(|i| i.control.is_some()) {
        return None;
    }
    let mut pending: [Vec<&Inst>; 6] = Default::default();
    let mut producers = BTreeMap::new();
    let mut used = BTreeSet::new();
    let (mut waits, mut grouped, mut stall) = (0usize, 0usize, 0usize);
    let mut best: Option<(&Inst, Vec<&Inst>)> = None;
    for i in f.insts {
        let Some(c) = i.control else { continue };
        stall += usize::from(c.stall);
        for sb in 0..6u8 {
            if !c.waits_on(sb) {
                continue;
            }
            waits += 1;
            let group = std::mem::take(&mut pending[usize::from(sb)]);
            if group.len() >= 2 {
                grouped += 1;
                // Largest group; on a tie prefer memory loads over prologue S2R/LDC groups.
                let score = |g: &[&Inst]| {
                    let loads = g
                        .iter()
                        .filter(|p| {
                            matches!(p.base(), "LDG" | "LDS" | "LDL" | "LDSM" | "TEX" | "TLD")
                        })
                        .count();
                    (g.len(), loads)
                };
                if best.as_ref().is_none_or(|b| score(&group) > score(&b.1)) {
                    best = Some((i, group));
                }
            }
        }
        if let Some(sb) = c.write_sb.filter(|&s| s < 6) {
            pending[usize::from(sb)].push(i);
            used.insert(sb);
            bump(&mut producers, format!("producer.{}", i.base()));
        }
    }
    if waits == 0 && used.is_empty() {
        return None;
    }
    let max_group = best.as_ref().map_or(0, |b| b.1.len());
    let sbs: Vec<String> = used.iter().map(|s| format!("SB{s}")).collect();
    let mut summary = format!(
        "{waits} scoreboard wait(s) over {}; {grouped} retire >=2 producers at once",
        sbs.join("/")
    );
    if let Some((w, g)) = &best {
        let mut ops: Vec<&str> = g.iter().map(|i| i.base()).collect();
        ops.dedup();
        summary.push_str(&format!(
            " (largest {} x {} -> {} at {:#x})",
            g.len(),
            ops.join("+"),
            w.base(),
            w.offset
        ));
    }
    summary.push_str(&format!(
        "; variable-latency producers {}; {stall} fixed stall cycles",
        join_counts(&producers, "producer.")
    ));
    let mut h = Hit::new(Signal::Structure, summary)
        .metric("waits", waits)
        .metric("grouped_waits", grouped)
        .metric("max_group", max_group)
        .metric("scoreboards_used", used.len())
        .metric("stall_cycles", stall)
        .metrics(&producers);
    if let Some((w, g)) = best {
        h = h.evidence(g).evidence([w]);
    }
    Some(h)
}

// PATTERN-19
fn uniform<'a>(f: &Func<'a>) -> Option<Hit<'a>> {
    let is_uniform = |i: &Inst| {
        let b = i.base();
        (b.starts_with('U') && b.len() > 1)
            || matches!(b, "S2UR" | "CS2UR" | "LDCU" | "R2UR" | "REDUX" | "VOTEU")
    };
    let mut m = BTreeMap::new();
    for i in f.insts.iter().filter(|i| is_uniform(i)) {
        bump(&mut m, format!("op.{}", i.base()));
    }
    let n: usize = m.values().sum();
    if n == 0 {
        return None;
    }
    let r2ur = f.all(|i| i.is("R2UR"));
    let to_r = f.all(|i| {
        matches!(i.base(), "MOV" | "IMAD")
            && i.dest().is_some_and(|d| d.is_r())
            && i.regs_read(true).iter().any(Reg::is_ur)
            && !i.regs_read(true).iter().any(Reg::is_r)
    });
    let mixed = f
        .all(|i| {
            !is_uniform(i)
                && i.dest().is_some_and(|d| d.is_r())
                && !i.operands.iter().any(|o| o.contains('['))
                && i.regs_read(true).iter().any(Reg::is_ur)
                && i.regs_read(true).iter().any(Reg::is_r)
        })
        .len();
    let signal = if r2ur.is_empty() {
        Signal::Structure
    } else {
        Signal::Cost
    };
    Some(
        Hit::new(
            signal,
            format!(
                "{n} uniform-datapath instruction(s) ({}); {} R2UR (R->UR), {} R<-UR move(s), {mixed} mixed R/UR arithmetic",
                join_counts(&m, "op."),
                r2ur.len(),
                to_r.len()
            ),
        )
        .metric("uniform_instructions", n)
        .metric("r2ur", r2ur.len())
        .metric("ur_to_r", to_r.len())
        .metric("mixed_r_ur", mixed)
        .metrics(&m)
        .evidence(r2ur)
        .evidence(to_r),
    )
}

// PATTERN-20
fn addressing<'a>(f: &Func<'a>) -> Option<Hit<'a>> {
    let desc = f.all(|i| i.operands.iter().any(|o| o.contains("desc[")));
    let wide = f.all(|i| i.is("IMAD") && i.has_mod("WIDE"));
    if desc.is_empty() && wide.is_empty() {
        return None;
    }
    let mut m = BTreeMap::new();
    for w in &wide {
        if let Some(s) = w.op(2).filter(|o| o.starts_with("0x")) {
            bump(&mut m, format!("stride.{s}"));
        }
    }
    let sp = f.all(|i| i.is("LDC") && i.dest() == Some(Reg::R(1))).len();
    let params = f
        .all(|i| {
            matches!(i.base(), "LDC" | "LDCU") && i.op(1).is_some_and(|o| o.starts_with("c[0x0]"))
        })
        .len();
    Some(
        Hit::new(
            Signal::Structure,
            format!(
                "{} descriptor-addressed global op(s) (desc[UR][R.64]), {} IMAD.WIDE address(es){}, {params} c[0x0] argument load(s){}",
                desc.len(),
                wide.len(),
                if m.is_empty() {
                    String::new()
                } else {
                    format!(" (strides {})", join_counts(&m, "stride."))
                },
                if sp > 0 { ", stack pointer LDC R1" } else { "" }
            ),
        )
        .metric("descriptor_accesses", desc.len())
        .metric("imad_wide", wide.len())
        .metric("argument_loads", params)
        .metric("stack_pointer_loads", sp)
        .metrics(&m)
        .evidence(wide)
        .evidence(desc),
    )
}

// PATTERN-21
fn narrow_fragments<'a>(f: &Func<'a>) -> Option<Hit<'a>> {
    let narrow = |i: &Inst| {
        matches!(i.base(), "QMMA" | "OMMA")
            && (i.mods().any(|m| matches!(m, "E2M1" | "E3M2" | "E2M3")) || i.has_mod("SF"))
    };
    let hits: Vec<(usize, &Inst)> = f
        .insts
        .iter()
        .enumerate()
        .filter(|(_, i)| narrow(i))
        .collect();
    if hits.is_empty() {
        return None;
    }
    let (mut ldsm_fed, mut scaled, mut scale_loads) = (0, 0, 0);
    for &(k, i) in &hits {
        let fed = [1, 2].iter().any(|&o| {
            i.reg(o)
                .and_then(|r| f.def_before(k, r))
                .is_some_and(|d| d.is("LDSM"))
        });
        ldsm_fed += usize::from(fed);
        if i.has_mod("SF") {
            scaled += 1;
            let scale_ops: &[usize] = if i.has_mod("SP") { &[5] } else { &[4, 5] };
            for &o in scale_ops {
                if i.reg(o)
                    .filter(Reg::is_r)
                    .and_then(|r| f.def_before(k, r))
                    .is_some_and(|d| matches!(d.base(), "LDG" | "LDC" | "LDS"))
                {
                    scale_loads += 1;
                }
            }
        }
    }
    Some(
        Hit::new(
            Signal::Structure,
            format!(
                "{} FP4/FP6 or block-scaled MMA; {ldsm_fed} LDSM-fed, {} direct-register; {scaled} with .SF scale operands ({scale_loads} scale operand(s) straight from loads)",
                hits.len(),
                hits.len() - ldsm_fed
            ),
        )
        .metric("narrow_mma", hits.len())
        .metric("ldsm_fed", ldsm_fed)
        .metric("block_scaled", scaled)
        .metric("scale_from_loads", scale_loads)
        .evidence(hits.iter().map(|x| x.1)),
    )
}

// PATTERN-22
fn ffma_fusion<'a>(f: &Func<'a>) -> Option<Hit<'a>> {
    let ffma = f.all(|i| i.is("FFMA")).len();
    let fadd = f.all(|i| i.is("FADD")).len();
    let fmul = f.all(|i| i.is("FMUL")).len();
    if ffma + fmul == 0 && fadd < 2 {
        return None;
    }
    let mut unfused = Vec::new();
    let mut chain = 0;
    for (k, i) in f.insts.iter().enumerate() {
        let Some(d) = i.dest().filter(Reg::is_r) else {
            continue;
        };
        if !(i.is("FMUL") || i.is("FADD")) {
            continue;
        }
        let uses = f.uses_after(k, d);
        if let [only] = uses.as_slice() {
            let u = &f.insts[*only];
            if u.is("FADD") && u.pred == i.pred {
                if i.is("FMUL") {
                    unfused.push(i);
                    unfused.push(u);
                } else {
                    chain += 1;
                }
            }
        }
    }
    let ffma_imm = f
        .all(|i| i.is("FFMA") && i.operands.iter().skip(1).any(|o| is_literal(o)))
        .len();
    let pairs = unfused.len() / 2;
    if ffma == 0 && pairs == 0 && chain == 0 {
        return None;
    }
    let mut summary = format!(
        "{ffma} FFMA, {fadd} FADD, {fmul} FMUL; {chain} FADD->FADD chain link(s), {ffma_imm} FFMA with an inline immediate"
    );
    if pairs > 0 {
        summary.push_str(&format!(
            "; {pairs} single-use FMUL->FADD pair(s) not fused (separate rounding, e.g. SPIR-V NoContraction / precise)"
        ));
    }
    Some(
        Hit::new(
            if pairs > 0 {
                Signal::Cost
            } else {
                Signal::Structure
            },
            summary,
        )
        .metric("ffma", ffma)
        .metric("fadd", fadd)
        .metric("fmul", fmul)
        .metric("unfused_mul_add", pairs)
        .metric("fadd_chain_links", chain)
        .metric("ffma_immediates", ffma_imm)
        .evidence(unfused),
    )
}

// PATTERN-23
fn register_recycling<'a>(f: &Func<'a>) -> Option<Hit<'a>> {
    let mut defs: BTreeMap<u16, Vec<&Inst>> = BTreeMap::new();
    for i in f.insts {
        if let Some(Reg::R(n)) = i.dest() {
            defs.entry(n).or_default().push(i);
        }
    }
    let max = defs.keys().next_back().copied()?;
    let recycled = defs.values().filter(|v| v.len() >= 2).count();
    let (top, top_defs) = defs
        .iter()
        .max_by(|a, b| a.1.len().cmp(&b.1.len()).then(b.0.cmp(a.0)))
        .map(|(r, v)| (*r, v.clone()))?;
    Some(
        Hit::new(
            Signal::Structure,
            format!(
                "{} registers written (highest R{max}); {recycled} redefined, most R{top} x{}",
                defs.len(),
                top_defs.len()
            ),
        )
        .metric("registers_written", defs.len())
        .metric("highest_written", usize::from(max))
        .metric("recycled", recycled)
        .metric("most_redefined", top_defs.len())
        .evidence(top_defs),
    )
}

// PATTERN-24
fn constants<'a>(f: &Func<'a>) -> Option<Hit<'a>> {
    let mut values: BTreeMap<String, Vec<&Inst>> = BTreeMap::new();
    let (mut hfma2, mut mov, mut zero) = (0, 0, 0);
    let ret_regs: BTreeSet<Reg> = f
        .insts
        .iter()
        .filter(|i| i.is("RET"))
        .flat_map(|i| i.regs_read(false))
        .collect();
    for i in f.insts {
        if i.dest().is_some_and(|d| ret_regs.contains(&d)) && i.is("MOV") {
            continue;
        }
        let key = if i.is("HFMA2") && i.op(1) == Some("-RZ") && i.op(2) == Some("RZ") {
            let k = format!("{},{}", i.op(3).unwrap_or(""), i.op(4).unwrap_or(""));
            if k == "0,0" || k == "0,-0" {
                zero += 1;
                continue;
            }
            hfma2 += 1;
            k
        } else if i.dest().is_some_and(|d| d.is_r())
            && ((i.is("MOV") && i.op(1).is_some_and(is_literal))
                || (i.is("IMAD")
                    && i.has_mod("MOV")
                    && i.op(3).is_some_and(is_literal)
                    && i.op(1) == Some("RZ")))
        {
            let v = i.operands.last().cloned().unwrap_or_default();
            if imm(&v) == Some(0) {
                zero += 1;
                continue;
            }
            mov += 1;
            v
        } else {
            continue;
        };
        values.entry(key).or_default().push(i);
    }
    if hfma2 + mov == 0 {
        return None;
    }
    let remat: usize = values.values().map(|v| v.len() - 1).sum();
    let imm_ops = f
        .all(|i| {
            matches!(i.base(), "FFMA" | "FADD" | "FMUL" | "FSETP" | "FMNMX")
                && i.operands.iter().skip(1).any(|o| is_literal(o))
        })
        .len();
    let ev: Vec<&Inst> = values
        .values()
        .filter(|v| v.len() >= 2)
        .flatten()
        .copied()
        .chain(values.values().filter(|v| v.len() == 1).flatten().copied())
        .collect();
    Some(
        Hit::new(
            if remat > 0 { Signal::Cost } else { Signal::Structure },
            format!(
                "{} constant materialization(s) into registers ({hfma2} HFMA2 packed FP32, {mov} MOV), {} distinct, {remat} rematerialized; {imm_ops} FP op(s) use an inline immediate; {zero} zero init(s)",
                hfma2 + mov,
                values.len()
            ),
        )
        .metric("materializations", hfma2 + mov)
        .metric("hfma2_packed", hfma2)
        .metric("mov_immediate", mov)
        .metric("distinct", values.len())
        .metric("rematerialized", remat)
        .metric("inline_immediate_ops", imm_ops)
        .metric("zero_inits", zero)
        .evidence(ev),
    )
}

// PATTERN-25
fn warp_primitives<'a>(f: &Func<'a>) -> Option<Hit<'a>> {
    let hits = f.all(|i| matches!(i.base(), "SHFL" | "VOTE" | "VOTEU" | "MATCH" | "WARPSYNC"));
    if hits.is_empty() {
        return None;
    }
    let mut m = BTreeMap::new();
    for i in &hits {
        bump(&mut m, format!("op.{}", i.opcode));
    }
    Some(
        Hit::new(
            Signal::Structure,
            format!(
                "{} warp primitive(s): {}",
                hits.len(),
                join_counts(&m, "op.")
            ),
        )
        .metric("warp_primitives", hits.len())
        .metrics(&m)
        .evidence(hits),
    )
}

// PATTERN-26
fn calls<'a>(f: &Func<'a>) -> Option<Hit<'a>> {
    let calls: Vec<(usize, &Inst)> = f
        .insts
        .iter()
        .enumerate()
        .filter(|(_, i)| i.is("CALL"))
        .collect();
    let rets = f.all(|i| i.is("RET"));
    if calls.is_empty() && rets.is_empty() {
        return None;
    }
    let named = calls.iter().filter(|c| c.1.target_name.is_some()).count();
    let (mut ret_setup, mut guarded, mut spill_near) = (0, 0, 0);
    for &(k, c) in &calls {
        let before = &f.insts[k.saturating_sub(4)..k];
        if before.iter().any(|i| {
            i.is("MOV") && i.op(1).is_some_and(|o| o.starts_with("0x")) && i.dest().is_some()
        }) {
            ret_setup += 1;
        }
        if f.in_bssy(c.offset) {
            guarded += 1;
        }
        let near = &f.insts[k.saturating_sub(4)..(k + 5).min(f.insts.len())];
        if near.iter().any(|i| i.is("STL") || i.is("LDL")) {
            spill_near += 1;
        }
    }
    Some(
        Hit::new(
            if calls.is_empty() {
                Signal::Structure
            } else {
                Signal::Cost
            },
            format!(
                "{} CALL ({} local, {named} named helper), {} RET; {ret_setup} with return-address MOV, {guarded} inside BSSY (divergent), {spill_near} with STL/LDL around the call",
                calls.len(),
                calls.len() - named,
                rets.len()
            ),
        )
        .metric("calls", calls.len())
        .metric("named_calls", named)
        .metric("rets", rets.len())
        .metric("return_address_setups", ret_setup)
        .metric("divergent_calls", guarded)
        .metric("calls_with_local_traffic", spill_near)
        .evidence(calls.iter().map(|c| c.1))
        .evidence(rets),
    )
}

// PATTERN-27
fn constant_loads<'a>(f: &Func<'a>) -> Option<Hit<'a>> {
    let loads: Vec<(usize, &Inst)> = f
        .insts
        .iter()
        .enumerate()
        .filter(|(_, i)| i.is("LDG") && i.has_mod("CONSTANT"))
        .collect();
    if loads.is_empty() {
        return None;
    }
    let ldc = f.all(|i| matches!(i.base(), "LDC" | "LDCU")).len();
    let to_mma = loads
        .iter()
        .filter(|(k, i)| {
            i.reg(0)
                .is_some_and(|d| f.uses_after(*k, d).iter().any(|&j| is_mma(&f.insts[j])))
        })
        .count();
    Some(
        Hit::new(
            Signal::Structure,
            format!(
                "{} LDG.E.CONSTANT read-only global load(s) ({to_mma} feed MMA operands); {ldc} LDC/LDCU constant-bank load(s) for contrast",
                loads.len()
            ),
        )
        .metric("ldg_constant", loads.len())
        .metric("feed_mma", to_mma)
        .metric("ldc", ldc)
        .evidence(loads.iter().map(|x| x.1)),
    )
}

// PATTERN-28
fn global_reduction<'a>(f: &Func<'a>) -> Option<Hit<'a>> {
    let hits = f.all(|i| matches!(i.base(), "REDG" | "RED" | "ATOMG" | "ATOM"));
    if hits.is_empty() {
        return None;
    }
    let mut m = BTreeMap::new();
    for i in &hits {
        bump(&mut m, format!("op.{}", i.opcode));
    }
    let shared = f.all(|i| i.is("ATOMS")).len();
    Some(
        Hit::new(
            Signal::Structure,
            format!(
                "{} global reduction/atomic(s): {}; {shared} shared-memory ATOMS",
                hits.len(),
                join_counts(&m, "op.")
            ),
        )
        .metric("global_reductions", hits.len())
        .metric("shared_atomics", shared)
        .metrics(&m)
        .evidence(hits),
    )
}

// PATTERN-29
fn cold_trap<'a>(f: &Func<'a>) -> Option<Hit<'a>> {
    let traps = f.all(|i| i.is("BPT"));
    if traps.is_empty() {
        return None;
    }
    let in_bssy = traps.iter().filter(|t| f.in_bssy(t.offset)).count();
    // A predicated forward branch skips over the trap, or lands just before it.
    let guarded = traps
        .iter()
        .filter(|t| {
            f.insts.iter().any(|b| {
                b.is("BRA")
                    && !b.always()
                    && b.offset < t.offset
                    && b.target
                        .is_some_and(|x| x > t.offset || (x > b.offset && t.offset - x <= 0x20))
            })
        })
        .count();
    Some(
        Hit::new(
            Signal::Structure,
            format!(
                "{} BPT.TRAP cold path(s): {guarded} guarded by a predicated forward branch, {in_bssy} inside BSSY/BSYNC",
                traps.len()
            ),
        )
        .metric("traps", traps.len())
        .metric("branch_guarded", guarded)
        .metric("in_reconvergence_region", in_bssy)
        .evidence(traps),
    )
}

type Detector = for<'a> fn(&Func<'a>) -> Option<Hit<'a>>;

const DETECTORS: [(u8, Detector); 28] = [
    (1, warp_reduction),
    (2, |f| mma_family(f, "HMMA", 2)),
    (3, |f| mma_family(f, "QMMA", 3)),
    (4, |f| mma_family(f, "OMMA", 4)),
    (5, ldsm),
    (6, async_pipeline),
    (7, stsm),
    (8, divergence),
    (9, register_spill),
    (10, sparse_mma),
    (11, vectorized_global),
    (12, slowpath),
    (13, mma_segmentation),
    (14, loops),
    (16, bounds_exit),
    (17, shared_staging),
    (18, scoreboards),
    (19, uniform),
    (20, addressing),
    (21, narrow_fragments),
    (22, ffma_fusion),
    (23, register_recycling),
    (24, constants),
    (25, warp_primitives),
    (26, calls),
    (27, constant_loads),
    (28, global_reduction),
    (29, cold_trap),
];

fn wanted(id: u8, opts: &AuditOptions) -> bool {
    opts.only.is_empty() || opts.only.contains(&id)
}

pub fn run_function(f: &SassFunction, opts: &AuditOptions) -> Vec<Finding> {
    let fx = Func::new(f);
    DETECTORS
        .iter()
        .filter(|(id, _)| wanted(*id, opts))
        .filter_map(|(id, d)| d(&fx).map(|h| to_finding(*id, h, opts)))
        .filter(|f| !opts.cost_only || f.signal == Signal::Cost)
        .collect()
}

/// `_Z4tmplILi8ELi2EEvPf` → ("tmpl", true); `tmpl<8, 2>(float*)` → ("tmpl", true);
/// `fma3` → ("fma3", false).
fn template_base(name: &str) -> (String, bool) {
    if let Some(rest) = name.strip_prefix("_Z") {
        let rest = rest.strip_prefix('N').unwrap_or(rest);
        let mut parts = Vec::new();
        let mut s = rest;
        loop {
            let digits: String = s.chars().take_while(char::is_ascii_digit).collect();
            let Ok(n) = digits.parse::<usize>() else {
                break;
            };
            let body = &s[digits.len()..];
            if body.len() < n {
                break;
            }
            parts.push(&body[..n]);
            s = &body[n..];
        }
        if !parts.is_empty() {
            return (parts.join("::"), s.starts_with('I'));
        }
    }
    match name.split_once('<') {
        Some((b, _)) => (b.to_string(), true),
        None => (name.split('(').next().unwrap_or(name).to_string(), false),
    }
}

/// PATTERN-15 across the listing.
pub fn run_listing(listing: &SassListing, opts: &AuditOptions) -> Vec<Finding> {
    if !wanted(15, opts) || opts.cost_only || listing.functions.len() < 2 {
        return Vec::new();
    }
    let mut groups: BTreeMap<String, Vec<&SassFunction>> = BTreeMap::new();
    for f in &listing.functions {
        let (base, tmpl) = template_base(&f.name);
        if tmpl {
            groups.entry(base).or_default().push(f);
        }
    }
    let multi: Vec<(&String, &Vec<&SassFunction>)> =
        groups.iter().filter(|(_, v)| v.len() >= 2).collect();
    let mut summary = format!("{} SASS functions in one listing", listing.functions.len());
    for (base, v) in &multi {
        let sizes: Vec<String> = v.iter().map(|f| f.instructions.len().to_string()).collect();
        summary.push_str(&format!(
            "; template {base} has {} instantiations ({} instructions)",
            v.len(),
            sizes.join(" / ")
        ));
    }
    let info = PATTERNS[14];
    let evidence: Vec<Evidence> = multi
        .iter()
        .flat_map(|(_, v)| v.iter())
        .map(|f| Evidence {
            offset: 0,
            text: f.name.clone(),
        })
        .collect();
    let mut metrics = BTreeMap::new();
    metrics.insert("functions".into(), listing.functions.len() as u64);
    metrics.insert("template_groups".into(), multi.len() as u64);
    metrics.insert(
        "template_instantiations".into(),
        multi.iter().map(|(_, v)| v.len() as u64).sum(),
    );
    vec![Finding {
        pattern: 15,
        slug: info.slug,
        name: info.name,
        category: info.category,
        signal: Signal::Structure,
        summary,
        metrics,
        evidence_total: evidence.len(),
        evidence: evidence.into_iter().take(opts.evidence).collect(),
    }]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_ids_are_ordered_and_all_detected() {
        for (k, p) in PATTERNS.iter().enumerate() {
            assert_eq!(usize::from(p.id), k + 1);
        }
        let mut ids: Vec<u8> = DETECTORS.iter().map(|d| d.0).collect();
        ids.push(15);
        ids.sort_unstable();
        assert_eq!(ids, (1..=29).collect::<Vec<u8>>());
    }

    #[test]
    fn template_names() {
        assert_eq!(template_base("_Z4tmplILi8ELi2EEvPf"), ("tmpl".into(), true));
        assert_eq!(template_base("_Z6helperff"), ("helper".into(), false));
        assert_eq!(
            template_base("_ZN2ns4kernIiEEvPT_"),
            ("ns::kern".into(), true)
        );
        assert_eq!(template_base("kern<64>(float*)"), ("kern".into(), true));
        assert_eq!(template_base("fma3"), ("fma3".into(), false));
    }

    #[test]
    fn frame_and_addresses() {
        let l = super::super::parse_sass(
            "/*0000*/ IADD3 R1, PT, PT, R1, -0x40, RZ ;\n/*0010*/ VIADD R1, R1, 0xffffff00 ;\n/*0020*/ IADD R1, R1, -0x128 ;\n",
        );
        let b: Vec<Option<u64>> = l.functions[0]
            .instructions
            .iter()
            .map(frame_bytes)
            .collect();
        assert_eq!(b, vec![Some(0x40), Some(0x100), Some(0x128)]);
        assert_eq!(
            address("desc[UR4][R6.64+0xc]"),
            Some((Reg::R(6), 0xc, false))
        );
        assert_eq!(address("[R37+UR7]"), Some((Reg::R(37), 0, true)));
        assert_eq!(address("[R1+0x10]"), Some((Reg::R(1), 0x10, false)));
    }
}
