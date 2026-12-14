//! Interprocedural value tracing over the lifted IR (`occam bin trace`, `occam bin icall`).
//!
//! Backward, a value is followed to every place it can come from: constants, values read from
//! the image, stores (also through struct copies, field by field and lane by lane), phis and
//! selects (each with the branch condition under which it wins), values returned by callees,
//! parameters (into every direct caller), fields of objects the function was given (into the
//! callers' memory before the call), callee writes to the object, writable globals (into every
//! writer) and indirect calls whose targets the index and the trace can name. Forward, a value
//! is followed to where it is stored, read back, passed, returned, compared and called.
//!
//! Every place the trace cannot continue is a `lost` node; every assumption it makes (for
//! example that stores through unrelated pointers do not alias) is listed. A trace with no
//! lost nodes and no truncation is `complete` under those assumptions.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use anyhow::{Result, bail};
use occam_bin::BinDb;
use serde::Serialize;

use crate::ir::{Builder, IrFunction, IrOptions, Term, Ty};

pub const SCHEMA: &str = "occam.bin.trace";
pub const SCHEMA_VERSION: u32 = 1;
pub const ICALL_SCHEMA: &str = "occam.bin.icall";
pub const ICALL_SCHEMA_VERSION: u32 = 1;

const PARAMS: [&str; 8] = ["RCX", "RDX", "R8", "R9", "ZMM0", "ZMM1", "ZMM2", "ZMM3"];

#[derive(Clone, Debug)]
pub struct TraceOptions {
    /// Function boundaries a path may cross (into callees, out to callers).
    pub depth: u32,
    /// Stop adding nodes past this many (the report is then `truncated`).
    pub max_nodes: usize,
    /// Callers, writers or candidate targets followed per step.
    pub max_callers: usize,
    /// Lift budget per function.
    pub max_insns: usize,
}

impl Default for TraceOptions {
    fn default() -> Self {
        Self {
            depth: 3,
            max_nodes: 400,
            max_callers: 12,
            max_insns: 50_000,
        }
    }
}

/// Where a trace starts.
#[derive(Clone, Debug)]
pub enum Start {
    /// The value the instruction at this RVA loads (its first load) or, for a store, stores.
    Site(u32),
    /// A register (`RCX`, `EAX`, `XMM1`, ...) just before the instruction at this RVA.
    Reg(u32, String),
    /// The return value of the function at this RVA (`XMM0` when `true`, else `RAX`).
    Ret(u32, bool),
    /// Forward only: the global variable `[rva, rva + bytes)`.
    Global(u32, u32),
}

#[derive(Clone, Debug, Serialize)]
pub struct Node {
    pub id: u32,
    /// See `docs/json-schemas.md` (`occam.bin.trace`).
    pub kind: &'static str,
    pub text: String,
    /// When this node, rather than its siblings, supplies the parent's value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub func: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub func_rva: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub va: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub insn: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<Node>,
}

/// A leaf of the tree with the conditions on its path from the root.
#[derive(Clone, Debug, Serialize)]
pub struct Leaf {
    pub node: u32,
    pub kind: &'static str,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub func: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub va: Option<u64>,
    pub conditions: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TraceReport {
    /// `backward` or `forward`.
    pub direction: &'static str,
    pub start: String,
    pub start_rva: u32,
    pub depth: u32,
    pub root: Node,
    /// Backward: where the value can come from. Forward: where it ends up.
    pub leaves: Vec<Leaf>,
    /// Where the trace stopped without an answer.
    pub lost: Vec<Leaf>,
    pub assumptions: Vec<String>,
    /// Functions lifted.
    pub functions: Vec<String>,
    /// The node budget ran out.
    pub truncated: bool,
    /// No lost nodes and no truncation.
    pub complete: bool,
}

/// What an indirect call can reach.
#[derive(Clone, Debug, Serialize)]
pub struct IcallTarget {
    pub func_rva: u32,
    pub func: String,
    /// The vtables (`rtti` or `stripped`) that hold it in the called slot, with their installs
    /// (cut at `--vtables`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub vtables: Vec<IcallVtable>,
    /// Vtables holding it in the called slot, since `vtables` may be cut.
    pub total_vtables: usize,
    /// Branch conditions under which a traced vtable or pointer reaches the call.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub conditions: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct IcallVtable {
    pub rva: u32,
    pub name: String,
    pub source: String,
    /// Constructors and destructors that store this vtable into an object (cut at
    /// `--installs`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub installed_by: Vec<occam_bin::VtableInstall>,
    /// Stores of this vtable, since `installed_by` may be cut.
    pub total_installs: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct IcallEvidence {
    pub rva: u32,
    pub va: u64,
    pub func: String,
    pub func_rva: u32,
    pub insn: String,
    /// `vtable` (`[[obj+o]+slot*8]`), `pointer` (a code pointer from memory or a register) or
    /// `import`.
    pub shape: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slot: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slot_offset: Option<u64>,
    /// The object whose vtable is read (`vtable`), as an expression.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object: Option<String>,
    /// - `certain`: one target, proven by the trace.
    /// - `traced`: several targets, each proven on some path (see `conditions`).
    /// - `partial`: some paths proven, others lost (targets may be missing).
    /// - `family`: the object is `this` of the calling method; targets are the slot in every
    ///   vtable that holds that method (an inference, not a proof).
    /// - `any`: the slot in every indexed vtable.
    /// - `unknown`: nothing names a target.
    pub certainty: &'static str,
    pub targets: Vec<IcallTarget>,
    /// Number of distinct targets (`targets` may be cut at `--limit`).
    pub total_targets: usize,
    /// Why `certainty` is what it is.
    pub reason: String,
    /// The trace of the vtable pointer (or code pointer).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace: Option<Node>,
}

// ---------------------------------------------------------------------------------------------
// Lifted functions

#[derive(Clone, Debug)]
enum Def {
    Input(String),
    Const(Option<u128>),
    Phi(usize, usize),
    Op(usize, usize),
}

struct Lifted {
    rva: u32,
    name: String,
    f: IrFunction,
    defs: HashMap<u32, Def>,
    tys: HashMap<u32, Ty>,
    insn: BTreeMap<u64, String>,
    /// Block id -> index in `f.blocks`.
    bidx: HashMap<u32, usize>,
    inputs: HashMap<String, u32>,
}

impl Lifted {
    fn new(rva: u32, f: IrFunction) -> Self {
        let mut defs = HashMap::new();
        let mut tys = HashMap::new();
        let mut inputs = HashMap::new();
        for i in &f.inputs {
            defs.insert(i.id, Def::Input(i.loc.clone()));
            tys.insert(i.id, i.ty);
            inputs.insert(i.loc.clone(), i.id);
        }
        for c in &f.consts {
            let v = u128::from_str_radix(c.value.trim_start_matches("0x"), 16).ok();
            defs.insert(c.id, Def::Const(v));
            tys.insert(c.id, c.ty);
        }
        let mut insn = BTreeMap::new();
        let mut bidx = HashMap::new();
        for (bi, b) in f.blocks.iter().enumerate() {
            bidx.insert(b.id, bi);
            for i in &b.instructions {
                insn.insert(i.va, i.text.clone());
            }
            for (k, p) in b.phis.iter().enumerate() {
                defs.insert(p.id, Def::Phi(bi, k));
                tys.insert(p.id, p.ty);
            }
            for (k, o) in b.ops.iter().enumerate() {
                defs.insert(o.id, Def::Op(bi, k));
                tys.insert(o.id, o.ty);
            }
        }
        Self {
            rva,
            name: f.function.name.clone(),
            f,
            defs,
            tys,
            insn,
            bidx,
            inputs,
        }
    }

    fn op(&self, v: u32) -> Option<&crate::ir::Op> {
        match self.defs.get(&v)? {
            Def::Op(b, k) => Some(&self.f.blocks[*b].ops[*k]),
            _ => None,
        }
    }

    fn konst(&self, v: u32) -> Option<u64> {
        match self.defs.get(&v)? {
            Def::Const(Some(c)) => Some(*c as u64),
            _ => None,
        }
    }

    fn width(&self, v: u32) -> u32 {
        match self.tys.get(&v) {
            Some(Ty::Bv(w)) => *w,
            Some(Ty::F16) => 16,
            Some(Ty::F32) => 32,
            Some(Ty::F64) => 64,
            _ => 64,
        }
    }

    fn insn_at(&self, va: u64) -> Option<String> {
        self.insn.get(&va).cloned()
    }

    fn block(&self, id: u32) -> Option<&crate::ir::Block> {
        self.bidx.get(&id).map(|&i| &self.f.blocks[i])
    }
}

// ---------------------------------------------------------------------------------------------
// Memory locations

/// A pointer's identity: the image (absolute addresses), a register at function entry, or the
/// pointer read from a location (`Load`). Two equal keys point at the same object.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Key {
    Abs,
    Input(String),
    Load(Box<Key>, i64, u32),
    /// Any other SSA value of the function being walked.
    Val(u32),
}

impl Key {
    fn abs_rooted(&self) -> bool {
        match self {
            Key::Abs => true,
            Key::Load(k, _, _) => k.abs_rooted(),
            _ => false,
        }
    }
    fn stack(&self) -> bool {
        matches!(self, Key::Input(l) if l == "RSP")
    }
    /// The entry register this key hangs off, if any.
    fn input(&self) -> Option<&str> {
        match self {
            Key::Input(l) => Some(l),
            Key::Load(k, _, _) => k.input(),
            _ => None,
        }
    }
    fn has_val(&self) -> bool {
        match self {
            Key::Val(_) => true,
            Key::Load(k, _, _) => k.has_val(),
            _ => false,
        }
    }
    /// Replace the entry register `reg` by `(to, off)`.
    fn subst(&self, reg: &str, to: &Key, off: i64) -> Option<(Key, i64)> {
        self.replace(&Key::Input(reg.into()), to, off)
    }
    /// Replace the innermost key `from` by `(to, off)`.
    fn replace(&self, from: &Key, to: &Key, off: i64) -> Option<(Key, i64)> {
        match self {
            k if k == from => Some((to.clone(), off)),
            Key::Load(k, o, n) => {
                let (k2, base) = k.replace(from, to, off)?;
                Some((Key::Load(Box::new(k2), o + base, *n), 0))
            }
            _ => None,
        }
    }
    /// The innermost key.
    fn root(&self) -> &Key {
        match self {
            Key::Load(k, _, _) => k.root(),
            k => k,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Loc {
    key: Key,
    off: i64,
    bytes: u32,
}

enum Rel {
    Covers,
    Disjoint,
    Partial,
    /// Same object, offset unknown.
    Maybe,
    /// Pointers with unrelated roots.
    Unrelated,
}

// ---------------------------------------------------------------------------------------------
// The tracer

/// Trace `start` backward through the binary indexed in `db`.
pub fn trace_backward<'a>(
    builder: &mut Builder<'a>,
    db: &'a BinDb,
    start: &Start,
    opts: &TraceOptions,
) -> Result<TraceReport> {
    let mut t = Tracer::new(builder, db, opts.clone());
    let (fx, root, text, rva) = t.start_backward(start)?;
    let _ = fx;
    Ok(t.report("backward", text, rva, root))
}

/// Trace `start` forward.
pub fn trace_forward<'a>(
    builder: &mut Builder<'a>,
    db: &'a BinDb,
    start: &Start,
    opts: &TraceOptions,
) -> Result<TraceReport> {
    let mut t = Tracer::new(builder, db, opts.clone());
    let (root, text, rva) = t.start_forward(start)?;
    Ok(t.report("forward", text, rva, root))
}

/// How much of the evidence `icall_evidence` lists.
#[derive(Clone, Copy, Debug)]
pub struct IcallLimits {
    pub targets: usize,
    /// Vtables per target.
    pub vtables: usize,
    /// Installs (constructors, destructors) per vtable.
    pub installs: usize,
}

impl Default for IcallLimits {
    fn default() -> Self {
        Self {
            targets: 32,
            vtables: 2,
            installs: 1,
        }
    }
}

/// Evidence for the indirect call or jump at `rva`.
pub fn icall_evidence<'a>(
    builder: &mut Builder<'a>,
    db: &'a BinDb,
    rva: u32,
    opts: &TraceOptions,
    limits: IcallLimits,
) -> Result<IcallEvidence> {
    let mut t = Tracer::new(builder, db, opts.clone());
    let f = db
        .function_containing(rva)
        .ok_or_else(|| anyhow::anyhow!("0x{:x} is not in a known function", db.va(rva)))?;
    let fx = t.lift(f.rva).map_err(|e| anyhow::anyhow!(e))?;
    let va = db.va(rva);
    let site = t
        .indirect_site(&fx, va)
        .ok_or_else(|| anyhow::anyhow!("no indirect call or jump at 0x{va:x}"))?;
    let mut ev = t.evidence(&fx, &site, opts.depth.min(2));
    ev.total_targets = ev.targets.len();
    ev.targets.truncate(limits.targets);
    for t in &mut ev.targets {
        t.total_vtables = t.vtables.len();
        t.vtables.truncate(limits.vtables);
        for v in &mut t.vtables {
            let all = db.vtable_installs(v.rva).unwrap_or_default();
            v.total_installs = all.len();
            v.installed_by = all.into_iter().take(limits.installs).collect();
        }
    }
    Ok(ev)
}

/// An indirect transfer in a lifted function: its target value and the call op, if a call.
struct Site {
    va: u64,
    target: u32,
    call: Option<u32>,
}

/// Where a function the trace descended into returns to: the call (or tail jump) at `va` in
/// `caller`, or, after a tail call, wherever `Callers`' function returns to.
#[derive(Clone)]
enum Ctx {
    Call(Rc<Lifted>, u64, bool),
    Callers(Rc<Lifted>),
}

/// A memo key's function part: the calling context's hash and the function.
type Cx = (u64, u32);

/// A memory walk's memo key: the context, the phi or call op, the location, and whether the
/// walk is a callee summary.
type MemKey = (Cx, u32, Loc, bool);

/// One step to a caller: from the caller's lifted function, its register map, the call site
/// and the depth, the node the step adds.
type CallerStep<'s, 't, 'a> =
    dyn FnMut(&mut Tracer<'t, 'a>, &Rc<Lifted>, &HashMap<String, u32>, u64, u32) -> Node + 's;

struct Tracer<'t, 'a> {
    db: &'a BinDb,
    builder: &'t mut Builder<'a>,
    opts: TraceOptions,
    cache: HashMap<u32, std::result::Result<Rc<Lifted>, String>>,
    order: Vec<u32>,
    next: u32,
    truncated: bool,
    memo: HashMap<(Cx, u32, u32, u32), u32>,
    /// Memory phis walked: node id, whether some path reached "not written" (summaries), and
    /// whether every path did (the node collapsed to "not written").
    memo_phi: HashMap<MemKey, (u32, bool, bool)>,
    /// A callee summary reached the callee's entry without a write.
    unchanged_hit: bool,
    /// Calls already judged for a location: the nodes they added and where the walk went on.
    memo_call: HashMap<MemKey, (Vec<u32>, Option<u32>)>,
    /// Locations already followed out of a function's entry.
    memo_entry: HashMap<(Cx, Loc), u32>,
    active: HashSet<(Cx, u32)>,
    /// Memory phis being walked, per location and mode.
    active_mem: HashSet<(Cx, u32, Loc, bool)>,
    /// The calls the trace descended through, innermost last, each with the hash of the stack
    /// up to it: a parameter of a function entered through a call comes from that call only.
    ctx: Vec<(Ctx, u64)>,
    /// Evidence side traces in progress (they do not search virtual callers themselves).
    in_evidence: u32,
    /// Evidence already computed, per calling context, call site and depth.
    evidence_memo: HashMap<(u64, u64, u32), IcallEvidence>,
    ret_keys: HashMap<u32, Option<(Key, i64)>>,
    /// Struct accesses through a parameter register of a function (`None`: not complete).
    accesses: HashMap<(u32, &'static str), Option<Rc<occam_bin::StructAccess>>>,
    assumptions: BTreeSet<String>,
}

/// Whether `a` and `b` are the same value: equal, or the same bits extracted from one value.
fn same_value(fx: &Lifted, a: u32, b: u32) -> bool {
    if a == b {
        return true;
    }
    match (fx.op(a), fx.op(b)) {
        (Some(x), Some(y)) if x.op == "extract" && y.op == "extract" => {
            x.lo == y.lo && x.ty == y.ty && same_value(fx, x.args[0], y.args[0])
        }
        _ => false,
    }
}

/// `+0x10` or `-0x28`.
fn signed_hex(v: i64) -> String {
    if v < 0 {
        format!("-0x{:x}", v.unsigned_abs())
    } else {
        format!("+0x{v:x}")
    }
}

fn hex(v: i64) -> String {
    if v < 0 {
        format!("-0x{:x}", v.unsigned_abs())
    } else {
        format!("0x{v:x}")
    }
}

/// `memcpy`-style callee names (the copy redirects the trace to the source).
fn is_copy(name: &str) -> bool {
    let n = name.trim_start_matches("j_").trim_start_matches('_');
    matches!(n, "memcpy" | "memmove" | "memcpy_s" | "memmove_s")
}

impl<'t, 'a> Tracer<'t, 'a> {
    fn new(builder: &'t mut Builder<'a>, db: &'a BinDb, opts: TraceOptions) -> Self {
        Self {
            db,
            builder,
            opts,
            cache: HashMap::new(),
            order: Vec::new(),
            next: 0,
            truncated: false,
            memo: HashMap::new(),
            memo_phi: HashMap::new(),
            unchanged_hit: false,
            memo_call: HashMap::new(),
            memo_entry: HashMap::new(),
            active: HashSet::new(),
            active_mem: HashSet::new(),
            ctx: Vec::new(),
            in_evidence: 0,
            evidence_memo: HashMap::new(),
            ret_keys: HashMap::new(),
            accesses: HashMap::new(),
            assumptions: BTreeSet::new(),
        }
    }

    fn lift(&mut self, rva: u32) -> std::result::Result<Rc<Lifted>, String> {
        let rva = self.db.thunk_final(rva);
        if let Some(r) = self.cache.get(&rva) {
            return r.clone();
        }
        let opts = IrOptions {
            max_insns: self.opts.max_insns,
            keep_dead: true,
            inline_depth: 0,
            unroll_loops: 0,
        };
        let r = self
            .builder
            .build_indexed(self.db, rva, &opts)
            .map(|f| Rc::new(Lifted::new(rva, f)))
            .map_err(|e| format!("{e:#}"));
        if r.is_ok() {
            self.order.push(rva);
        }
        self.cache.insert(rva, r.clone());
        r
    }

    /// `fx` in the current calling context, for memo keys.
    fn cx(&self, fx: &Lifted) -> Cx {
        (self.ctx.last().map_or(0, |c| c.1), fx.rva)
    }

    fn push_ctx(&mut self, c: Ctx) {
        let prev = self.ctx.last().map_or(0, |c| c.1);
        let part = match &c {
            Ctx::Call(f, va, jmp) => ((f.rva as u64) << 1 | *jmp as u64) ^ va.rotate_left(29),
            Ctx::Callers(f) => (f.rva as u64) | 1 << 63,
        };
        let h = (prev ^ part)
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .rotate_left(31)
            .wrapping_add(1);
        self.ctx.push((c, h));
    }

    /// Run `f` with `c` pushed as the innermost calling context.
    fn within<R>(&mut self, c: Ctx, f: impl FnOnce(&mut Self) -> R) -> R {
        self.push_ctx(c);
        let r = f(self);
        self.ctx.pop();
        r
    }

    fn over(&mut self) -> bool {
        if self.next as usize >= self.opts.max_nodes {
            self.truncated = true;
            true
        } else {
            false
        }
    }

    fn node(
        &mut self,
        kind: &'static str,
        text: String,
        fx: Option<&Lifted>,
        va: Option<u64>,
    ) -> Node {
        self.next += 1;
        Node {
            id: self.next,
            kind,
            text,
            condition: None,
            func: fx.map(|f| f.name.clone()),
            func_rva: fx.map(|f| f.rva),
            va,
            insn: va.and_then(|v| fx.and_then(|f| f.insn_at(v))),
            notes: Vec::new(),
            children: Vec::new(),
        }
    }

    fn lost(&mut self, fx: Option<&Lifted>, va: Option<u64>, why: impl Into<String>) -> Node {
        self.node("lost", why.into(), fx, va)
    }

    fn budget(&mut self, fx: &Lifted) -> Node {
        self.next += 1;
        Node {
            id: self.next,
            kind: "lost",
            text: "node budget exhausted (raise --max-nodes)".into(),
            condition: None,
            func: Some(fx.name.clone()),
            func_rva: Some(fx.rva),
            va: None,
            insn: None,
            notes: Vec::new(),
            children: Vec::new(),
        }
    }

    fn seen(&mut self, id: u32) -> Node {
        self.next += 1;
        Node {
            id: self.next,
            kind: "seen",
            text: format!("same as #{id}"),
            condition: None,
            func: None,
            func_rva: None,
            va: None,
            insn: None,
            notes: Vec::new(),
            children: Vec::new(),
        }
    }

    fn report(&mut self, dir: &'static str, start: String, rva: u32, root: Node) -> TraceReport {
        let mut leaves = Vec::new();
        let mut lost = Vec::new();
        fn walk(n: &Node, conds: &mut Vec<String>, leaves: &mut Vec<Leaf>, lost: &mut Vec<Leaf>) {
            let pushed = n
                .condition
                .as_ref()
                .map(|c| conds.push(c.clone()))
                .is_some();
            if n.children.is_empty() {
                let l = Leaf {
                    node: n.id,
                    kind: n.kind,
                    text: n.text.clone(),
                    func: n.func.clone(),
                    va: n.va,
                    conditions: conds.clone(),
                };
                match n.kind {
                    "lost" => lost.push(l),
                    "seen" | "loop" => {}
                    _ => leaves.push(l),
                }
            } else if n.kind == "lost" {
                lost.push(Leaf {
                    node: n.id,
                    kind: n.kind,
                    text: n.text.clone(),
                    func: n.func.clone(),
                    va: n.va,
                    conditions: conds.clone(),
                });
            }
            for c in &n.children {
                walk(c, conds, leaves, lost);
            }
            if pushed {
                conds.pop();
            }
        }
        walk(&root, &mut Vec::new(), &mut leaves, &mut lost);
        let complete = lost.is_empty() && !self.truncated;
        TraceReport {
            direction: dir,
            start,
            start_rva: rva,
            depth: self.opts.depth,
            root,
            leaves,
            lost,
            assumptions: self.assumptions.iter().cloned().collect(),
            functions: self
                .order
                .iter()
                .map(|&r| format!("{} @0x{:x}", self.db.func_label(r), self.db.va(r)))
                .collect(),
            truncated: self.truncated,
            complete,
        }
    }

    // -----------------------------------------------------------------------------------------
    // Starting points

    fn start_backward(&mut self, start: &Start) -> Result<(Rc<Lifted>, Node, String, u32)> {
        let depth = self.opts.depth;
        match start {
            Start::Site(rva) => {
                let fx = self.containing(*rva)?;
                let va = self.db.va(*rva);
                let ops: Vec<&crate::ir::Op> =
                    fx.f.blocks
                        .iter()
                        .flat_map(|b| b.ops.iter())
                        .filter(|o| o.va == va && matches!(o.op, "load" | "store"))
                        .collect();
                let Some(o) = ops.first() else {
                    bail!(
                        "the instruction at 0x{va:x} neither loads nor stores (lifted in {}); use --reg",
                        fx.name
                    );
                };
                let (id, text) = if o.op == "load" {
                    (o.id, format!("value loaded at 0x{va:x}"))
                } else {
                    (o.args[2], format!("value stored at 0x{va:x}"))
                };
                let w = fx.width(id);
                let root = self.val(&fx, id, 0, w, depth);
                Ok((fx, root, text, *rva))
            }
            Start::Reg(rva, reg) => {
                let fx = self.containing(*rva)?;
                let va = self.db.va(*rva);
                let (loc, lo, w) = reg_loc(reg)?;
                let v = self.value_before(&fx, va, &loc).ok_or_else(|| {
                    anyhow::anyhow!("no value of {reg} reaches 0x{va:x} in {}", fx.name)
                })?;
                let root = self.val(&fx, v, lo, w, depth);
                Ok((fx, root, format!("{reg} before 0x{va:x}"), *rva))
            }
            Start::Ret(rva, float) => {
                let fx = self.lift(*rva).map_err(|e| anyhow::anyhow!(e))?;
                let loc = if *float { "ZMM0" } else { "RAX" };
                let w = if *float { 32 } else { 64 };
                let mut root = self.node(
                    "return",
                    format!(
                        "{} returned by {}",
                        if *float { "XMM0" } else { "RAX" },
                        fx.name
                    ),
                    Some(&fx),
                    None,
                );
                root.children = self.returns(&fx, loc, 0, w, depth);
                Ok((
                    fx,
                    root,
                    format!("return value of 0x{:x}", self.db.va(*rva)),
                    *rva,
                ))
            }
            Start::Global(..) => bail!("a global start is for --forward"),
        }
    }

    fn containing(&mut self, rva: u32) -> Result<Rc<Lifted>> {
        let f = self
            .db
            .function_containing(rva)
            .ok_or_else(|| anyhow::anyhow!("0x{:x} is not in a known function", self.db.va(rva)))?;
        self.lift(f.rva).map_err(|e| anyhow::anyhow!(e))
    }

    /// The SSA value of location `loc` just before the instruction at `va`.
    fn value_before(&self, fx: &Lifted, va: u64, loc: &str) -> Option<u32> {
        let (bi, _) =
            fx.f.blocks
                .iter()
                .enumerate()
                .find(|(_, b)| b.instructions.iter().any(|i| i.va == va))?;
        let mut b = bi;
        let mut before = Some(va);
        for _ in 0..4096 {
            let blk = &fx.f.blocks[b];
            let last = blk
                .ops
                .iter()
                .filter(|o| before.is_none_or(|v| o.va < v)).rfind(|o| o.loc.as_deref() == Some(loc));
            if let Some(o) = last {
                return Some(o.id);
            }
            if let Some(p) = blk.phis.iter().find(|p| p.loc == loc) {
                return Some(p.id);
            }
            match blk.preds.first() {
                Some(&p) => {
                    b = *fx.bidx.get(&p)?;
                    before = None;
                }
                None => return fx.inputs.get(loc).copied(),
            }
        }
        None
    }

    // -----------------------------------------------------------------------------------------
    // Values

    fn val(&mut self, fx: &Rc<Lifted>, v: u32, lo: u32, w: u32, depth: u32) -> Node {
        if self.over() {
            return self.budget(fx);
        }
        let key = (self.cx(fx), v, lo, w);
        if let Some(&id) = self.memo.get(&key) {
            return self.seen(id);
        }
        if !self.active.insert((key.0, v)) {
            return self.node(
                "loop",
                format!("the value from an earlier iteration (%{v})"),
                Some(fx),
                None,
            );
        }
        let n = self.val_inner(fx, v, lo, w, depth);
        self.active.remove(&(key.0, v));
        self.memo.insert(key, n.id);
        n
    }

    fn val_inner(&mut self, fx: &Rc<Lifted>, v: u32, lo: u32, w: u32, depth: u32) -> Node {
        let Some(def) = fx.defs.get(&v).cloned() else {
            return self.lost(Some(fx), None, format!("value %{v} is not defined"));
        };
        match def {
            Def::Const(c) => {
                let text = match c {
                    Some(c) => const_text(self.db, (c >> lo) as u64, w),
                    None => "a wide constant".into(),
                };
                self.node("constant", text, Some(fx), None)
            }
            Def::Input(loc) => self.param(fx, &loc, lo, w, depth),
            Def::Phi(b, k) => {
                let blk = &fx.f.blocks[b];
                let phi = &blk.phis[k];
                let mut node = self.node(
                    "merge",
                    format!(
                        "{} joins {} paths",
                        pretty_loc(&phi.loc),
                        phi.incoming.len()
                    ),
                    Some(fx),
                    Some(blk.start_va),
                );
                node.insn = None;
                let mut by_value: Vec<(u32, Vec<String>)> = Vec::new();
                for inc in &phi.incoming {
                    let c = self
                        .edge_condition(fx, inc.block, blk.id)
                        .unwrap_or_else(|| {
                            format!("arriving from 0x{:x}", block_va(fx, inc.block))
                        });
                    match by_value.iter_mut().find(|(val, _)| *val == inc.value) {
                        Some((_, cs)) => cs.push(c),
                        None => by_value.push((inc.value, vec![c])),
                    }
                }
                for (val, conds) in by_value {
                    let mut child = self.val(fx, val, lo, w, depth);
                    child.condition = Some(conds.join(" or "));
                    node.children.push(child);
                }
                node
            }
            Def::Op(b, k) => {
                let o = fx.f.blocks[b].ops[k].clone();
                self.op_val(fx, &o, lo, w, depth)
            }
        }
    }

    fn op_val(&mut self, fx: &Rc<Lifted>, o: &crate::ir::Op, lo: u32, w: u32, depth: u32) -> Node {
        let a = |i: usize| o.args.get(i).copied();
        match o.op {
            "load" => {
                let bytes = o.bytes.unwrap_or(w / 8);
                let (key, mut off) = self.norm(fx, o.args[1], depth);
                let mut n = bytes;
                if lo.is_multiple_of(8) && w.is_multiple_of(8) && (lo + w) / 8 <= bytes && w > 0 {
                    off += (lo / 8) as i64;
                    n = w / 8;
                }
                let loc = Loc { key, off, bytes: n };
                let text = format!("{} ({n} bytes)", self.loc_text(fx, &loc));
                let mut node = self.node("load", text, Some(fx), Some(o.va));
                let (children, notes) = self.mem(fx, o.args[0], &loc, depth, false);
                node.children = children;
                node.notes = notes;
                node
            }
            "extract" => self.val(fx, o.args[0], lo + o.lo.unwrap_or(0), w, depth),
            "bitcast" => self.val(fx, o.args[0], lo, w, depth),
            "zext" | "sext" => {
                let src = o.args[0];
                let ws = fx.width(src);
                if lo + w <= ws {
                    self.val(fx, src, lo, w, depth)
                } else if lo >= ws && o.op == "zext" {
                    self.node(
                        "constant",
                        "0 (zero-extended bits)".into(),
                        Some(fx),
                        Some(o.va),
                    )
                } else {
                    let mut n = self.node(
                        "transform",
                        format!("{} of {ws}-bit value", o.op),
                        Some(fx),
                        Some(o.va),
                    );
                    let child = self.val(fx, src, lo.min(ws), ws - lo.min(ws), depth);
                    n.children.push(child);
                    n
                }
            }
            "insert" => {
                let (base, part) = (o.args[0], o.args[1]);
                let plo = o.lo.unwrap_or(0);
                let pw = fx.width(part);
                if lo >= plo && lo + w <= plo + pw {
                    self.val(fx, part, lo - plo, w, depth)
                } else if lo + w <= plo || lo >= plo + pw {
                    self.val(fx, base, lo, w, depth)
                } else {
                    let mut n = self.node(
                        "compute",
                        format!("bits {lo}..{} mix two writes", lo + w),
                        Some(fx),
                        Some(o.va),
                    );
                    let b = self.val(fx, base, lo, w, depth);
                    let p = self.val(fx, part, 0, pw, depth);
                    n.children.extend([b, p]);
                    n
                }
            }
            "concat" => {
                let (hi, low) = (o.args[0], o.args[1]);
                let wl = fx.width(low);
                if lo + w <= wl {
                    self.val(fx, low, lo, w, depth)
                } else if lo >= wl {
                    self.val(fx, hi, lo - wl, w, depth)
                } else {
                    let mut n = self.node("compute", "concat".into(), Some(fx), Some(o.va));
                    let l = self.val(fx, low, 0, wl, depth);
                    let h = self.val(fx, hi, 0, fx.width(hi), depth);
                    n.children.extend([h, l]);
                    n
                }
            }
            "xor" | "sub" if same_value(fx, o.args[0], o.args[1]) => self.node(
                "constant",
                format!("0 ({} of a value with itself)", o.op),
                Some(fx),
                Some(o.va),
            ),
            "lshr" | "shl" if a(1).and_then(|x| fx.konst(x)).is_some() => {
                let k = fx.konst(o.args[1]).unwrap() as u32;
                let ws = fx.width(o.args[0]);
                if o.op == "lshr" && lo + k + w <= ws {
                    self.val(fx, o.args[0], lo + k, w, depth)
                } else if o.op == "shl" && lo >= k {
                    self.val(fx, o.args[0], lo - k, w, depth)
                } else if o.op == "shl" && lo + w <= k {
                    self.node(
                        "constant",
                        "0 (shifted-in bits)".into(),
                        Some(fx),
                        Some(o.va),
                    )
                } else {
                    self.transform(fx, o, lo, w, depth)
                }
            }
            "xor" | "sub" if o.args.len() == 2 && o.args[0] == o.args[1] => {
                self.node("constant", "0 (x ^ x)".into(), Some(fx), Some(o.va))
            }
            "and" | "or" if o.args.len() == 2 && o.args[0] == o.args[1] => {
                self.val(fx, o.args[0], lo, w, depth)
            }
            "select" => {
                let (c, x, y) = (o.args[0], o.args[1], o.args[2]);
                let (yes, no) = (
                    self.render_cond(fx, c, false),
                    self.render_cond(fx, c, true),
                );
                let mut n = self.node("merge", "select".into(), Some(fx), Some(o.va));
                let mut cx = self.val(fx, x, lo, w, depth);
                cx.condition = Some(format!("if {yes} (0x{:x})", o.va));
                let mut cy = self.val(fx, y, lo, w, depth);
                cy.condition = Some(format!("if {no} (0x{:x})", o.va));
                n.children.extend([cx, cy]);
                n
            }
            "call_def" => self.call_def(fx, o, lo, w, depth),
            "opaque" | "opaque_out" => self.lost(
                Some(fx),
                Some(o.va),
                format!(
                    "unmodeled operation {}",
                    o.detail.clone().unwrap_or_else(|| o.op.into())
                ),
            ),
            "call" | "call_indirect" | "store" | "marker" => {
                self.lost(Some(fx), Some(o.va), format!("{} has no value", o.op))
            }
            _ => self.transform(fx, o, lo, w, depth),
        }
    }

    /// An op with one non-constant operand is a transform of it; several make a computation.
    fn transform(
        &mut self,
        fx: &Rc<Lifted>,
        o: &crate::ir::Op,
        lo: u32,
        w: u32,
        depth: u32,
    ) -> Node {
        let vars: Vec<u32> = o
            .args
            .iter()
            .copied()
            .filter(|&x| fx.konst(x).is_none())
            .collect();
        let text = format!("{} = {}", pretty_ty(o.ty), self.render_op(fx, o, 3));
        let kind = if vars.len() <= 1 {
            "transform"
        } else {
            "compute"
        };
        let mut n = self.node(kind, text, Some(fx), Some(o.va));
        let _ = (lo, w);
        let mut seen = HashSet::new();
        for x in vars {
            if seen.insert(x) {
                let wx = fx.width(x);
                let c = self.val(fx, x, 0, wx, depth);
                n.children.push(c);
            }
        }
        n
    }

    /// A value a call leaves in a register.
    fn call_def(
        &mut self,
        fx: &Rc<Lifted>,
        o: &crate::ir::Op,
        lo: u32,
        w: u32,
        depth: u32,
    ) -> Node {
        let loc = o.loc.clone().unwrap_or_default();
        let Some(call) = fx.op(o.args[0]).cloned() else {
            return self.lost(Some(fx), Some(o.va), "call_def of an unknown call");
        };
        if loc != "RAX" && loc != "ZMM0" {
            return self.lost(
                Some(fx),
                Some(call.va),
                format!(
                    "{} is clobbered by the call (volatile register)",
                    pretty_loc(&loc)
                ),
            );
        }
        let target = call.target.clone();
        match (call.op, target.as_ref().map(|t| t.kind)) {
            ("call", Some("direct")) => {
                let tva = target.as_ref().and_then(|t| t.va).unwrap_or(0);
                let Some(trva) = self.db.pe.ptr_to_rva(tva) else {
                    return self.lost(Some(fx), Some(call.va), "call target outside the image");
                };
                let name = self.db.func_label(trva);
                let mut n = self.node(
                    "return",
                    format!("{} returned by {name}", pretty_loc(&loc)),
                    Some(fx),
                    Some(call.va),
                );
                if depth == 0 {
                    let l = self.lost(
                        Some(fx),
                        Some(call.va),
                        format!("not followed into {name} (depth limit)"),
                    );
                    n.children.push(l);
                    return n;
                }
                match self.lift(trva) {
                    Ok(callee) => {
                        n.children = self.within(Ctx::Call(fx.clone(), call.va, false), |t| {
                            t.returns(&callee, &loc, lo, w, depth - 1)
                        })
                    }
                    Err(e) => {
                        let l =
                            self.lost(Some(fx), Some(call.va), format!("cannot lift {name}: {e}"));
                        n.children.push(l);
                    }
                }
                n
            }
            ("call", Some("import")) | ("call_indirect", Some("import")) => {
                let name = target.and_then(|t| t.name).unwrap_or_default();
                self.node(
                    "external",
                    format!("{} returned by import {name}", pretty_loc(&loc)),
                    Some(fx),
                    Some(call.va),
                )
            }
            _ => {
                let site = Site {
                    va: call.va,
                    target: if call.op == "call_indirect" {
                        call.args[1]
                    } else {
                        0
                    },
                    call: Some(call.id),
                };
                let ev = self.evidence(fx, &site, depth.min(2));
                let mut n = self.node(
                    "virtual",
                    format!(
                        "{} returned by an indirect call: {} ({} target{})",
                        pretty_loc(&loc),
                        ev.certainty,
                        ev.targets.len(),
                        if ev.targets.len() == 1 { "" } else { "s" }
                    ),
                    Some(fx),
                    Some(call.va),
                );
                n.notes.push(ev.reason.clone());
                let followable =
                    matches!(ev.certainty, "certain" | "traced" | "partial" | "family")
                        && ev.targets.len() <= 4;
                if !followable || depth == 0 {
                    let why = if depth == 0 {
                        "targets not followed (depth limit)".to_string()
                    } else {
                        format!("{} candidate targets, not followed", ev.targets.len())
                    };
                    let l = self.lost(Some(fx), Some(call.va), why);
                    n.children.push(l);
                    return n;
                }
                if ev.certainty == "partial" {
                    let l = self.lost(
                        Some(fx),
                        Some(call.va),
                        "some paths to the call target are unresolved",
                    );
                    n.children.push(l);
                }
                for t in ev.targets.iter().take(self.opts.max_callers) {
                    let Ok(callee) = self.lift(t.func_rva) else {
                        continue;
                    };
                    let mut c = self.node(
                        "return",
                        format!("{} returned by {}", pretty_loc(&loc), t.func),
                        Some(&callee),
                        None,
                    );
                    c.condition = Some(format!(
                        "if the call dispatches to {} ({})",
                        t.func, ev.certainty
                    ));
                    c.children = self.within(Ctx::Call(fx.clone(), call.va, false), |t| {
                        t.returns(&callee, &loc, lo, w, depth - 1)
                    });
                    n.children.push(c);
                }
                n
            }
        }
    }

    /// The value of `loc` at every return of `fx`.
    fn returns(&mut self, fx: &Rc<Lifted>, loc: &str, lo: u32, w: u32, depth: u32) -> Vec<Node> {
        let mut out = Vec::new();
        let mut by_value: Vec<(u32, Vec<String>)> = Vec::new();
        for b in &fx.f.blocks {
            match &b.term {
                Term::Return { va, state } => match state.get(loc) {
                    Some(&v) => {
                        let mut at = format!("returning at 0x{va:x}");
                        if let [p] = b.preds[..]
                            && let Some(c) = self.edge_condition(fx, p, b.id)
                        {
                            at = format!("{at}, {c}");
                        }
                        match by_value.iter_mut().find(|(x, _)| *x == v) {
                            Some((_, vs)) => vs.push(at),
                            None => by_value.push((v, vec![at])),
                        }
                    }
                    None => out.push(self.lost(
                        Some(fx),
                        Some(*va),
                        format!("{loc} not in the return state"),
                    )),
                },
                Term::TailCall { va, target, .. } => {
                    let name = target.name.clone().unwrap_or_else(|| "?".into());
                    match target.va.and_then(|t| self.db.pe.ptr_to_rva(t)) {
                        Some(t) if depth > 0 && target.kind == "direct" => {
                            if let Ok(callee) = self.lift(t) {
                                let mut c = self.node(
                                    "return",
                                    format!("{} returned by tail-called {name}", pretty_loc(loc)),
                                    Some(&callee),
                                    None,
                                );
                                c.condition = Some(format!("tail call at 0x{va:x}"));
                                c.children = self.within(Ctx::Call(fx.clone(), *va, true), |t| {
                                    t.returns(&callee, loc, lo, w, depth - 1)
                                });
                                out.push(c);
                            }
                        }
                        _ => out.push(self.lost(
                            Some(fx),
                            Some(*va),
                            format!("returned by tail call to {name} (not followed)"),
                        )),
                    }
                }
                Term::Indirect { va, .. } => out.push(self.lost(
                    Some(fx),
                    Some(*va),
                    "an unresolved indirect jump (switch or tail call) leaves the function",
                )),
                Term::Unsupported { va, reason, .. } => {
                    out.push(self.lost(Some(fx), Some(*va), format!("lifting stopped: {reason}")))
                }
                _ => {}
            }
        }
        for (v, conds) in by_value {
            let mut c = self.val(fx, v, lo, w, depth);
            if conds.len() < 4 {
                c.condition = Some(conds.join(" or "));
            }
            out.push(c);
        }
        out
    }

    /// A register at function entry: a parameter (followed into the callers) or not.
    fn param(&mut self, fx: &Rc<Lifted>, loc: &str, lo: u32, w: u32, depth: u32) -> Node {
        if loc == "RSP" {
            return self.node("constant", "the stack pointer".into(), Some(fx), None);
        }
        let mut n = self.node(
            "param",
            format!("{} on entry to {}", pretty_bits(loc, lo, w), fx.name),
            Some(fx),
            Some(fx.f.function.entry_va),
        );
        n.insn = None;
        if !PARAMS.contains(&loc) {
            let l = self.lost(
                Some(fx),
                None,
                format!(
                    "{} is the caller's (callee-saved) value; not traced",
                    pretty_loc(loc)
                ),
            );
            n.children.push(l);
            return n;
        }
        self.callers_into(fx, depth, &mut n, |t, caller, args, _, depth| {
            match args.get(loc) {
                Some(&v) => t.val(caller, v, lo, w, depth),
                None => t.lost(Some(caller), None, format!("{loc} not passed")),
            }
        });
        n
    }

    /// Follow into every direct caller of `fx`: `each(caller, args at the call, depth)`.
    fn callers_into(
        &mut self,
        fx: &Rc<Lifted>,
        depth: u32,
        n: &mut Node,
        mut each: impl FnMut(&mut Self, &Rc<Lifted>, &HashMap<String, u32>, u64, u32) -> Node,
    ) {
        self.callers_dyn(fx, depth, n, &mut each)
    }

    fn callers_dyn(
        &mut self,
        fx: &Rc<Lifted>,
        depth: u32,
        n: &mut Node,
        each: &mut CallerStep<'_, 't, 'a>,
    ) {
        // Entered through a known call: back to that call only.
        if let Some((top, h)) = self.ctx.pop() {
            match &top {
                Ctx::Call(caller, va, jmp) => match call_args(caller, *va, *jmp) {
                    Some(args) => {
                        let mut c = each(self, caller, &args, *va, depth);
                        let cond = format!("back in {} at the call at 0x{va:x}", caller.name);
                        c.condition = Some(match c.condition.take() {
                            Some(prev) => format!("{cond}; {prev}"),
                            None => cond,
                        });
                        n.children.push(c);
                    }
                    None => {
                        let l = self.lost(
                            Some(caller),
                            Some(*va),
                            "the call is not in the caller's lifted code",
                        );
                        n.children.push(l);
                    }
                },
                Ctx::Callers(g) => self.callers_dyn(g, depth, n, each),
            }
            self.ctx.push((top, h));
            return;
        }
        let virt = self.db.vtable_slots_of(fx.rva).unwrap_or_default();
        if depth == 0 {
            let l = self.lost(Some(fx), None, "callers not followed (depth limit)");
            n.children.push(l);
            return;
        }
        let (hits, total) = self.db.xrefs_to(fx.rva, 4096).unwrap_or_default();
        let sites: Vec<(u32, u32, bool)> = hits
            .iter()
            .filter(|h| h.kind.starts_with("call") || h.kind.starts_with("jmp"))
            .filter_map(|h| Some((h.func_rva?, h.from_rva, h.kind.starts_with("jmp"))))
            .filter(|&(f, _, _)| f != fx.rva)
            .collect();
        let taken = hits
            .iter()
            .filter(|h| matches!(h.kind.as_str(), "lea" | "ptr" | "imm"))
            .count();
        if sites.is_empty() && virt.is_empty() {
            let why = if taken > 0 {
                format!("no direct callers; the address is taken at {taken} place(s)")
            } else {
                "no direct callers found".into()
            };
            let l = self.lost(Some(fx), None, why);
            n.children.push(l);
            return;
        }
        if sites.len() > self.opts.max_callers || total > hits.len() {
            let l = self.lost(
                Some(fx),
                None,
                format!(
                    "{} call sites; following the first {} (raise --max-callers)",
                    sites.len(),
                    self.opts.max_callers
                ),
            );
            n.children.push(l);
        }
        for (cf, site, jmp) in sites.into_iter().take(self.opts.max_callers) {
            let va = self.db.va(site);
            let caller = match self.lift(cf) {
                Ok(c) => c,
                Err(e) => {
                    let l = self.lost(None, Some(va), format!("cannot lift caller: {e}"));
                    n.children.push(l);
                    continue;
                }
            };
            let Some(args) = call_args(&caller, va, jmp) else {
                let l = self.lost(
                    Some(&caller),
                    Some(va),
                    "the call is not in the caller's lifted code",
                );
                n.children.push(l);
                continue;
            };
            let mut c = each(self, &caller, &args, va, depth - 1);
            let cond = format!("called from {} at 0x{va:x}", caller.name);
            c.condition = Some(match c.condition.take() {
                Some(prev) => format!("{cond}; {prev}"),
                None => cond,
            });
            n.children.push(c);
        }
        let slots: BTreeSet<u32> = virt.iter().map(|s| s.slot).collect();
        if !slots.is_empty() {
            self.virtual_callers(fx, &slots, depth, n, each);
        }
    }

    /// Callers of `fx` through the vtable `slots` that hold it: every `call [vptr+slot*8]`
    /// whose evidence does not rule `fx` out, labelled with how sure the dispatch is.
    fn virtual_callers(
        &mut self,
        fx: &Rc<Lifted>,
        slots: &BTreeSet<u32>,
        depth: u32,
        n: &mut Node,
        each: &mut CallerStep<'_, 't, 'a>,
    ) {
        if self.in_evidence > 0 {
            let l = self.lost(
                Some(fx),
                None,
                format!("{} is a virtual method: its virtual callers are not searched while tracing a vtable pointer", fx.name),
            );
            n.children.push(l);
            return;
        }
        self.assumptions.insert(
            "virtual calls load the method from the vtable in the call (`call [vptr+slot*8]`); ones that load it into a register first are not found".into(),
        );
        let mut sites = Vec::new();
        for &slot in slots {
            let (found, _) = self
                .db
                .icall_sites(slot as i64 * 8, 4096)
                .unwrap_or_default();
            sites.extend(found.into_iter().map(|s| (slot, s)));
        }
        // Evidence is computed for up to `search` sites; up to `cap` of them are followed.
        let cap = self.opts.max_callers;
        let search = cap * 4;
        let (mut followed, mut searched) = (0usize, 0usize);
        let (mut ruled_out, mut inferred) = (0usize, 0usize);
        let mut unresolved: Vec<String> = Vec::new();
        let mut not_searched = 0usize;
        for (slot, site) in sites {
            if followed >= cap || searched >= search {
                not_searched += 1;
                continue;
            }
            searched += 1;
            if site.kind != "call" {
                unresolved.push(format!("{} (tail jump, slot {slot})", site.at));
                continue;
            }
            let Ok(caller) = self.lift(site.func_rva) else {
                unresolved.push(format!("{} (cannot lift, slot {slot})", site.at));
                continue;
            };
            let call = caller
                .f
                .blocks
                .iter()
                .flat_map(|b| b.ops.iter())
                .find(|o| o.va == site.va && o.op == "call_indirect")
                .cloned();
            let (Some(call), Some(args)) = (call, call_args(&caller, site.va, false)) else {
                unresolved.push(format!("{} (not in the lifted code, slot {slot})", site.at));
                continue;
            };
            let ev = self.evidence(
                &caller,
                &Site {
                    va: site.va,
                    target: call.args[1],
                    call: Some(call.id),
                },
                depth.min(2),
            );
            let hit = ev.targets.iter().any(|t| t.func_rva == fx.rva);
            // Evidence lists every target it found (only the public report is cut).
            let total = ev.targets.len();
            let cond = match (ev.certainty, hit) {
                ("certain" | "traced", true) => format!(
                    "called virtually from {} at 0x{:x} (slot {slot}; {}, {total} target(s))",
                    caller.name, site.va, ev.certainty
                ),
                ("certain" | "traced", false) => {
                    ruled_out += 1;
                    continue;
                }
                ("family", false) => {
                    inferred += 1;
                    continue;
                }
                ("family" | "partial", true) => format!(
                    "if the virtual call in {} at 0x{:x} (slot {slot}) dispatches to {}: {}, one of {total} candidate target(s)",
                    caller.name, site.va, fx.name, ev.certainty
                ),
                _ => {
                    unresolved.push(format!("{} ({}, slot {slot})", site.at, ev.certainty));
                    continue;
                }
            };
            followed += 1;
            let mut c = each(self, &caller, &args, site.va, depth - 1);
            c.condition = Some(match c.condition.take() {
                Some(prev) => format!("{cond}; {prev}"),
                None => cond,
            });
            n.children.push(c);
        }
        let slot_text = slots
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>()
            .join("/");
        if !unresolved.is_empty() {
            let mut l = self.lost(
                Some(fx),
                None,
                format!(
                    "{} virtual call site(s) through slot {slot_text} could not be resolved and may call {}",
                    unresolved.len(),
                    fx.name
                ),
            );
            l.notes = unresolved.iter().take(8).cloned().collect();
            if unresolved.len() > 8 {
                l.notes.push(format!("... {} more", unresolved.len() - 8));
            }
            n.children.push(l);
        }
        if not_searched > 0 {
            let l = self.lost(
                Some(fx),
                None,
                format!(
                    "{not_searched} more virtual call site(s) through slot {slot_text} not searched (raise --max-callers)"
                ),
            );
            n.children.push(l);
        }
        if ruled_out > 0 {
            n.notes.push(format!(
                "{ruled_out} virtual call site(s) through slot {slot_text} were traced to other targets"
            ));
        }
        if inferred > 0 {
            n.notes.push(format!(
                "{inferred} virtual call site(s) through slot {slot_text} call a method of an unrelated class (inferred from the calling method's vtables)"
            ));
        }
    }

    // -----------------------------------------------------------------------------------------
    // Memory

    /// Normalize an address to `(key, offset)`.
    fn norm(&mut self, fx: &Rc<Lifted>, v: u32, depth: u32) -> (Key, i64) {
        let mut v = v;
        let mut off = 0i64;
        for _ in 0..64 {
            match fx.defs.get(&v) {
                Some(Def::Const(Some(c))) => return (Key::Abs, off.wrapping_add(*c as u64 as i64)),
                Some(Def::Op(b, k)) => {
                    let o = &fx.f.blocks[*b].ops[*k];
                    match o.op {
                        "add" if o.args.len() == 2 => {
                            if let Some(c) = fx.konst(o.args[1]) {
                                off = off.wrapping_add(c as i64);
                                v = o.args[0];
                            } else if let Some(c) = fx.konst(o.args[0]) {
                                off = off.wrapping_add(c as i64);
                                v = o.args[1];
                            } else {
                                break;
                            }
                        }
                        "sub" if o.args.len() == 2 && fx.konst(o.args[1]).is_some() => {
                            off = off.wrapping_sub(fx.konst(o.args[1]).unwrap() as i64);
                            v = o.args[0];
                        }
                        _ => break,
                    }
                }
                _ => break,
            }
        }
        let key = match fx.defs.get(&v).cloned() {
            Some(Def::Input(l)) => Key::Input(l),
            Some(Def::Op(b, k)) => {
                let o = fx.f.blocks[b].ops[k].clone();
                match o.op {
                    "load" => {
                        let (k2, o2) = self.norm(fx, o.args[1], depth);
                        Key::Load(Box::new(k2), o2, o.bytes.unwrap_or(8))
                    }
                    "call_def" if o.loc.as_deref() == Some("RAX") => {
                        match self.returned_key(fx, o.args[0], depth) {
                            Some((k, o2)) => return (k, off + o2),
                            None => Key::Val(v),
                        }
                    }
                    _ => Key::Val(v),
                }
            }
            _ => Key::Val(v),
        };
        (key, off)
    }

    /// A direct callee that returns one context-free pointer (`&global`, `global_ptr`) on every
    /// path: that pointer.
    fn returned_key(&mut self, fx: &Rc<Lifted>, call: u32, depth: u32) -> Option<(Key, i64)> {
        let c = fx.op(call)?;
        let t = c.target.as_ref().filter(|t| t.kind == "direct")?;
        let rva = self.db.pe.ptr_to_rva(t.va?)?;
        if let Some(k) = self.ret_keys.get(&rva) {
            return k.clone();
        }
        self.ret_keys.insert(rva, None);
        if depth == 0 {
            return None;
        }
        let callee = self.lift(rva).ok()?;
        let mut found: Option<(Key, i64)> = None;
        let mut ok = true;
        for b in &callee.f.blocks {
            match &b.term {
                Term::Return { state, .. } => {
                    let Some(&v) = state.get("RAX") else {
                        ok = false;
                        break;
                    };
                    let k = self.norm(&callee, v, depth - 1);
                    if !k.0.abs_rooted() || found.as_ref().is_some_and(|f| *f != k) {
                        ok = false;
                        break;
                    }
                    found = Some(k);
                }
                Term::Noreturn { .. }
                | Term::Jump { .. }
                | Term::Branch { .. }
                | Term::Switch { .. }
                | Term::Choice { .. } => {}
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        let r = if ok { found } else { None };
        self.ret_keys.insert(rva, r.clone());
        r
    }

    fn loc_text(&self, fx: &Lifted, l: &Loc) -> String {
        self.key_in(fx, &l.key, l.off)
    }

    /// [`key_text`], naming a value root by what defines it in `fx` (`RAX(make)`).
    fn key_in(&self, fx: &Lifted, k: &Key, off: i64) -> String {
        let t = key_text(self.db, k, off);
        match k.root() {
            Key::Val(v) => t.replace(&format!("%{v}"), &self.render(fx, *v, 1)),
            _ => t,
        }
    }

    fn relate(&self, fx: &Lifted, l: &Loc, k2: &Key, off2: i64, n2: i64) -> Rel {
        if l.key == *k2 {
            let (a0, a1) = (l.off, l.off + l.bytes as i64);
            let (b0, b1) = (off2, off2 + n2);
            if b1 <= a0 || a1 <= b0 {
                return Rel::Disjoint;
            }
            if b0 <= a0 && a1 <= b1 {
                return Rel::Covers;
            }
            return Rel::Partial;
        }
        let r1 = roots(fx, &l.key);
        let r2 = roots(fx, k2);
        let rsp = Key::Input("RSP".into());
        let stack = |r: &HashSet<Key>| !r.is_empty() && r.iter().all(|k| *k == rsp);
        let (s1, s2) = (stack(&r1), stack(&r2));
        if s1 != s2 && (s1 || s2) && (r1.contains(&rsp) != r2.contains(&rsp)) {
            return Rel::Disjoint;
        }
        if s1 && s2 {
            return Rel::Maybe;
        }
        if r1.iter().any(|r| r2.contains(r)) {
            Rel::Maybe
        } else {
            Rel::Unrelated
        }
    }

    /// Every place memory state `m` can have last written `loc` (walking back), and notes.
    fn mem(
        &mut self,
        fx: &Rc<Lifted>,
        m: u32,
        loc: &Loc,
        depth: u32,
        summary: bool,
    ) -> (Vec<Node>, Vec<String>) {
        let mut out = Vec::new();
        let mut notes: Vec<String> = Vec::new();
        let mut unrelated = 0usize;
        let mut m = m;
        loop {
            if self.over() {
                out.push(self.budget(fx));
                break;
            }
            let def = fx.defs.get(&m).cloned();
            match def {
                Some(Def::Input(_)) => {
                    if summary {
                        self.unchanged_hit = true;
                        out.push(self.node("unchanged", "not written".into(), Some(fx), None));
                    } else if let Some(&id) = self.memo_entry.get(&(self.cx(fx), loc.clone())) {
                        let n = self.seen(id);
                        out.push(n);
                    } else {
                        let e = self.entry_mem(fx, loc, depth);
                        self.memo_entry.insert((self.cx(fx), loc.clone()), e.id);
                        out.push(e);
                    }
                    break;
                }
                Some(Def::Phi(b, k)) => {
                    let n = self.mem_phi(fx, b, k, loc, depth, summary);
                    out.push(n);
                    break;
                }
                Some(Def::Op(b, k)) => {
                    let o = fx.f.blocks[b].ops[k].clone();
                    match o.op {
                        "store" => {
                            let (k2, off2) = self.norm(fx, o.args[1], depth);
                            let n2 = o.bytes.unwrap_or(0) as i64;
                            match self.relate(fx, loc, &k2, off2, n2) {
                                Rel::Covers => {
                                    let mut s = self.node(
                                        "stored",
                                        format!("stored to {}", self.key_in(fx, &k2, off2)),
                                        Some(fx),
                                        Some(o.va),
                                    );
                                    let lo = ((loc.off - off2) * 8) as u32;
                                    let c = self.val(fx, o.args[2], lo, loc.bytes * 8, depth);
                                    s.children.push(c);
                                    out.push(s);
                                    break;
                                }
                                Rel::Disjoint => m = o.args[0],
                                Rel::Partial => {
                                    let l = self.lost(
                                        Some(fx),
                                        Some(o.va),
                                        format!(
                                            "partly overwritten by a {n2}-byte store to {}",
                                            self.key_in(fx, &k2, off2)
                                        ),
                                    );
                                    out.push(l);
                                    break;
                                }
                                Rel::Maybe => {
                                    let l = self.lost(
                                        Some(fx),
                                        Some(o.va),
                                        format!(
                                            "may be overwritten by the store to {} (same object, address not constant)",
                                            self.key_in(fx, &k2, off2)
                                        ),
                                    );
                                    out.push(l);
                                    m = o.args[0];
                                }
                                Rel::Unrelated => {
                                    // Worth a note only when the offsets line up (the same
                                    // field of what may be another object).
                                    if off2 < loc.off + loc.bytes as i64
                                        && loc.off < off2 + n2
                                        && !k2.abs_rooted()
                                    {
                                        unrelated += 1;
                                        if unrelated <= 3 {
                                            notes.push(format!(
                                                "assumed not to alias: store to {} at 0x{:x}",
                                                self.key_in(fx, &k2, off2),
                                                o.va
                                            ));
                                        }
                                    }
                                    self.assumptions.insert(
                                        "stores through pointers with different roots (different parameters, fields or globals) do not alias".into(),
                                    );
                                    m = o.args[0];
                                }
                            }
                        }
                        "call" | "call_indirect" if self.creator(fx, loc) == Some(o.id) => {
                            let n = self.created(fx, &o, loc, depth);
                            out.push(n);
                            break;
                        }
                        "call" | "call_indirect" => {
                            let key = (self.cx(fx), o.id, loc.clone(), summary);
                            let next = match self.memo_call.get(&key).cloned() {
                                Some((ids, next)) => {
                                    for id in ids {
                                        let n = self.seen(id);
                                        out.push(n);
                                    }
                                    next
                                }
                                None => {
                                    let before = out.len();
                                    let next =
                                        self.call_effect(fx, &o, loc, depth, summary, &mut out);
                                    let ids = out[before..].iter().map(|n| n.id).collect();
                                    self.memo_call.insert(key, (ids, next));
                                    next
                                }
                            };
                            match next {
                                Some(next) => m = next,
                                None => break,
                            }
                        }
                        "opaque" | "opaque_out" => {
                            let l = self.lost(
                                Some(fx),
                                Some(o.va),
                                format!(
                                    "unmodeled operation {} may write memory",
                                    o.detail.clone().unwrap_or_default()
                                ),
                            );
                            out.push(l);
                            match o
                                .args
                                .iter()
                                .copied()
                                .find(|&x| fx.tys.get(&x) == Some(&Ty::Mem))
                            {
                                Some(x) => m = x,
                                None => break,
                            }
                        }
                        _ => {
                            let l =
                                self.lost(Some(fx), Some(o.va), format!("memory from {}", o.op));
                            out.push(l);
                            break;
                        }
                    }
                }
                _ => {
                    let l = self.lost(Some(fx), None, "unknown memory state");
                    out.push(l);
                    break;
                }
            }
        }
        if unrelated > 3 {
            notes.push(format!("... and {} more such stores", unrelated - 3));
        }
        (out, notes)
    }

    /// The call whose returned pointer `loc` hangs off, when it is one.
    fn creator(&self, fx: &Lifted, loc: &Loc) -> Option<u32> {
        let Key::Val(v) = loc.key.root() else {
            return None;
        };
        let o = fx.op(*v)?;
        (o.op == "call_def" && o.loc.as_deref() == Some("RAX")).then(|| o.args[0])
    }

    /// `loc` hangs off the pointer call `o` returns, and nothing in `fx` writes it after the
    /// call: its value as the callee leaves it (fresh memory for an import).
    fn created(&mut self, fx: &Rc<Lifted>, o: &crate::ir::Op, loc: &Loc, depth: u32) -> Node {
        let Key::Val(root) = loc.key.root().clone() else {
            return self.lost(Some(fx), Some(o.va), "no object root");
        };
        let target = o.target.clone();
        let name = target
            .as_ref()
            .and_then(|t| t.name.clone())
            .or_else(|| {
                target
                    .as_ref()
                    .and_then(|t| t.va)
                    .and_then(|v| self.db.pe.ptr_to_rva(v))
                    .map(|r| self.db.func_label(r))
            })
            .unwrap_or_else(|| "an indirect target".into());
        let field = self.key_in(fx, &loc.key, loc.off);
        if target.as_ref().is_some_and(|t| t.kind == "import") {
            return if loc.key == Key::Val(root) {
                self.node(
                    "fresh",
                    format!(
                        "{field}: memory returned by import {name}, not written before this point (uninitialized unless {name} zeroes it)"
                    ),
                    Some(fx),
                    Some(o.va),
                )
            } else {
                self.lost(
                    Some(fx),
                    Some(o.va),
                    format!("{field} is read through a pointer loaded from memory returned by import {name}, which nothing writes first"),
                )
            };
        }
        let candidates: Vec<(u32, Option<String>)> = if o.op == "call" {
            match target
                .as_ref()
                .filter(|t| t.kind == "direct")
                .and_then(|t| t.va)
                .and_then(|v| self.db.pe.ptr_to_rva(v))
            {
                Some(r) => vec![(r, None)],
                None => Vec::new(),
            }
        } else {
            let site = Site {
                va: o.va,
                target: o.args[1],
                call: Some(o.id),
            };
            let ev = self.evidence(fx, &site, depth.min(2));
            if matches!(ev.certainty, "certain" | "traced" | "family" | "partial")
                && ev.targets.len() <= 4
            {
                ev.targets
                    .iter()
                    .map(|t| {
                        (
                            t.func_rva,
                            Some(format!(
                                "if the call dispatches to {} ({})",
                                t.func, ev.certainty
                            )),
                        )
                    })
                    .collect()
            } else {
                Vec::new()
            }
        };
        if candidates.is_empty() {
            return self.lost(
                Some(fx),
                Some(o.va),
                format!("{field} hangs off the pointer {name} returns; the callee is not known"),
            );
        }
        let mut n = self.node(
            "created",
            format!("{field}: the object comes from {name}; its value as {name} returns it"),
            Some(fx),
            Some(o.va),
        );
        if depth == 0 {
            let l = self.lost(
                Some(fx),
                Some(o.va),
                format!("{name} not followed (depth limit)"),
            );
            n.children.push(l);
            return n;
        }
        for (crva, cond) in candidates {
            let callee = match self.lift(crva) {
                Ok(c) => c,
                Err(e) => {
                    let l = self.lost(Some(fx), Some(o.va), format!("cannot lift {name}: {e}"));
                    n.children.push(l);
                    continue;
                }
            };
            let exits: Vec<(u64, Option<u32>, Option<u32>, bool)> = callee
                .f
                .blocks
                .iter()
                .filter_map(|b| match &b.term {
                    Term::Return { va, state } => Some((
                        *va,
                        state.get("RAX").copied(),
                        state.get("mem").copied(),
                        true,
                    )),
                    Term::TailCall { va, .. } | Term::Indirect { va, .. } => {
                        Some((*va, None, None, false))
                    }
                    _ => None,
                })
                .collect();
            let mut c = self.node("return", format!("in {}", callee.name), Some(&callee), None);
            c.condition = cond;
            for (va, rax, mem, ret) in exits {
                let (Some(rax), Some(mem)) = (rax, mem) else {
                    let why = if ret {
                        "no return value or memory state"
                    } else {
                        "leaves through a tail call or unresolved jump (not followed)"
                    };
                    let l = self.lost(Some(&callee), Some(va), why);
                    c.children.push(l);
                    continue;
                };
                let (rk, roff) = self.norm(&callee, rax, depth - 1);
                let Some((k2, base)) = loc.key.replace(&Key::Val(root), &rk, roff) else {
                    continue;
                };
                let inner = Loc {
                    key: k2,
                    off: loc.off + base,
                    bytes: loc.bytes,
                };
                let (children, notes) = self.within(Ctx::Call(fx.clone(), o.va, false), |t| {
                    t.mem(&callee, mem, &inner, depth - 1, false)
                });
                let mut g = group(self, &callee, children, notes);
                let at = format!("{} returns at 0x{va:x}", callee.name);
                g.condition = Some(match g.condition.take() {
                    Some(prev) => format!("{at}; {prev}"),
                    None => at,
                });
                c.children.push(g);
            }
            n.children.push(c);
        }
        n
    }

    fn mem_phi(
        &mut self,
        fx: &Rc<Lifted>,
        b: usize,
        k: usize,
        loc: &Loc,
        depth: u32,
        summary: bool,
    ) -> Node {
        let blk = &fx.f.blocks[b];
        let phi = &blk.phis[k];
        let key = (self.cx(fx), phi.id, loc.clone(), summary);
        if let Some(&(id, reached, collapsed)) = self.memo_phi.get(&key) {
            self.unchanged_hit |= reached;
            if collapsed {
                return self.node("unchanged", "not written".into(), Some(fx), None);
            }
            return self.seen(id);
        }
        let saved = std::mem::replace(&mut self.unchanged_hit, false);
        if !self.active_mem.insert(key.clone()) {
            return self.node(
                "loop",
                "written in an earlier loop iteration (or not)".into(),
                Some(fx),
                None,
            );
        }
        let mut n = self.node(
            "merge",
            format!("memory joins {} paths", phi.incoming.len()),
            Some(fx),
            Some(blk.start_va),
        );
        n.insn = None;
        let id = n.id;
        let incoming = phi.incoming.clone();
        let bid = blk.id;
        // Blocks of the loops this block heads.
        let body: HashSet<usize> =
            fx.f.loops
                .iter()
                .filter(|l| l.header == blk.id)
                .flat_map(|l| l.blocks.iter().filter_map(|x| fx.bidx.get(x).copied()))
                .chain([b])
                .collect();
        let varies = key_varies_in(fx, &loc.key, &body);
        for inc in incoming {
            // Across a back edge, a pointer computed from this loop header's phis names the
            // previous iteration's object: that path is not this object's history.
            let back = fx
                .block(inc.block)
                .is_some_and(|p| p.succs.iter().any(|e| e.block == bid && e.back_edge));
            if back && varies {
                continue;
            }
            let cond = self
                .edge_condition(fx, inc.block, bid)
                .unwrap_or_else(|| format!("arriving from 0x{:x}", block_va(fx, inc.block)));
            let (children, notes) = self.mem(fx, inc.value, loc, depth, summary);
            let mut c = if children.len() == 1 {
                children.into_iter().next().unwrap()
            } else {
                let mut g = self.node("merge", "sources on this path".into(), Some(fx), None);
                g.children = children;
                g
            };
            c.notes.extend(notes);
            c.condition = Some(cond);
            n.children.push(c);
        }
        self.active_mem.remove(&key);
        let reached = self.unchanged_hit;
        self.unchanged_hit = saved || reached;
        // A loop's back edge brings what the loop body wrote, which the other paths already
        // show; in a summary, paths that do not write the location are the caller's business.
        n.children.retain(|c| c.kind != "loop");
        let mut collapsed = false;
        if summary {
            n.children.retain(|c| c.kind != "unchanged");
            if n.children.is_empty() {
                collapsed = true;
                n = self.node("unchanged", "not written".into(), Some(fx), None);
            } else if n.children.len() == 1 && reached {
                let mut only = n.children.pop().unwrap();
                only.notes.push("other paths here do not write it".into());
                n = only;
            }
        }
        if !summary && n.children.len() == 1 && n.kind == "merge" {
            n = n.children.pop().unwrap();
        }
        let _ = id;
        self.memo_phi.insert(key, (n.id, reached, collapsed));
        n
    }

    /// What a call does to `loc`. Returns the memory state before the call to keep walking, or
    /// `None` when the call determines the value on every path.
    fn call_effect(
        &mut self,
        fx: &Rc<Lifted>,
        o: &crate::ir::Op,
        loc: &Loc,
        depth: u32,
        summary: bool,
        out: &mut Vec<Node>,
    ) -> Option<u32> {
        let mem0 = o.args[0];
        let first = if o.op == "call_indirect" { 2 } else { 1 };
        let args: HashMap<&str, u32> = ["RSP", "RCX", "RDX", "R8", "R9"]
            .iter()
            .enumerate()
            .filter_map(|(i, r)| o.args.get(first + i).map(|&v| (*r, v)))
            .collect();
        let target = o.target.clone();
        let name = target
            .as_ref()
            .and_then(|t| t.name.clone())
            .or_else(|| {
                target
                    .as_ref()
                    .and_then(|t| t.va)
                    .and_then(|v| self.db.pe.ptr_to_rva(v))
                    .map(|r| self.db.func_label(r))
            })
            .unwrap_or_else(|| "an indirect target".into());
        // memcpy(dst, src, n) with a constant size: continue at the source.
        if is_copy(&name)
            && let (Some(&d), Some(&s), Some(n)) = (
                args.get("RCX"),
                args.get("RDX"),
                args.get("R8").and_then(|&n| fx.konst(n)),
            ) {
                let (dk, doff) = self.norm(fx, d, depth);
                match self.relate(fx, loc, &dk, doff, n as i64) {
                    Rel::Covers => {
                        let (sk, soff) = self.norm(fx, s, depth);
                        let src = Loc {
                            key: sk,
                            off: soff + (loc.off - doff),
                            bytes: loc.bytes,
                        };
                        let mut c = self.node(
                            "copy",
                            format!(
                                "copied by {name} from {}",
                                key_text(self.db, &src.key, src.off)
                            ),
                            Some(fx),
                            Some(o.va),
                        );
                        let (children, notes) = self.mem(fx, mem0, &src, depth, summary);
                        c.children = children;
                        c.notes = notes;
                        out.push(c);
                        return None;
                    }
                    Rel::Disjoint => return Some(mem0),
                    _ => {}
                }
            }
        // Which parameter carries a pointer into the object?
        let mut passed: Option<(&str, i64)> = None;
        for p in ["RCX", "RDX", "R8", "R9"] {
            if let Some(&v) = args.get(p) {
                let (k, off) = self.norm(fx, v, depth);
                if k == loc.key && points_into(&k, loc.off - off) {
                    passed = Some((p, loc.off - off));
                    break;
                }
            }
        }
        let global = loc.key.abs_rooted();
        if passed.is_none() && !global {
            if !loc.key.stack() {
                self.assumptions.insert(
                    "a call that is not passed a pointer to the object (in RCX, RDX, R8 or R9) does not write it".into(),
                );
            }
            return Some(mem0);
        }
        let tkind = target.as_ref().map(|t| t.kind).unwrap_or("unknown");
        if tkind == "import" {
            if passed.is_some() {
                let l = self.lost(
                    Some(fx),
                    Some(o.va),
                    format!("passed to import {name}, which may write it"),
                );
                out.push(l);
            } else {
                self.assumptions
                    .insert("imports do not write the program's globals".into());
            }
            return Some(mem0);
        }
        let candidates: Vec<(u32, String, Option<String>)> = if o.op == "call" {
            match target
                .as_ref()
                .and_then(|t| t.va)
                .and_then(|v| self.db.pe.ptr_to_rva(v))
            {
                Some(r) => vec![(r, self.db.func_label(r), None)],
                None => Vec::new(),
            }
        } else {
            let site = Site {
                va: o.va,
                target: o.args[1],
                call: Some(o.id),
            };
            let ev = self.evidence(fx, &site, depth.min(2));
            if !matches!(ev.certainty, "certain" | "traced" | "family") || ev.targets.len() > 4 {
                let l = self.lost(
                    Some(fx),
                    Some(o.va),
                    format!(
                        "the indirect call may write it ({}, {} candidate target(s))",
                        ev.certainty,
                        ev.targets.len()
                    ),
                );
                out.push(l);
                return Some(mem0);
            }
            ev.targets
                .iter()
                .map(|t| {
                    (
                        t.func_rva,
                        t.func.clone(),
                        Some(format!(
                            "if the call dispatches to {} ({})",
                            t.func, ev.certainty
                        )),
                    )
                })
                .collect()
        };
        if global && passed.is_none() {
            // Only callees that write the global (by its address) within a few levels matter.
            let writes: Vec<_> = candidates
                .iter()
                .filter(|c| self.closure_writes(c.0, loc))
                .cloned()
                .collect();
            if writes.is_empty() {
                self.assumptions.insert(
                    "a callee that does not write a global by its address within 4 call levels does not write it".into(),
                );
                return Some(mem0);
            }
        }
        if depth == 0 {
            let l = self.lost(
                Some(fx),
                Some(o.va),
                format!("{name} may write it; not followed (depth limit)"),
            );
            out.push(l);
            return Some(mem0);
        }
        let mut reaches = false;
        for (crva, cname, cond) in candidates {
            let callee_loc = match passed {
                Some((p, rel)) => Loc {
                    key: Key::Input(p.into()),
                    off: rel,
                    bytes: loc.bytes,
                },
                None => loc.clone(),
            };
            let (sources, unchanged) = self.within(Ctx::Call(fx.clone(), o.va, false), |t| {
                t.summarize(crva, &callee_loc, depth - 1)
            });
            reaches |= unchanged;
            if !sources.is_empty() {
                let mut c = self.node(
                    "callee",
                    format!("written inside {cname}"),
                    Some(fx),
                    Some(o.va),
                );
                c.children = sources;
                c.condition = cond;
                out.push(c);
            }
        }
        if reaches { Some(mem0) } else { None }
    }

    /// Where `callee` writes `loc` (in its own terms) before returning, and whether some path
    /// returns without writing it.
    fn summarize(&mut self, callee: u32, loc: &Loc, depth: u32) -> (Vec<Node>, bool) {
        let fx = match self.lift(callee) {
            Ok(f) => f,
            Err(e) => {
                let l = self.lost(
                    None,
                    None,
                    format!("cannot lift {}: {e}", self.db.func_label(callee)),
                );
                return (vec![l], true);
            }
        };
        if let Some(reg) = loc.key.input()
            && !fx.inputs.contains_key(reg) {
                return (Vec::new(), true);
            }
        let mut sources = Vec::new();
        let saved = std::mem::replace(&mut self.unchanged_hit, false);
        let exits: Vec<(u64, &'static str, Option<u32>, String)> =
            fx.f.blocks
                .iter()
                .filter_map(|b| match &b.term {
                    Term::Return { va, state } => {
                        Some((*va, "return", state.get("mem").copied(), String::new()))
                    }
                    Term::TailCall { va, state, target } => Some((
                        *va,
                        "tail",
                        state.get("mem").copied(),
                        target.name.clone().unwrap_or_default(),
                    )),
                    Term::Indirect { va, state, .. } => {
                        Some((*va, "indirect", state.get("mem").copied(), String::new()))
                    }
                    _ => None,
                })
                .collect();
        for (va, kind, mem, what) in exits {
            let Some(mem) = mem else { continue };
            if kind != "return" {
                let l = self.lost(
                    Some(&fx),
                    Some(va),
                    if kind == "tail" {
                        format!("tail call to {what} may write it (not followed)")
                    } else {
                        "an unresolved indirect jump leaves the function".into()
                    },
                );
                sources.push(l);
            }
            let (nodes, notes) = self.mem(&fx, mem, loc, depth, true);
            for mut n in nodes {
                if n.kind == "unchanged" {
                    continue;
                }
                if !notes.is_empty() {
                    n.notes.extend(notes.clone());
                }
                n.condition = Some(match n.condition.take() {
                    Some(c) => format!("{} returns at 0x{va:x}; {c}", fx.name),
                    None => format!("{} returns at 0x{va:x}", fx.name),
                });
                sources.push(n);
            }
        }
        let unchanged = std::mem::replace(&mut self.unchanged_hit, saved);
        (sources, unchanged)
    }

    /// Some function within 4 direct-call levels of `root` writes `loc` (an absolute address)
    /// by its address, or takes an address it may write through.
    fn closure_writes(&self, root: u32, loc: &Loc) -> bool {
        let Key::Abs = loc.key else { return true };
        let Some(rva) = self.db.pe.ptr_to_rva(loc.off as u64) else {
            return false;
        };
        let mut writers: HashSet<u32> = self
            .db
            .conn
            .prepare_cached(
                "SELECT DISTINCT from_func FROM xrefs WHERE kind='write' AND to_rva>=?1 AND to_rva<?2 AND from_func IS NOT NULL",
            )
            .and_then(|mut st| {
                st.query_map([rva.saturating_sub(8), rva + loc.bytes], |r| r.get(0))
                    .map(|it| it.flatten().collect())
            })
            .unwrap_or_default();
        writers.extend(
            self.address_takers(rva, loc.bytes)
                .0
                .into_iter()
                .map(|t| t.1),
        );
        if writers.is_empty() {
            return false;
        }
        let mut seen = HashSet::new();
        let mut frontier = vec![root];
        for _ in 0..4 {
            let mut next = Vec::new();
            for f in frontier {
                if !seen.insert(f) || seen.len() > 512 {
                    continue;
                }
                if writers.contains(&f) {
                    return true;
                }
                for (c, k) in self.db.callees(f, true).unwrap_or_default() {
                    if k == "call" || k == "jmp" {
                        next.push(c);
                    }
                }
            }
            frontier = next;
        }
        false
    }

    /// `loc` was not written in `fx` before the read: where the function got it from.
    fn entry_mem(&mut self, fx: &Rc<Lifted>, loc: &Loc, depth: u32) -> Node {
        let db = self.db;
        match &loc.key {
            Key::Abs => {
                let va = loc.off as u64;
                let Some(rva) = db.pe.ptr_to_rva(va) else {
                    return self.lost(
                        Some(fx),
                        None,
                        format!("absolute address 0x{va:x} outside the image"),
                    );
                };
                let writable = db
                    .pe
                    .section_for_rva(rva)
                    .is_some_and(|s| s.characteristics & 0x8000_0000 != 0);
                let value = image_value(db, rva, loc.bytes);
                if !writable {
                    return self.node(
                        "image",
                        format!(
                            "{} in read-only {} = {value}",
                            db.data_label(rva),
                            section_name(db, rva)
                        ),
                        Some(fx),
                        None,
                    );
                }
                let mut n = self.node(
                    "global",
                    format!(
                        "global {} ({} bytes), not written in {} before the read",
                        db.data_label(rva),
                        loc.bytes,
                        fx.name
                    ),
                    Some(fx),
                    None,
                );
                let init = self.node(
                    "initial",
                    format!("initial value in the image: {value}"),
                    None,
                    None,
                );
                n.children.push(init);
                self.global_writers(rva, loc, depth, &mut n);
                n
            }
            k if k.abs_rooted() => {
                let mut n = self.node(
                    "field",
                    format!(
                        "{} of a global object, not written in {} before the read",
                        key_text(db, k, loc.off),
                        fx.name
                    ),
                    Some(fx),
                    None,
                );
                self.global_object_writers(loc, depth, &mut n);
                n
            }
            k if k.stack() => {
                if loc.off < 8 {
                    return self.lost(
                        Some(fx),
                        None,
                        format!(
                            "a local of {} that is not written before this point (uninitialized, or written through a pointer the trace does not follow)",
                            fx.name
                        ),
                    );
                }
                let mut n = self.node(
                    "param",
                    format!(
                        "stack argument at [RSP+{}] on entry to {}",
                        hex(loc.off),
                        fx.name
                    ),
                    Some(fx),
                    None,
                );
                let l2 = loc.clone();
                self.callers_into(fx, depth, &mut n, |t, caller, args, _, depth| {
                    match (args.get("mem"), args.get("RSP")) {
                        (Some(&m), Some(&rsp)) => {
                            let (k, o) = t.norm(caller, rsp, depth);
                            let cl = Loc {
                                key: k,
                                off: o + l2.off,
                                bytes: l2.bytes,
                            };
                            let (ch, notes) = t.mem(caller, m, &cl, depth, false);
                            group(t, caller, ch, notes)
                        }
                        _ => t.lost(Some(caller), None, "no memory state at the call"),
                    }
                });
                n
            }
            k if k.input().is_some() && !k.has_val() => {
                let reg = k.input().unwrap().to_string();
                let mut n = self.node(
                    "field",
                    format!("{} on entry to {}", key_text(db, k, loc.off), fx.name),
                    Some(fx),
                    None,
                );
                if !PARAMS[..4].contains(&reg.as_str()) {
                    let l = self.lost(
                        Some(fx),
                        None,
                        format!("object in {reg} (not a parameter register)"),
                    );
                    n.children.push(l);
                    return n;
                }
                if matches!(k, Key::Load(..)) {
                    self.assumptions.insert(
                        "a pointer read from a field points at the same object wherever that field is read".into(),
                    );
                }
                let l2 = loc.clone();
                self.callers_into(fx, depth, &mut n, |t, caller, args, _, depth| {
                    let (Some(&m), Some(&p)) = (args.get("mem"), args.get(reg.as_str())) else {
                        return t.lost(Some(caller), None, "no memory state at the call");
                    };
                    let (pk, poff) = t.norm(caller, p, depth);
                    let Some((k2, base)) = l2.key.subst(&reg, &pk, poff) else {
                        return t.lost(Some(caller), None, "cannot map the object into the caller");
                    };
                    let cl = Loc {
                        key: k2,
                        off: l2.off + base,
                        bytes: l2.bytes,
                    };
                    let (ch, notes) = t.mem(caller, m, &cl, depth, false);
                    group(t, caller, ch, notes)
                });
                n
            }
            _ => {
                let mut n = self.lost(
                    Some(fx),
                    None,
                    format!(
                        "{} is not written in {} before the read; the object comes from inside the function",
                        self.key_in(fx, &loc.key, loc.off),
                        fx.name
                    ),
                );
                if let Key::Val(v) = loc.key
                    && depth > 0 {
                        let mut p =
                            self.node("pointer", "the object pointer".into(), Some(fx), None);
                        let w = fx.width(v);
                        let c = self.val(fx, v, 0, w, depth - 1);
                        p.children.push(c);
                        n.notes
                            .push("see the object pointer's sources below".into());
                        n.children.push(p);
                        // The lost reason stays visible through the note.
                        n.kind = "lost";
                    }
                n
            }
        }
    }

    /// Every store to the global at `rva` (by address), traced in its function.
    fn global_writers(&mut self, rva: u32, loc: &Loc, depth: u32, n: &mut Node) {
        let db = self.db;
        let rows: Vec<(u32, u32)> = db
            .conn
            .prepare_cached(
                "SELECT from_rva, from_func FROM xrefs WHERE kind='write' AND to_rva>=?1 AND to_rva<?2 AND from_func IS NOT NULL ORDER BY from_rva",
            )
            .and_then(|mut st| {
                st.query_map([rva.saturating_sub(31), rva + loc.bytes], |r| Ok((r.get(0)?, r.get(1)?)))
                    .map(|it| it.flatten().collect())
            })
            .unwrap_or_default();
        let (takers, in_data) = self.address_takers(rva, loc.bytes);
        self.data_pointers(in_data, "writes", &mut n.children);
        if depth == 0 {
            if !rows.is_empty() || !takers.is_empty() {
                let l = self.lost(
                    None,
                    None,
                    format!(
                        "{} writer(s) and {} address-taking site(s) not followed (depth limit)",
                        rows.len(),
                        takers.len()
                    ),
                );
                n.children.push(l);
            }
            return;
        }
        if rows.len() > self.opts.max_callers {
            let l = self.lost(
                None,
                None,
                format!(
                    "{} writes; following the first {}",
                    rows.len(),
                    self.opts.max_callers
                ),
            );
            n.children.push(l);
        }
        let mut direct = HashSet::new();
        for (site, func) in rows.into_iter().take(self.opts.max_callers) {
            let va = db.va(site);
            direct.insert(va);
            let Ok(wf) = self.lift(func) else { continue };
            let store =
                wf.f.blocks
                    .iter()
                    .flat_map(|b| b.ops.iter())
                    .find(|o| o.va == va && o.op == "store")
                    .cloned();
            let Some(s) = store else { continue };
            if let Some(c) = self.writer(&wf, &s, loc, depth) {
                n.children.push(c);
            }
        }
        self.pointer_writers(&takers, loc, &direct, depth, n);
    }

    /// The store `s` in `wf` as a writer of `loc` (with the condition under which it runs), or
    /// `None` when it does not touch `loc`.
    fn writer(
        &mut self,
        wf: &Rc<Lifted>,
        s: &crate::ir::Op,
        loc: &Loc,
        depth: u32,
    ) -> Option<Node> {
        let (k, off) = self.norm(wf, s.args[1], depth);
        let n2 = s.bytes.unwrap_or(0) as i64;
        let mut c = match self.relate(wf, loc, &k, off, n2) {
            Rel::Covers => {
                let mut c = self.node(
                    "stored",
                    format!("stored to {}", self.key_in(wf, &k, off)),
                    Some(wf),
                    Some(s.va),
                );
                let lo = ((loc.off - off) * 8) as u32;
                let v = self.val(wf, s.args[2], lo, loc.bytes * 8, depth - 1);
                c.children.push(v);
                c
            }
            Rel::Disjoint => return None,
            _ => self.lost(Some(wf), Some(s.va), "a store that overlaps part of it"),
        };
        c.condition = Some(self.site_condition(wf, s.va, "written by"));
        Some(c)
    }

    /// `if <what> <function> at 0x<va>[, which runs if ...]`.
    fn site_condition(&self, fx: &Lifted, va: u64, what: &str) -> String {
        match self.block_condition(fx, va) {
            Some(bc) => format!("if {what} {} at 0x{va:x}, which runs {bc}", fx.name),
            None => format!("if {what} {} at 0x{va:x}", fx.name),
        }
    }

    /// Code that takes an address at most 4 KiB below the end of `[rva, rva+bytes)`, where a
    /// pointer into it may start (the reach of [`points_into`]): `(site, function)`, nearest
    /// address first, and the pointers in data to the location itself and to below it.
    fn address_takers(&self, rva: u32, bytes: u32) -> (Vec<(u32, u32)>, (usize, usize)) {
        let rows: Vec<(u32, Option<u32>, u32)> = self
            .db
            .conn
            .prepare_cached(
                "SELECT from_rva, from_func, to_rva FROM xrefs WHERE to_rva>=?1 AND to_rva<?2 AND kind IN ('lea','imm','ptr') ORDER BY to_rva DESC, from_rva",
            )
            .and_then(|mut st| {
                st.query_map([rva.saturating_sub(0xfff), rva + bytes.max(1)], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .map(|it| it.flatten().collect())
            })
            .unwrap_or_default();
        let data = |near: bool| {
            rows.iter()
                .filter(|r| r.1.is_none() && (r.2 >= rva) == near)
                .count()
        };
        let in_data = (data(true), data(false));
        (
            rows.into_iter()
                .filter_map(|(s, f, _)| Some((s, f?)))
                .collect(),
            in_data,
        )
    }

    /// Report pointers in data: to the location itself (lost), and to below it (assumed not to
    /// reach it).
    fn data_pointers(&mut self, (near, far): (usize, usize), what: &str, out: &mut Vec<Node>) {
        if near > 0 {
            let l = self.lost(
                None,
                None,
                format!("{near} pointer(s) to it sit in data; {what} through them are not traced"),
            );
            out.push(l);
        }
        if far > 0 {
            self.assumptions.insert(format!(
                "pointers in data to addresses below a global do not reach it ({what} through them are not traced)"
            ));
        }
    }

    /// Whether a pointer `rel` bytes below `loc` points at `loc` itself rather than at an
    /// object starting below it.
    fn at_loc(rel: i64) -> bool {
        rel <= 0
    }

    /// Whether `callee`, given a pointer in `reg` that is `rel` bytes below the location,
    /// accesses `[rel, rel+bytes)` through it with a store (`write`) or load: `None` when
    /// struct-access cannot see every use of the pointer (3 call levels, 1 loaded field).
    fn callee_touches(
        &mut self,
        callee: u32,
        reg: &'static str,
        rel: i64,
        bytes: u32,
        write: bool,
    ) -> Option<bool> {
        let db = self.db;
        let sa = self
            .accesses
            .entry((callee, reg))
            .or_insert_with(|| {
                let opts = occam_bin::StructAccessOptions {
                    reg: reg.to_ascii_lowercase(),
                    depth: 3,
                    deref: 1,
                    max_accesses: 0,
                    max_functions: 64,
                };
                db.struct_access(callee, &opts)
                    .ok()
                    .filter(|sa| sa.complete)
                    .map(Rc::new)
            })
            .clone()?;
        let kinds: &[&str] = if write {
            &["store", "rmw"]
        } else {
            &["load", "rmw"]
        };
        Some(sa.fields.iter().any(|f| {
            !f.field.starts_with('[')
                && f.access.iter().any(|a| kinds.contains(&a.as_str()))
                && f.offset < rel + bytes as i64
                && f.offset + f.widths.iter().copied().max().unwrap_or(8) as i64 > rel
        }))
    }

    /// Whether to follow call `o`, which is given a pointer in `reg` that is `rel` bytes below
    /// the location: not when struct-access shows the callee never reaches it, and, for a
    /// pointer to an object starting below the location, only when it shows that it does.
    fn follow_passed(
        &mut self,
        o: &crate::ir::Op,
        reg: &'static str,
        rel: i64,
        bytes: u32,
        write: bool,
    ) -> bool {
        let direct = o
            .target
            .as_ref()
            .filter(|t| o.op == "call" && t.kind == "direct")
            .and_then(|t| t.va)
            .and_then(|v| self.db.pe.ptr_to_rva(v));
        let touches = direct.and_then(|t| self.callee_touches(t, reg, rel, bytes, write));
        match touches {
            Some(t) => t,
            None if Self::at_loc(rel) => true,
            None => {
                self.assumptions.insert(
                    "a call given a pointer to an object below a global, whose accesses through it cannot all be seen, does not reach the global".into(),
                );
                false
            }
        }
    }

    /// The distinct functions of `takers`, nearest first, up to the search cap (with a lost
    /// node in `n` past it).
    fn taker_funcs(&mut self, takers: &[(u32, u32)], n: &mut Vec<Node>) -> Vec<u32> {
        let mut funcs: Vec<u32> = Vec::new();
        for &(_, f) in takers {
            if !funcs.contains(&f) {
                funcs.push(f);
            }
        }
        let cap = self.opts.max_callers * 4;
        if funcs.len() > cap {
            let l = self.lost(
                None,
                None,
                format!(
                    "{} functions take an address in it or up to 4 KiB below it; searched the {cap} nearest",
                    funcs.len()
                ),
            );
            n.push(l);
            funcs.truncate(cap);
        }
        funcs
    }

    /// The parameter register of call `o` that carries a pointer into `loc`, with `loc`'s offset
    /// from it.
    fn passed_pointer(
        &mut self,
        fx: &Rc<Lifted>,
        o: &crate::ir::Op,
        loc: &Loc,
        depth: u32,
    ) -> Option<(&'static str, i64)> {
        let first = if o.op == "call_indirect" { 3 } else { 2 };
        for (i, p) in ["RCX", "RDX", "R8", "R9"].into_iter().enumerate() {
            let Some(&v) = o.args.get(first + i) else {
                break;
            };
            let (k, off) = self.norm(fx, v, depth);
            if k == loc.key && points_into(&k, loc.off - off) {
                return Some((p, loc.off - off));
            }
        }
        None
    }

    /// An access through `[k+off]` where `k` is a computed index and `off` is the absolute
    /// `loc` itself: an indexed access that may reach it. One based below `loc` (an array
    /// that may extend to it) is assumed not to.
    fn indexed_into(&mut self, k: &Key, off: i64, loc: &Loc) -> bool {
        if !matches!(k, Key::Val(_))
            || loc.key != Key::Abs
            || !points_into(&Key::Abs, loc.off - off)
        {
            return false;
        }
        if Self::at_loc(loc.off - off) {
            return true;
        }
        self.assumptions.insert(
            "an indexed access based below a global (an array that may extend to it) does not reach it".into(),
        );
        false
    }

    /// Where `fx` lets a pointer into the absolute `loc` out of its sight: stored to memory,
    /// returned, or passed to a tail call or unresolved jump.
    fn pointer_escapes(&mut self, fx: &Rc<Lifted>, loc: &Loc, depth: u32) -> Vec<Node> {
        let mut out = Vec::new();
        let into = |t: &mut Self, v: u32| {
            let (k, off) = t.norm(fx, v, depth);
            if k != Key::Abs || fx.width(v) != 64 || !points_into(&k, loc.off - off) {
                return false;
            }
            if Self::at_loc(loc.off - off) {
                return true;
            }
            t.assumptions.insert(
                "a copy of a pointer to an object below a global (stored, returned or passed on) does not reach the global".into(),
            );
            false
        };
        let stores: Vec<(u64, u32)> =
            fx.f.blocks
                .iter()
                .flat_map(|b| b.ops.iter())
                .filter(|o| o.op == "store")
                .map(|o| (o.va, o.args[2]))
                .collect();
        for (va, v) in stores {
            if into(self, v) {
                let l = self.lost(
                    Some(fx),
                    Some(va),
                    "a pointer to it is stored to memory here; accesses through that copy are not traced",
                );
                out.push(l);
            }
        }
        let exits: Vec<(u64, &'static str, Vec<u32>)> =
            fx.f.blocks
                .iter()
                .filter_map(|b| match &b.term {
                    Term::Return { va, state } => Some((
                        *va,
                        "returned",
                        state.get("RAX").copied().into_iter().collect(),
                    )),
                    Term::TailCall { va, state, .. } | Term::Indirect { va, state, .. } => Some((
                        *va,
                        "passed to a tail call or unresolved jump",
                        PARAMS[..4]
                            .iter()
                            .filter_map(|p| state.get(*p).copied())
                            .collect(),
                    )),
                    _ => None,
                })
                .collect();
        for (va, how, vs) in exits {
            if vs.into_iter().any(|v| into(self, v)) {
                let l = self.lost(
                    Some(fx),
                    Some(va),
                    format!("a pointer to it is {how} here; accesses through it are not traced"),
                );
                out.push(l);
            }
        }
        out
    }

    /// Writes to the absolute `loc` through pointers formed in the functions of `takers`:
    /// stores through them, callees given them, indexed stores, and copies that escape. Stores
    /// at `skip` were already listed.
    fn pointer_writers(
        &mut self,
        takers: &[(u32, u32)],
        loc: &Loc,
        skip: &HashSet<u64>,
        depth: u32,
        n: &mut Node,
    ) {
        for f in self.taker_funcs(takers, &mut n.children) {
            let wf = match self.lift(f) {
                Ok(wf) => wf,
                Err(e) => {
                    let l = self.lost(
                        None,
                        None,
                        format!(
                            "cannot lift {}, which takes its address: {e}",
                            self.db.func_label(f)
                        ),
                    );
                    n.children.push(l);
                    continue;
                }
            };
            let ops: Vec<crate::ir::Op> =
                wf.f.blocks
                    .iter()
                    .flat_map(|b| b.ops.iter())
                    .cloned()
                    .collect();
            for o in &ops {
                match o.op {
                    "store" if !skip.contains(&o.va) => {
                        let (k, off) = self.norm(&wf, o.args[1], depth);
                        if k == Key::Abs {
                            if let Some(c) = self.writer(&wf, o, loc, depth) {
                                n.children.push(c);
                            }
                        } else if self.indexed_into(&k, off, loc) {
                            let l = self.lost(
                                Some(&wf),
                                Some(o.va),
                                "an indexed store into the object holding it, which may write it",
                            );
                            n.children.push(l);
                        }
                    }
                    "call" | "call_indirect" => {
                        let Some((reg, rel)) = self.passed_pointer(&wf, o, loc, depth) else {
                            continue;
                        };
                        if !self.follow_passed(o, reg, rel, loc.bytes, true) {
                            continue;
                        }
                        let mut out = Vec::new();
                        self.call_effect(&wf, o, loc, depth - 1, false, &mut out);
                        let at = self.site_condition(&wf, o.va, "passed by");
                        for mut c in out {
                            c.condition = Some(match c.condition.take() {
                                Some(inner) => format!("{at}; {inner}"),
                                None => at.clone(),
                            });
                            n.children.push(c);
                        }
                    }
                    _ => {}
                }
            }
            let esc = self.pointer_escapes(&wf, loc, depth);
            n.children.extend(esc);
        }
    }

    /// Stores to a field of an object reached from a global pointer, in the functions that read
    /// that global.
    fn global_object_writers(&mut self, loc: &Loc, depth: u32, n: &mut Node) {
        let db = self.db;
        let mut root = &loc.key;
        let mut gva = None;
        while let Key::Load(k, o, _) = root {
            if **k == Key::Abs {
                gva = Some(*o);
            }
            root = k;
        }
        let Some(rva) = gva.and_then(|g| db.pe.ptr_to_rva(g as u64)) else {
            let l = self.lost(None, None, "no global root");
            n.children.push(l);
            return;
        };
        if depth == 0 {
            let l = self.lost(None, None, "writers not searched (depth limit)");
            n.children.push(l);
            return;
        }
        let funcs: Vec<u32> = db
            .conn
            .prepare_cached(
                "SELECT DISTINCT from_func FROM xrefs WHERE to_rva=?1 AND kind IN ('read','write') AND from_func IS NOT NULL ORDER BY from_func",
            )
            .and_then(|mut st| st.query_map([rva], |r| r.get(0)).map(|it| it.flatten().collect()))
            .unwrap_or_default();
        let cap = self.opts.max_callers * 4;
        if funcs.len() > cap {
            let l = self.lost(
                None,
                None,
                format!(
                    "{} functions read {}; searched the first {cap} for writes",
                    funcs.len(),
                    db.data_label(rva)
                ),
            );
            n.children.push(l);
        }
        let mut found = 0usize;
        for f in funcs.into_iter().take(cap) {
            let Ok(wf) = self.lift(f) else { continue };
            let stores: Vec<crate::ir::Op> =
                wf.f.blocks
                    .iter()
                    .flat_map(|b| b.ops.iter())
                    .filter(|o| o.op == "store")
                    .cloned()
                    .collect();
            for s in stores {
                let (k, _) = self.norm(&wf, s.args[1], depth);
                if k != loc.key {
                    continue;
                }
                if let Some(c) = self.writer(&wf, &s, loc, depth) {
                    n.children.push(c);
                    found += 1;
                }
            }
        }
        let l = self.lost(
            None,
            None,
            format!(
                "only functions that read {} directly were searched ({found} write(s) found); writes through other copies of the pointer are not traced",
                db.data_label(rva)
            ),
        );
        n.children.push(l);
    }

    // -----------------------------------------------------------------------------------------
    // Conditions and expressions

    /// The branch that decides whether the instruction at `va` runs, as text (when its block
    /// has a single predecessor chain up to a branch).
    fn block_condition(&self, fx: &Lifted, va: u64) -> Option<String> {
        let b = fx.f.blocks.iter().find(|b| {
            b.instructions.iter().any(|i| i.va == va) || b.ops.iter().any(|o| o.va == va)
        })?;
        match b.preds.as_slice() {
            [p] => self.edge_condition(fx, *p, b.id),
            _ => None,
        }
    }

    /// The branch that sends control from block `pred` toward `succ`, as text.
    fn edge_condition(&self, fx: &Lifted, pred: u32, succ: u32) -> Option<String> {
        let mut cur = pred;
        let mut child = succ;
        for _ in 0..8 {
            let b = fx.block(cur)?;
            match &b.term {
                Term::Branch {
                    va,
                    cond,
                    then,
                    els,
                } if then != els => {
                    let c = if *then == child {
                        self.render_cond(fx, *cond, false)
                    } else if *els == child {
                        self.render_cond(fx, *cond, true)
                    } else {
                        return None;
                    };
                    return Some(format!("if {c} (0x{va:x})"));
                }
                Term::Switch { va, cases, .. } => {
                    let ks: Vec<String> = cases
                        .iter()
                        .enumerate()
                        .filter(|(_, c)| c.block == child)
                        .map(|(k, _)| k.to_string())
                        .collect();
                    if ks.is_empty() {
                        return None;
                    }
                    let which = if ks.len() == 1 {
                        format!("case {}", ks[0])
                    } else {
                        format!("cases {}", ks.join(", "))
                    };
                    return Some(format!("if the switch at 0x{va:x} takes {which}"));
                }
                _ if b.preds.len() == 1 => {
                    child = cur;
                    cur = b.preds[0];
                }
                _ => return None,
            }
        }
        None
    }

    /// A branch condition (negated when `neg`), with `!` and comparisons folded together.
    fn render_cond(&self, fx: &Lifted, v: u32, neg: bool) -> String {
        if let Some(o) = fx.op(v) {
            if o.op == "bool_not" {
                return self.render_cond(fx, o.args[0], !neg);
            }
            if neg {
                let flip = match o.op {
                    "eq" => Some("!="),
                    "ne" => Some("=="),
                    "ult" => Some(">=u"),
                    "ule" => Some(">u"),
                    "slt" => Some(">=s"),
                    "sle" => Some(">s"),
                    _ => None,
                };
                if let Some(sym) = flip {
                    return format!(
                        "({} {sym} {})",
                        self.render(fx, o.args[0], 6),
                        self.render(fx, o.args[1], 6)
                    );
                }
                return format!("not {}", self.render(fx, v, 7));
            }
        }
        let r = self.render(fx, v, 7);
        if neg { format!("not {r}") } else { r }
    }

    fn render(&self, fx: &Lifted, v: u32, depth: u32) -> String {
        if depth == 0 {
            return "…".into();
        }
        match fx.defs.get(&v) {
            Some(Def::Const(Some(c))) => {
                if *c < 10 {
                    c.to_string()
                } else {
                    format!("0x{c:x}")
                }
            }
            Some(Def::Const(None)) => "<wide>".into(),
            Some(Def::Input(l)) => pretty_loc(l),
            Some(Def::Phi(b, k)) => format!(
                "{}@0x{:x}",
                pretty_loc(&fx.f.blocks[*b].phis[*k].loc),
                fx.f.blocks[*b].start_va
            ),
            Some(Def::Op(b, k)) => {
                let o = &fx.f.blocks[*b].ops[*k];
                self.render_op(fx, o, depth)
            }
            None => format!("%{v}"),
        }
    }

    fn render_op(&self, fx: &Lifted, o: &crate::ir::Op, depth: u32) -> String {
        let r = |i: usize| -> String {
            o.args
                .get(i)
                .map(|&a| self.render(fx, a, depth - 1))
                .unwrap_or_default()
        };
        let infix = |sym: &str| format!("({} {sym} {})", r(0), r(1));
        match o.op {
            "load" => {
                let a = o.args[1];
                let (k, off) = norm_pure(fx, a);
                let addr = match k {
                    Some(Key::Abs) => format!("[{}]", key_text(self.db, &Key::Abs, off)),
                    Some(k) => key_text(self.db, &k, off),
                    None => format!("[{}]", r(1)),
                };
                format!("u{}{}", o.bytes.unwrap_or(0) * 8, addr)
            }
            "eq" => {
                // `x & x == 0` is `x == 0`.
                infix("==")
            }
            "ne" => infix("!="),
            "ult" => infix("<u"),
            "ule" => infix("<=u"),
            "slt" => infix("<s"),
            "sle" => infix("<=s"),
            "add" | "sub" if o.args.len() == 2 && fx.konst(o.args[1]) == Some(0) => r(0),
            "add" => infix("+"),
            "sub" => infix("-"),
            "mul" => infix("*"),
            "and" | "or" if o.args.len() == 2 && (o.args[0] == o.args[1] || r(0) == r(1)) => r(0),
            "and" => infix("&"),
            "or" => infix("|"),
            "xor" => infix("^"),
            "shl" => infix("<<"),
            "lshr" => infix(">>"),
            "ashr" => infix(">>s"),
            "bool_and" => infix("&&"),
            "bool_or" => infix("||"),
            "bool_not" => format!("!{}", r(0)),
            "not" => format!("~{}", r(0)),
            "neg" => format!("-{}", r(0)),
            "zext" | "sext" | "bitcast" => r(0),
            "extract" => {
                let lo = o.lo.unwrap_or(0);
                let inner = r(0);
                if lo == 0 {
                    format!("{}({inner})", pretty_ty(o.ty))
                } else {
                    format!("{inner}[{lo}..{}]", lo + fx.width(o.id))
                }
            }
            "select" => format!("({} ? {} : {})", r(0), r(1), r(2)),
            "fcmp" => format!("fcmp_{}({}, {})", o.pred.unwrap_or("?"), r(0), r(1)),
            "call_def" => {
                let call = fx.op(o.args[0]);
                let what = call
                    .and_then(|c| c.target.as_ref())
                    .and_then(|t| t.name.clone().or_else(|| t.va.map(|v| format!("0x{v:x}"))))
                    .unwrap_or_else(|| format!("call@0x{:x}", call.map(|c| c.va).unwrap_or(0)));
                format!("{}({what})", pretty_loc(o.loc.as_deref().unwrap_or("?")))
            }
            _ => {
                let args: Vec<String> = (0..o.args.len()).map(r).collect();
                format!("{}({})", o.op, args.join(", "))
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Indirect calls

    /// The indirect call or jump at `va`.
    fn indirect_site(&self, fx: &Lifted, va: u64) -> Option<Site> {
        for b in &fx.f.blocks {
            for o in &b.ops {
                if o.va == va && o.op == "call_indirect" {
                    return Some(Site {
                        va,
                        target: o.args[1],
                        call: Some(o.id),
                    });
                }
            }
            if let Term::Indirect { va: v, target, .. } = &b.term
                && *v == va {
                    return Some(Site {
                        va,
                        target: *target,
                        call: None,
                    });
                }
        }
        None
    }

    fn evidence(&mut self, fx: &Rc<Lifted>, site: &Site, depth: u32) -> IcallEvidence {
        let key = (self.cx(fx).0, site.va, depth);
        if let Some(ev) = self.evidence_memo.get(&key) {
            return ev.clone();
        }
        self.in_evidence += 1;
        let ev = self.evidence_inner(fx, site, depth);
        self.in_evidence -= 1;
        self.evidence_memo.insert(key, ev.clone());
        ev
    }

    fn evidence_inner(&mut self, fx: &Rc<Lifted>, site: &Site, depth: u32) -> IcallEvidence {
        let db = self.db;
        let rva = db.pe.ptr_to_rva(site.va).unwrap_or(0);
        let insn = fx.insn_at(site.va).unwrap_or_default();
        let mut ev = IcallEvidence {
            rva,
            va: site.va,
            func: fx.name.clone(),
            func_rva: fx.rva,
            insn,
            shape: "pointer",
            slot: None,
            slot_offset: None,
            object: None,
            certainty: "unknown",
            targets: Vec::new(),
            total_targets: 0,
            reason: String::new(),
            trace: None,
        };
        let call = site.call.and_then(|c| fx.op(c)).cloned();
        if let Some(t) = call.as_ref().and_then(|c| c.target.as_ref())
            && t.kind == "import" {
                ev.shape = "import";
                ev.certainty = "certain";
                ev.reason = format!(
                    "through the import slot of {}",
                    t.name.clone().unwrap_or_default()
                );
                return ev;
            }
        // [vptr + slot*8] with vptr = [obj + o]
        let slot_load = fx.op(site.target).filter(|o| o.op == "load").cloned();
        let mut vptr: Option<(u32, u64)> = None;
        if let Some(l) = &slot_load {
            let (base, off) = norm_val(fx, l.args[1]);
            if let Some(b) = fx.op(base).filter(|o| o.op == "load" && o.bytes == Some(8))
                && off >= 0 && off % 8 == 0 && fx.konst(l.args[1]).is_none() {
                    let _ = b;
                    vptr = Some((base, off as u64));
                }
        }
        // A side trace with its own memo: its nodes are not part of the caller's tree.
        let save = self.opts.max_nodes;
        let saved_trunc = self.truncated;
        self.opts.max_nodes = self.next as usize + 160;
        let memo = std::mem::take(&mut self.memo);
        let memo_phi = std::mem::take(&mut self.memo_phi);
        let memo_call = std::mem::take(&mut self.memo_call);
        let memo_entry = std::mem::take(&mut self.memo_entry);
        let traced_val = vptr.map(|(b, _)| b).unwrap_or(site.target);
        let w = fx.width(traced_val);
        let trace = self.val(fx, traced_val, 0, w, depth);
        self.memo = memo;
        self.memo_phi = memo_phi;
        self.memo_call = memo_call;
        self.memo_entry = memo_entry;
        self.opts.max_nodes = save;
        self.truncated = saved_trunc;
        let mut consts: Vec<(u64, Vec<String>)> = Vec::new();
        let mut unresolved = 0usize;
        collect_constants(&trace, &mut Vec::new(), &mut consts, &mut unresolved);
        if let Some((vp, off)) = vptr {
            let slot = (off / 8) as u32;
            ev.shape = "vtable";
            ev.slot = Some(slot);
            ev.slot_offset = Some(off);
            let obj = fx.op(vp).map(|o| o.args[1]);
            ev.object = obj.map(|a| {
                let (k, o) = norm_pure(fx, a);
                match k {
                    Some(k) => format!("vptr at {}", key_text(db, &k, o)),
                    None => self.render(fx, a, 3),
                }
            });
            // Proven vtables.
            let mut targets: BTreeMap<u32, IcallTarget> = BTreeMap::new();
            let mut nonvt = 0usize;
            for (c, conds) in &consts {
                let Some(vt) = db.pe.ptr_to_rva(*c) else {
                    nonvt += 1;
                    continue;
                };
                match db.slot_of(vt, slot).ok().flatten() {
                    Some(st) => {
                        let e = targets.entry(st.func_rva).or_insert_with(|| IcallTarget {
                            func_rva: st.func_rva,
                            func: st.func.clone(),
                            vtables: Vec::new(),
                            total_vtables: 0,
                            conditions: Vec::new(),
                        });
                        if !e.vtables.iter().any(|v| v.rva == vt) {
                            e.vtables.push(IcallVtable {
                                rva: vt,
                                name: st.vtable.clone(),
                                source: st.source.clone(),
                                installed_by: Vec::new(),
                                total_installs: 0,
                            });
                        }
                        if !conds.is_empty() {
                            e.conditions.push(conds.join("; "));
                        }
                    }
                    None => {
                        // A constant that is no indexed vtable: read the slot from the image.
                        match db
                            .pe
                            .read_u64(vt + slot * 8)
                            .and_then(|p| db.pe.ptr_to_rva(p))
                            .filter(|&f| db.function_at(f).is_some())
                        {
                            Some(f) => {
                                let e = targets.entry(f).or_insert_with(|| IcallTarget {
                                    func_rva: f,
                                    func: db.func_label(f),
                                    vtables: Vec::new(),
                                    total_vtables: 0,
                                    conditions: Vec::new(),
                                });
                                if !conds.is_empty() {
                                    e.conditions.push(conds.join("; "));
                                }
                            }
                            None => nonvt += 1,
                        }
                    }
                }
            }
            let proven = !targets.is_empty();
            if proven {
                ev.targets = targets.into_values().collect();
                ev.certainty = if unresolved + nonvt > 0 {
                    "partial"
                } else if ev.targets.len() == 1 {
                    "certain"
                } else {
                    "traced"
                };
                ev.reason = format!(
                    "the vtable pointer was traced to {} vtable constant(s){}",
                    consts.len() - nonvt,
                    if unresolved + nonvt > 0 {
                        format!("; {} other path(s) unresolved", unresolved + nonvt)
                    } else {
                        String::new()
                    }
                );
            } else {
                // `this` of a virtual method: its family's vtables.
                let this_obj = obj
                    .and_then(|a| norm_pure(fx, a).0)
                    .is_some_and(|k| k == Key::Input("RCX".into()));
                let fam = if this_obj {
                    db.vtable_slots_of(fx.rva).unwrap_or_default()
                } else {
                    Vec::new()
                };
                let (list, certainty, reason) = if !fam.is_empty() {
                    let mut out = Vec::new();
                    for f in &fam {
                        if let Ok(Some(st)) = db.slot_of(f.vtable_rva, slot) {
                            out.push(st);
                        }
                    }
                    (
                        out,
                        "family",
                        format!(
                            "the object is `this` of {}, which is slot {} of {} vtable(s); the target is slot {slot} of those vtables (not proven)",
                            fx.name,
                            fam.iter()
                                .map(|f| f.slot.to_string())
                                .collect::<BTreeSet<_>>()
                                .into_iter()
                                .collect::<Vec<_>>()
                                .join("/"),
                            fam.len()
                        ),
                    )
                } else {
                    (
                        db.slot_targets(slot).unwrap_or_default(),
                        "any",
                        format!(
                            "the vtable pointer was not traced to a constant; every indexed vtable with a slot {slot}"
                        ),
                    )
                };
                let mut targets: BTreeMap<u32, IcallTarget> = BTreeMap::new();
                for st in list {
                    let e = targets.entry(st.func_rva).or_insert_with(|| IcallTarget {
                        func_rva: st.func_rva,
                        func: st.func.clone(),
                        vtables: Vec::new(),
                        total_vtables: 0,
                        conditions: Vec::new(),
                    });
                    e.vtables.push(IcallVtable {
                        rva: st.vtable_rva,
                        name: st.vtable.clone(),
                        source: st.source.clone(),
                        installed_by: Vec::new(),
                        total_installs: 0,
                    });
                }
                ev.targets = targets.into_values().collect();
                ev.certainty = if ev.targets.is_empty() {
                    "unknown"
                } else {
                    certainty
                };
                ev.reason = reason;
            }
        } else {
            // A code pointer: constants that are functions.
            let mut targets: BTreeMap<u32, IcallTarget> = BTreeMap::new();
            let mut other = 0usize;
            for (c, conds) in &consts {
                match db
                    .pe
                    .ptr_to_rva(*c)
                    .filter(|&f| db.function_at(f).is_some())
                {
                    Some(f) => {
                        let e = targets.entry(f).or_insert_with(|| IcallTarget {
                            func_rva: f,
                            func: db.func_label(f),
                            vtables: Vec::new(),
                            total_vtables: 0,
                            conditions: Vec::new(),
                        });
                        if !conds.is_empty() {
                            e.conditions.push(conds.join("; "));
                        }
                    }
                    None => other += 1,
                }
            }
            ev.targets = targets.into_values().collect();
            ev.certainty = match (ev.targets.len(), unresolved + other) {
                (0, _) => "unknown",
                (1, 0) => "certain",
                (_, 0) => "traced",
                _ => "partial",
            };
            ev.reason = if ev.targets.is_empty() {
                "the code pointer was not traced to a function constant".into()
            } else {
                format!(
                    "the code pointer was traced to {} function constant(s)",
                    ev.targets.len()
                )
            };
        }
        ev.trace = Some(trace);
        ev
    }

    // -----------------------------------------------------------------------------------------
    // Forward

    fn start_forward(&mut self, start: &Start) -> Result<(Node, String, u32)> {
        let depth = self.opts.depth;
        match start {
            Start::Site(rva) => {
                let fx = self.containing(*rva)?;
                let va = self.db.va(*rva);
                let op =
                    fx.f.blocks
                        .iter()
                        .flat_map(|b| b.ops.iter())
                        .find(|o| o.va == va && matches!(o.op, "load" | "store"))
                        .cloned();
                let Some(o) = op else {
                    bail!("the instruction at 0x{va:x} neither loads nor stores; use --reg");
                };
                if o.op == "load" {
                    let mut root = self.node(
                        "flows",
                        format!("value loaded at 0x{va:x}"),
                        Some(&fx),
                        Some(va),
                    );
                    root.children = self.uses(&fx, o.id, depth);
                    Ok((root, format!("value loaded at 0x{va:x}"), *rva))
                } else {
                    let (k, off) = self.norm(&fx, o.args[1], depth);
                    let loc = Loc {
                        key: k,
                        off,
                        bytes: o.bytes.unwrap_or(8),
                    };
                    let mut root = self.node(
                        "stored_to",
                        format!(
                            "stored to {} at 0x{va:x}",
                            self.key_in(&fx, &loc.key, loc.off)
                        ),
                        Some(&fx),
                        Some(va),
                    );
                    root.children = self.readers(&fx, o.id, &loc, depth);
                    Ok((root, format!("value stored at 0x{va:x}"), *rva))
                }
            }
            Start::Reg(rva, reg) => {
                let fx = self.containing(*rva)?;
                let va = self.db.va(*rva);
                let (loc, _, _) = reg_loc(reg)?;
                let v = self
                    .value_before(&fx, va, &loc)
                    .ok_or_else(|| anyhow::anyhow!("no value of {reg} reaches 0x{va:x}"))?;
                let mut root = self.node(
                    "flows",
                    format!("{reg} before 0x{va:x}"),
                    Some(&fx),
                    Some(va),
                );
                root.children = self.uses(&fx, v, depth);
                Ok((root, format!("{reg} before 0x{va:x}"), *rva))
            }
            Start::Ret(rva, float) => {
                let fx = self.lift(*rva).map_err(|e| anyhow::anyhow!(e))?;
                let loc = if *float { "ZMM0" } else { "RAX" };
                let mut root = self.node(
                    "returned",
                    format!("{} returned by {}", pretty_loc(loc), fx.name),
                    Some(&fx),
                    None,
                );
                root.children = self.follow_callers_ret(&fx, loc, depth);
                Ok((
                    root,
                    format!("return value of 0x{:x}", self.db.va(*rva)),
                    *rva,
                ))
            }
            Start::Global(rva, bytes) => {
                let db = self.db;
                let mut root = self.node(
                    "global",
                    format!("global {} ({bytes} bytes)", db.data_label(*rva)),
                    None,
                    None,
                );
                root.children = self.global_readers(*rva, *bytes, depth);
                Ok((root, format!("global {}", db.data_label(*rva)), *rva))
            }
        }
    }

    /// Every use of `v` in `fx`, followed onward.
    fn uses(&mut self, fx: &Rc<Lifted>, v: u32, depth: u32) -> Vec<Node> {
        let mut out = Vec::new();
        if self.over() {
            out.push(self.budget(fx));
            return out;
        }
        let cx = self.cx(fx);
        if !self.active.insert((cx, v)) {
            return out;
        }
        let key = (cx, v, u32::MAX, 0);
        if let Some(&id) = self.memo.get(&key) {
            out.push(self.seen(id));
            self.active.remove(&(cx, v));
            return out;
        }
        let mut users = users_of(fx, v);
        // An op that uses the value twice (`x * x`) is one use, except where the operand
        // position matters (stored value vs address, call arguments).
        let mut once = HashSet::new();
        users.retain(|(bi, w, _)| match w {
            Use::Op(k) => {
                let op = fx.f.blocks[*bi].ops[*k].op;
                matches!(op, "store" | "load" | "call" | "call_indirect") || once.insert((*bi, *k))
            }
            _ => true,
        });
        for (bi, which, idx) in users {
            if self.over() {
                out.push(self.budget(fx));
                break;
            }
            let b = &fx.f.blocks[bi];
            match which {
                Use::Phi(k) => {
                    let p = b.phis[k].clone();
                    out.extend(self.uses(fx, p.id, depth));
                }
                Use::Op(k) => {
                    let o = b.ops[k].clone();
                    match o.op {
                        "store" if idx == 2 => {
                            let (key, off) = self.norm(fx, o.args[1], depth);
                            let loc = Loc {
                                key,
                                off,
                                bytes: o.bytes.unwrap_or(8),
                            };
                            let mut n = self.node(
                                "stored_to",
                                format!("stored to {}", self.key_in(fx, &loc.key, loc.off)),
                                Some(fx),
                                Some(o.va),
                            );
                            n.children = self.readers(fx, o.id, &loc, depth);
                            out.push(n);
                        }
                        "store" | "load" => {
                            let n = self.node(
                                "address",
                                format!(
                                    "used as an address ({} {})",
                                    o.op,
                                    self.render_op(fx, &o, 3)
                                ),
                                Some(fx),
                                Some(o.va),
                            );
                            out.push(n);
                        }
                        "call" | "call_indirect" => {
                            let first = if o.op == "call_indirect" { 2 } else { 1 };
                            if o.op == "call_indirect" && idx == 1 {
                                let n = self.node(
                                    "call_target",
                                    "called indirectly".into(),
                                    Some(fx),
                                    Some(o.va),
                                );
                                out.push(n);
                                continue;
                            }
                            let regs = [
                                "RSP", "RCX", "RDX", "R8", "R9", "ZMM0", "ZMM1", "ZMM2", "ZMM3",
                            ];
                            let Some(reg) =
                                idx.checked_sub(first).and_then(|i| regs.get(i)).copied()
                            else {
                                continue;
                            };
                            if reg == "RSP" {
                                continue;
                            }
                            out.push(self.follow_callee(fx, &o, reg, depth));
                        }
                        "select" if idx == 0 => {
                            let n = self.node(
                                "branch",
                                format!("decides a select: {}", self.render_op(fx, &o, 3)),
                                Some(fx),
                                Some(o.va),
                            );
                            out.push(n);
                        }
                        "call_def" | "opaque_out" => {}
                        // Moves between widths and lanes carry the value unchanged.
                        "extract" | "zext" | "sext" | "bitcast" | "insert" | "concat" => {
                            out.extend(self.uses(fx, o.id, depth));
                        }
                        "opaque" => {
                            let l = self.lost(
                                Some(fx),
                                Some(o.va),
                                format!(
                                    "used by unmodeled {}",
                                    o.detail.clone().unwrap_or_default()
                                ),
                            );
                            out.push(l);
                        }
                        _ => {
                            let mut n = self.node(
                                if o.args.iter().filter(|&&x| fx.konst(x).is_none()).count() > 1 {
                                    "compute"
                                } else {
                                    "transform"
                                },
                                format!("{} = {}", pretty_ty(o.ty), self.render_op(fx, &o, 3)),
                                Some(fx),
                                Some(o.va),
                            );
                            n.children = self.uses(fx, o.id, depth);
                            if !n.children.is_empty()
                                || matches!(
                                    o.op,
                                    "eq" | "ne" | "ult" | "ule" | "slt" | "sle" | "fcmp"
                                )
                            {
                                out.push(n);
                            }
                        }
                    }
                }
                Use::Term => match &b.term {
                    Term::Branch { va, .. } => {
                        let n = self.node(
                            "branch",
                            format!("decides the branch at 0x{va:x}"),
                            Some(fx),
                            Some(*va),
                        );
                        out.push(n);
                    }
                    Term::Switch { va, cases, .. } => {
                        let n = self.node(
                            "branch",
                            format!(
                                "selects the case of the switch at 0x{va:x} ({} cases)",
                                cases.len()
                            ),
                            Some(fx),
                            Some(*va),
                        );
                        out.push(n);
                    }
                    Term::Return { va, state } => {
                        let locs: Vec<&String> = state
                            .iter()
                            .filter(|(_, x)| **x == v)
                            .map(|(l, _)| l)
                            .collect();
                        for l in locs {
                            if l == "RAX" || l == "ZMM0" {
                                let mut n = self.node(
                                    "returned",
                                    format!("returned in {} at 0x{va:x}", pretty_loc(l)),
                                    Some(fx),
                                    Some(*va),
                                );
                                n.children = self.follow_callers_ret(fx, l, depth);
                                out.push(n);
                            }
                        }
                    }
                    Term::TailCall { va, target, state } => {
                        let (va, target, state) = (*va, target.clone(), state.clone());
                        out.extend(self.follow_tail_callee(fx, va, &target, &state, v, depth));
                    }
                    Term::Indirect { va, .. } => {
                        let n =
                            self.lost(Some(fx), Some(*va), "reaches an unresolved indirect jump");
                        out.push(n);
                    }
                    _ => {}
                },
            }
        }
        self.active.remove(&(cx, v));
        if let Some(first) = out.first() {
            self.memo.insert(key, first.id);
        }
        out
    }

    /// `v` passed to a call in `reg`: follow it into the callee (or the candidates).
    fn follow_callee(&mut self, fx: &Rc<Lifted>, o: &crate::ir::Op, reg: &str, depth: u32) -> Node {
        let targets: Vec<(u32, Option<String>)> = if o.op == "call" {
            match o.target.as_ref() {
                Some(t) if t.kind == "import" => {
                    return self.node(
                        "external",
                        format!(
                            "passed in {} to import {}",
                            pretty_loc(reg),
                            t.name.clone().unwrap_or_default()
                        ),
                        Some(fx),
                        Some(o.va),
                    );
                }
                Some(t) => {
                    t.va.and_then(|v| self.db.pe.ptr_to_rva(v))
                        .map(|r| vec![(r, None)])
                        .unwrap_or_default()
                }
                None => Vec::new(),
            }
        } else {
            let site = Site {
                va: o.va,
                target: o.args[1],
                call: Some(o.id),
            };
            let ev = self.evidence(fx, &site, depth.min(2));
            if !matches!(ev.certainty, "certain" | "traced" | "family" | "partial")
                || ev.targets.len() > 4
            {
                return self.lost(
                    Some(fx),
                    Some(o.va),
                    format!(
                        "passed in {} to an indirect call ({}, {} candidates)",
                        pretty_loc(reg),
                        ev.certainty,
                        ev.targets.len()
                    ),
                );
            }
            ev.targets
                .iter()
                .map(|t| {
                    (
                        t.func_rva,
                        Some(format!(
                            "if the call dispatches to {} ({})",
                            t.func, ev.certainty
                        )),
                    )
                })
                .collect()
        };
        let mut n = self.node(
            "arg",
            format!("passed in {}", pretty_loc(reg)),
            Some(fx),
            Some(o.va),
        );
        if depth == 0 {
            let l = self.lost(Some(fx), Some(o.va), "callee not followed (depth limit)");
            n.children.push(l);
            return n;
        }
        for (t, cond) in targets {
            let Ok(callee) = self.lift(t) else { continue };
            let mut c = self.node(
                "param",
                format!("{} in {}", pretty_loc(reg), callee.name),
                Some(&callee),
                None,
            );
            c.condition = cond;
            match callee.inputs.get(reg).copied() {
                Some(iv) => {
                    c.children = self.within(Ctx::Call(fx.clone(), o.va, false), |t| {
                        t.uses(&callee, iv, depth - 1)
                    })
                }
                None => {
                    let u = self.node(
                        "unused",
                        format!("{} does not use {}", callee.name, pretty_loc(reg)),
                        Some(&callee),
                        None,
                    );
                    c.children.push(u);
                }
            }
            n.children.push(c);
        }
        n
    }

    /// `v`, passed in parameter registers to the function `fx` tail-calls at `va`, followed
    /// there; what that function returns goes to wherever `fx` returns.
    fn follow_tail_callee(
        &mut self,
        fx: &Rc<Lifted>,
        va: u64,
        target: &crate::ir::CallTarget,
        state: &BTreeMap<String, u32>,
        v: u32,
        depth: u32,
    ) -> Vec<Node> {
        let regs: Vec<&str> = PARAMS
            .iter()
            .copied()
            .filter(|p| state.get(*p) == Some(&v))
            .collect();
        let name = target.name.clone().unwrap_or_else(|| "?".into());
        if regs.is_empty() {
            return Vec::new();
        }
        let shown = regs
            .iter()
            .map(|r| pretty_loc(r))
            .collect::<Vec<_>>()
            .join(", ");
        if target.kind == "import" {
            return vec![self.node(
                "external",
                format!("passed in {shown} to tail-called import {name}"),
                Some(fx),
                Some(va),
            )];
        }
        let callee = target
            .va
            .filter(|_| target.kind == "direct")
            .and_then(|t| self.db.pe.ptr_to_rva(t));
        let Some(callee) = callee else {
            return vec![self.lost(
                Some(fx),
                Some(va),
                format!("passed in {shown} to a tail call with no known target"),
            )];
        };
        if depth == 0 {
            return vec![self.lost(
                Some(fx),
                Some(va),
                format!("passed in {shown} to tail-called {name}; not followed (depth limit)"),
            )];
        }
        let callee = match self.lift(callee) {
            Ok(c) => c,
            Err(e) => {
                return vec![self.lost(Some(fx), Some(va), format!("cannot lift {name}: {e}"))];
            }
        };
        let mut n = self.node(
            "arg",
            format!("passed in {shown} to tail-called {}", callee.name),
            Some(fx),
            Some(va),
        );
        // The callee returns to whoever `fx` returns to.
        let ret = match self.ctx.last() {
            Some(_) => None,
            None => Some(Ctx::Callers(fx.clone())),
        };
        for r in regs {
            let mut c = self.node(
                "param",
                format!("{} in {}", pretty_loc(r), callee.name),
                Some(&callee),
                None,
            );
            match callee.inputs.get(r).copied() {
                Some(iv) => {
                    c.children = match ret.clone() {
                        Some(ctx) => self.within(ctx, |t| t.uses(&callee, iv, depth - 1)),
                        None => self.uses(&callee, iv, depth - 1),
                    }
                }
                None => {
                    let u = self.node(
                        "unused",
                        format!("{} does not use {}", callee.name, pretty_loc(r)),
                        Some(&callee),
                        None,
                    );
                    c.children.push(u);
                }
            }
            n.children.push(c);
        }
        vec![n]
    }

    /// The value returned in `loc` by `fx`, followed in every caller (or the one it was
    /// entered from).
    fn follow_callers_ret(&mut self, fx: &Rc<Lifted>, loc: &str, depth: u32) -> Vec<Node> {
        let mut holder = self.node("callers", "callers".into(), Some(fx), None);
        let l = loc.to_string();
        self.callers_into(
            fx,
            depth,
            &mut holder,
            move |t, caller, _args, va, depth| {
                let site_defs: Vec<u32> = caller
                    .f
                    .blocks
                    .iter()
                    .flat_map(|b| b.ops.iter())
                    .filter(|o| o.op == "call_def" && o.loc.as_deref() == Some(l.as_str()))
                    .filter(|o| caller.op(o.args[0]).is_some_and(|c| c.va == va))
                    .map(|o| o.id)
                    .collect();
                let mut g = t.node(
                    "flows",
                    format!("{} after the call", pretty_loc(&l)),
                    Some(caller),
                    None,
                );
                for d in site_defs {
                    g.children.extend(t.uses(caller, d, depth));
                }
                g
            },
        );
        holder.children
    }

    /// Loads that read `loc` after the store `st` in `fx` (and in callees given the object),
    /// followed onward.
    fn readers(&mut self, fx: &Rc<Lifted>, st: u32, loc: &Loc, depth: u32) -> Vec<Node> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut work = vec![st];
        let mut exits = false;
        while let Some(m) = work.pop() {
            if !seen.insert(m) {
                continue;
            }
            if self.over() {
                out.push(self.budget(fx));
                break;
            }
            for (bi, which, idx) in users_of(fx, m) {
                let b = &fx.f.blocks[bi];
                match which {
                    Use::Phi(k) => work.push(b.phis[k].id),
                    Use::Term => exits = true,
                    Use::Op(k) => {
                        let o = b.ops[k].clone();
                        if idx != 0 {
                            continue;
                        }
                        match o.op {
                            "load" => {
                                let (k2, off2) = self.norm(fx, o.args[1], depth);
                                if let Rel::Covers | Rel::Partial =
                                    self.relate(fx, loc, &k2, off2, o.bytes.unwrap_or(0) as i64)
                                {
                                    let mut n = self.node(
                                        "read_by",
                                        format!("read back from {}", self.key_in(fx, &k2, off2)),
                                        Some(fx),
                                        Some(o.va),
                                    );
                                    n.children = self.uses(fx, o.id, depth);
                                    out.push(n);
                                } else if k2 == loc.key
                                    || matches!(
                                        self.relate(
                                            fx,
                                            loc,
                                            &k2,
                                            off2,
                                            o.bytes.unwrap_or(0) as i64
                                        ),
                                        Rel::Maybe
                                    )
                                {
                                    // A read of a neighbor: nothing to follow.
                                }
                            }
                            "store" => {
                                let (k2, off2) = self.norm(fx, o.args[1], depth);
                                match self.relate(fx, loc, &k2, off2, o.bytes.unwrap_or(0) as i64) {
                                    Rel::Covers => {
                                        let n = self.node(
                                            "overwritten",
                                            format!("overwritten at 0x{:x}", o.va),
                                            Some(fx),
                                            Some(o.va),
                                        );
                                        out.push(n);
                                    }
                                    _ => work.push(o.id),
                                }
                            }
                            "call" | "call_indirect" => {
                                let first = if o.op == "call_indirect" { 2 } else { 1 };
                                let regs = ["RCX", "RDX", "R8", "R9"];
                                let mut passed = None;
                                for (i, r) in regs.iter().enumerate() {
                                    if let Some(&a) = o.args.get(first + 1 + i) {
                                        let (k2, off2) = self.norm(fx, a, depth);
                                        if k2 == loc.key && points_into(&k2, loc.off - off2) {
                                            passed = Some((*r, loc.off - off2));
                                        }
                                    }
                                }
                                if let Some((reg, rel)) = passed {
                                    out.push(
                                        self.callee_readers(fx, &o, reg, rel, loc.bytes, depth),
                                    );
                                } else if loc.key.abs_rooted() {
                                    self.assumptions.insert("callees reading a global are found through its readers, not through calls".into());
                                }
                                work.push(o.id);
                            }
                            _ => work.push(o.id),
                        }
                    }
                }
            }
        }
        if exits {
            match &loc.key {
                Key::Abs => {
                    if let Some(rva) = self.db.pe.ptr_to_rva(loc.off as u64) {
                        let mut n = self.node(
                            "global",
                            format!(
                                "live in global {} after {}",
                                self.db.data_label(rva),
                                fx.name
                            ),
                            Some(fx),
                            None,
                        );
                        n.children = self.global_readers(rva, loc.bytes, depth.saturating_sub(1));
                        out.push(n);
                    }
                }
                k if k.input().is_some_and(|r| PARAMS[..4].contains(&r)) && !k.has_val() => {
                    let reg = k.input().unwrap().to_string();
                    let mut holder = self.node(
                        "field",
                        format!(
                            "{} is still set when {} returns",
                            key_text(self.db, k, loc.off),
                            fx.name
                        ),
                        Some(fx),
                        None,
                    );
                    let l2 = loc.clone();
                    self.callers_into(fx, depth, &mut holder, move |t, caller, args, va, depth| {
                        let Some(&p) = args.get(reg.as_str()) else {
                            return t.lost(Some(caller), None, "object not passed");
                        };
                        let (pk, poff) = t.norm(caller, p, depth);
                        let Some((k2, base)) = l2.key.subst(&reg, &pk, poff) else {
                            return t.lost(
                                Some(caller),
                                None,
                                "cannot map the object into the caller",
                            );
                        };
                        let cl = Loc {
                            key: k2,
                            off: l2.off + base,
                            bytes: l2.bytes,
                        };
                        let call = caller
                            .f
                            .blocks
                            .iter()
                            .flat_map(|b| b.ops.iter())
                            .find(|o| o.va == va && matches!(o.op, "call" | "call_indirect"))
                            .map(|o| o.id);
                        let mut g = t.node(
                            "flows",
                            format!("{} after the call", key_text(t.db, &cl.key, cl.off)),
                            Some(caller),
                            None,
                        );
                        if let Some(c) = call {
                            g.children = t.readers(caller, c, &cl, depth);
                        }
                        g
                    });
                    out.extend(holder.children);
                }
                Key::Input(r) if r == "RSP" => {}
                _ => {
                    let l = self.lost(
                        Some(fx),
                        None,
                        format!(
                            "{} outlives {}; later readers are not traced",
                            self.key_in(fx, &loc.key, loc.off),
                            fx.name
                        ),
                    );
                    out.push(l);
                }
            }
        }
        out
    }

    /// A callee given a pointer to the object: its reads of the field.
    fn callee_readers(
        &mut self,
        fx: &Rc<Lifted>,
        o: &crate::ir::Op,
        reg: &str,
        rel: i64,
        bytes: u32,
        depth: u32,
    ) -> Node {
        let tva = o
            .target
            .as_ref()
            .and_then(|t| t.va)
            .and_then(|v| self.db.pe.ptr_to_rva(v));
        let mut n = self.node(
            "arg",
            format!("object passed in {}", pretty_loc(reg)),
            Some(fx),
            Some(o.va),
        );
        let Some(t) =
            tva.filter(|_| o.op == "call" && o.target.as_ref().is_some_and(|t| t.kind == "direct"))
        else {
            let l = self.lost(
                Some(fx),
                Some(o.va),
                "passed to an indirect or external call (not followed)",
            );
            n.children.push(l);
            return n;
        };
        if depth == 0 {
            let l = self.lost(Some(fx), Some(o.va), "callee not followed (depth limit)");
            n.children.push(l);
            return n;
        }
        let Ok(callee) = self.lift(t) else { return n };
        let Some(&m0) = callee.inputs.get("mem") else {
            return n;
        };
        let loc = Loc {
            key: Key::Input(reg.into()),
            off: rel,
            bytes,
        };
        let mut c = self.node("param", format!("in {}", callee.name), Some(&callee), None);
        c.children = self.readers(&callee, m0, &loc, depth - 1);
        c.children.retain(|x| x.kind != "field");
        n.children.push(c);
        n
    }

    /// Every function reading the global `[rva, rva+bytes)` by address, and where the value goes.
    fn global_readers(&mut self, rva: u32, bytes: u32, depth: u32) -> Vec<Node> {
        let db = self.db;
        let rows: Vec<(u32, String, u32)> = db
            .conn
            .prepare_cached(
                "SELECT from_rva, kind, from_func FROM xrefs WHERE to_rva>=?1 AND to_rva<?2 AND from_func IS NOT NULL AND kind IN ('read','write') ORDER BY from_rva",
            )
            .and_then(|mut st| {
                st.query_map([rva, rva + bytes.max(1)], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                    .map(|it| it.flatten().collect())
            })
            .unwrap_or_default();
        let mut out = Vec::new();
        let writes: Vec<String> = rows
            .iter()
            .filter(|r| r.1 == "write")
            .map(|r| format!("{}+0x{:x}", db.func_label(r.2), r.0 - r.2))
            .collect();
        if !writes.is_empty() {
            let mut n = self.node(
                "writers",
                format!("also written at {} place(s)", writes.len()),
                None,
                None,
            );
            n.notes = writes.into_iter().take(16).collect();
            out.push(n);
        }
        let reads: Vec<&(u32, String, u32)> = rows.iter().filter(|r| r.1 != "write").collect();
        if reads.len() > self.opts.max_callers * 2 {
            let l = self.lost(
                None,
                None,
                format!(
                    "{} reads; following the first {}",
                    reads.len(),
                    self.opts.max_callers * 2
                ),
            );
            out.push(l);
        }
        let reads: Vec<(u32, String, u32)> = reads
            .into_iter()
            .take(self.opts.max_callers * 2)
            .cloned()
            .collect();
        let mut direct = HashSet::new();
        for (site, _, func) in reads {
            let va = db.va(site);
            direct.insert(va);
            let Ok(fx) = self.lift(func) else { continue };
            let load =
                fx.f.blocks
                    .iter()
                    .flat_map(|b| b.ops.iter())
                    .find(|o| o.va == va && o.op == "load")
                    .cloned();
            let Some(l) = load else { continue };
            let mut n = self.node(
                "read_by",
                format!("read by {}", fx.name),
                Some(&fx),
                Some(va),
            );
            n.children = if depth > 0 {
                self.uses(&fx, l.id, depth)
            } else {
                Vec::new()
            };
            out.push(n);
        }
        let loc = Loc {
            key: Key::Abs,
            off: db.va(rva) as i64,
            bytes: bytes.max(1),
        };
        let (takers, in_data) = self.address_takers(rva, loc.bytes);
        self.data_pointers(in_data, "reads", &mut out);
        self.pointer_readers(&takers, &loc, &direct, depth, &mut out);
        out
    }

    /// Reads of the absolute `loc` through pointers formed in the functions of `takers`: loads
    /// through them, callees given them, indexed loads, and copies that escape. Loads at `skip`
    /// were already listed.
    fn pointer_readers(
        &mut self,
        takers: &[(u32, u32)],
        loc: &Loc,
        skip: &HashSet<u64>,
        depth: u32,
        out: &mut Vec<Node>,
    ) {
        for f in self.taker_funcs(takers, out) {
            let fx = match self.lift(f) {
                Ok(fx) => fx,
                Err(e) => {
                    let l = self.lost(
                        None,
                        None,
                        format!(
                            "cannot lift {}, which takes its address: {e}",
                            self.db.func_label(f)
                        ),
                    );
                    out.push(l);
                    continue;
                }
            };
            let ops: Vec<crate::ir::Op> =
                fx.f.blocks
                    .iter()
                    .flat_map(|b| b.ops.iter())
                    .cloned()
                    .collect();
            for o in &ops {
                match o.op {
                    "load" if !skip.contains(&o.va) => {
                        let (k, off) = self.norm(&fx, o.args[1], depth);
                        let n2 = o.bytes.unwrap_or(0) as i64;
                        if k == Key::Abs {
                            if matches!(self.relate(&fx, loc, &k, off, n2), Rel::Disjoint) {
                                continue;
                            }
                            let mut n = self.node(
                                "read_by",
                                format!(
                                    "read by {} through {}",
                                    fx.name,
                                    key_text(self.db, &k, off)
                                ),
                                Some(&fx),
                                Some(o.va),
                            );
                            if depth > 0 {
                                n.children = self.uses(&fx, o.id, depth);
                            }
                            out.push(n);
                        } else if self.indexed_into(&k, off, loc) {
                            let l = self.lost(
                                Some(&fx),
                                Some(o.va),
                                "an indexed load from the object holding it, which may read it",
                            );
                            out.push(l);
                        }
                    }
                    "call" | "call_indirect" => {
                        if let Some((reg, rel)) = self.passed_pointer(&fx, o, loc, depth)
                            && self.follow_passed(o, reg, rel, loc.bytes, false)
                        {
                            let n = self.callee_readers(&fx, o, reg, rel, loc.bytes, depth);
                            out.push(n);
                        }
                    }
                    _ => {}
                }
            }
            let esc = self.pointer_escapes(&fx, loc, depth);
            out.extend(esc);
        }
    }
}

/// A pointer `rel` bytes below a location points into the same object: any offset off a
/// register or field, but an absolute address only at or shortly before the location (else it
/// is just another global).
fn points_into(k: &Key, rel: i64) -> bool {
    !matches!(k, Key::Abs) || (0..0x1000).contains(&rel)
}

/// Group several sources found on one path under one node.
fn group(t: &mut Tracer, fx: &Rc<Lifted>, children: Vec<Node>, notes: Vec<String>) -> Node {
    let mut n = if children.len() == 1 {
        children.into_iter().next().unwrap()
    } else {
        let mut g = t.node("merge", "sources on this path".into(), Some(fx), None);
        g.children = children;
        g
    };
    n.notes.extend(notes);
    n
}

#[derive(Clone, Copy)]
enum Use {
    Phi(usize),
    Op(usize),
    Term,
}

/// `(block, user, argument index)` for every use of `v`.
fn users_of(fx: &Lifted, v: u32) -> Vec<(usize, Use, usize)> {
    let mut out = Vec::new();
    for (bi, b) in fx.f.blocks.iter().enumerate() {
        for (k, p) in b.phis.iter().enumerate() {
            if p.incoming.iter().any(|i| i.value == v) {
                out.push((bi, Use::Phi(k), 0));
            }
        }
        for (k, o) in b.ops.iter().enumerate() {
            for (i, &a) in o.args.iter().enumerate() {
                if a == v {
                    out.push((bi, Use::Op(k), i));
                }
            }
        }
        let used = match &b.term {
            Term::Branch { cond, .. } | Term::Switch { target: cond, .. } => *cond == v,
            Term::Return { state, .. } | Term::TailCall { state, .. } => {
                state.values().any(|&x| x == v)
            }
            Term::Indirect { target, state, .. } => *target == v || state.values().any(|&x| x == v),
            _ => false,
        };
        if used {
            out.push((bi, Use::Term, 0));
        }
    }
    out
}

/// Argument values at a call (`mem`, `RSP`, parameter registers) or a tail jump to the callee.
fn call_args(fx: &Lifted, va: u64, jmp: bool) -> Option<HashMap<String, u32>> {
    if !jmp {
        for b in &fx.f.blocks {
            for o in &b.ops {
                if o.va == va && matches!(o.op, "call" | "call_indirect") {
                    let names = [
                        "mem", "RSP", "RCX", "RDX", "R8", "R9", "ZMM0", "ZMM1", "ZMM2", "ZMM3",
                    ];
                    // `call_indirect(mem, target, RSP, ...)`.
                    let args = o
                        .args
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| o.op == "call" || *i != 1);
                    return Some(
                        names
                            .iter()
                            .zip(args)
                            .map(|(n, (_, &v))| (n.to_string(), v))
                            .collect(),
                    );
                }
            }
        }
    }
    for b in &fx.f.blocks {
        if let Term::TailCall { va: v, state, .. } = &b.term
            && *v == va {
                return Some(state.clone().into_iter().collect());
            }
    }
    None
}

/// Pure normalization (no lifting): `(key, offset)` when the base is an input, constant or load.
fn norm_pure(fx: &Lifted, v: u32) -> (Option<Key>, i64) {
    let (base, off) = norm_val(fx, v);
    let k = match fx.defs.get(&base) {
        Some(Def::Const(Some(c))) => return (Some(Key::Abs), off.wrapping_add(*c as u64 as i64)),
        Some(Def::Input(l)) => Some(Key::Input(l.clone())),
        Some(Def::Op(b, k)) if fx.f.blocks[*b].ops[*k].op == "load" => {
            let o = &fx.f.blocks[*b].ops[*k];
            let (ik, io) = norm_pure(fx, o.args[1]);
            ik.map(|ik| Key::Load(Box::new(ik), io, o.bytes.unwrap_or(8)))
        }
        _ => None,
    };
    (k, off)
}

/// Strip constant additions: `(base value, offset)`.
fn norm_val(fx: &Lifted, v: u32) -> (u32, i64) {
    let mut v = v;
    let mut off = 0i64;
    for _ in 0..64 {
        let Some(o) = fx.op(v) else { break };
        match o.op {
            "add" if o.args.len() == 2 => {
                if let Some(c) = fx.konst(o.args[1]) {
                    off = off.wrapping_add(c as i64);
                    v = o.args[0];
                } else if let Some(c) = fx.konst(o.args[0]) {
                    off = off.wrapping_add(c as i64);
                    v = o.args[1];
                } else {
                    break;
                }
            }
            "sub" if o.args.len() == 2 && fx.konst(o.args[1]).is_some() => {
                off = off.wrapping_sub(fx.konst(o.args[1]).unwrap() as i64);
                v = o.args[0];
            }
            _ => break,
        }
    }
    (v, off)
}

/// The key's pointer depends on a phi in one of the blocks `body` (a loop's induction value).
fn key_varies_in(fx: &Lifted, k: &Key, body: &HashSet<usize>) -> bool {
    match k {
        Key::Load(inner, _, _) => key_varies_in(fx, inner, body),
        Key::Val(v) => {
            let mut work = vec![*v];
            let mut seen = HashSet::new();
            while let Some(v) = work.pop() {
                if !seen.insert(v) || seen.len() > 128 {
                    continue;
                }
                match fx.defs.get(&v) {
                    Some(Def::Phi(pb, _)) if body.contains(pb) => return true,
                    Some(Def::Op(ob, ok)) => {
                        work.extend(fx.f.blocks[*ob].ops[*ok].args.iter().copied())
                    }
                    _ => {}
                }
            }
            false
        }
        _ => false,
    }
}

/// The root pointers a key may derive from (through phis, selects and arithmetic).
fn roots(fx: &Lifted, k: &Key) -> HashSet<Key> {
    let mut out = HashSet::new();
    let Key::Val(v) = k else {
        out.insert(k.clone());
        return out;
    };
    let mut work = vec![*v];
    let mut seen = HashSet::new();
    while let Some(v) = work.pop() {
        if !seen.insert(v) || seen.len() > 64 {
            continue;
        }
        match fx.defs.get(&v) {
            Some(Def::Input(l)) => {
                out.insert(Key::Input(l.clone()));
            }
            Some(Def::Const(_)) => {
                out.insert(Key::Abs);
            }
            Some(Def::Phi(b, i)) => {
                work.extend(fx.f.blocks[*b].phis[*i].incoming.iter().map(|x| x.value));
            }
            Some(Def::Op(b, i)) => {
                let o = &fx.f.blocks[*b].ops[*i];
                match o.op {
                    "add" | "sub" | "and" | "or" | "select" | "mul" | "shl" => {
                        // `rsp + 8` derives from RSP, not from the constant.
                        let vars: Vec<u32> = o
                            .args
                            .iter()
                            .copied()
                            .filter(|&a| fx.konst(a).is_none())
                            .collect();
                        if vars.is_empty() {
                            out.insert(Key::Abs);
                        }
                        work.extend(vars);
                    }
                    "load" => {
                        if let (Some(k), off) = norm_pure(fx, o.args[1]) {
                            out.insert(Key::Load(Box::new(k), off, o.bytes.unwrap_or(8)));
                        } else {
                            out.insert(Key::Val(v));
                        }
                    }
                    _ => {
                        out.insert(Key::Val(v));
                    }
                }
            }
            None => {}
        }
    }
    out
}

fn collect_constants(
    n: &Node,
    conds: &mut Vec<String>,
    out: &mut Vec<(u64, Vec<String>)>,
    unresolved: &mut usize,
) {
    let pushed = n
        .condition
        .as_ref()
        .map(|c| conds.push(c.clone()))
        .is_some();
    if n.children.is_empty() {
        match n.kind {
            "constant" | "image" => match leaf_value(&n.text) {
                Some(v) => out.push((v, conds.clone())),
                None => *unresolved += 1,
            },
            "seen" | "loop" => {}
            _ => *unresolved += 1,
        }
    }
    for c in &n.children {
        collect_constants(c, conds, out, unresolved);
    }
    if pushed {
        conds.pop();
    }
}

/// The numeric value at the start of a constant or image leaf's text.
fn leaf_value(text: &str) -> Option<u64> {
    let t = text.rsplit("= ").next().unwrap_or(text);
    let tok = t.split_whitespace().next()?;
    let tok = tok.trim_end_matches(',');
    if let Some(h) = tok.strip_prefix("0x") {
        u64::from_str_radix(h, 16).ok()
    } else {
        tok.parse().ok()
    }
}

fn block_va(fx: &Lifted, id: u32) -> u64 {
    fx.block(id).map(|b| b.start_va).unwrap_or(0)
}

fn section_name(db: &BinDb, rva: u32) -> String {
    db.pe
        .section_for_rva(rva)
        .map(|s| s.name.clone())
        .unwrap_or_default()
}

/// `0x2a (42)`, `0x3f666666 (f32 0.9)`, or a pointer's label.
fn const_text(db: &BinDb, v: u64, w: u32) -> String {
    let v = if w < 64 { v & ((1u64 << w) - 1) } else { v };
    let mut s = format!("0x{v:x}");
    if w >= 32 && v >= 0x10000
        && let Some(rva) = db.pe.ptr_to_rva(v)
            && db.pe.section_for_rva(rva).is_some() {
                return format!("{s} ({})", db.label(rva));
            }
    if v >= 10 {
        let sv = if w < 64 && w > 0 && v >> (w - 1) & 1 == 1 {
            (v as i64) - (1i64 << w)
        } else {
            v as i64
        };
        s.push_str(&format!(" ({sv})"));
    }
    if w == 32 && v != 0 {
        let f = f32::from_bits(v as u32);
        if f.is_finite() && f.abs() > 1e-6 && f.abs() < 1e9 {
            s.push_str(&format!(" (f32 {f})"));
        }
    } else if w == 64 && v != 0 {
        let f = f64::from_bits(v);
        if f.is_finite() && f.abs() > 1e-9 && f.abs() < 1e15 {
            s.push_str(&format!(" (f64 {f})"));
        }
    }
    s
}

fn image_value(db: &BinDb, rva: u32, bytes: u32) -> String {
    let Some(b) = db.pe.slice_at_rva(rva, bytes as usize) else {
        return "zero (uninitialized data)".into();
    };
    if b.len() < bytes as usize {
        return "zero (uninitialized data)".into();
    }
    if bytes <= 8 {
        let mut v = 0u64;
        for (i, x) in b.iter().enumerate() {
            v |= (*x as u64) << (8 * i);
        }
        const_text(db, v, bytes * 8)
    } else {
        b.iter().map(|x| format!("{x:02x}")).collect::<String>()
    }
}

fn key_text(db: &BinDb, k: &Key, off: i64) -> String {
    match k {
        Key::Abs => match db.pe.ptr_to_rva(off as u64) {
            Some(rva) => db.data_label(rva),
            None => format!("[0x{off:x}]"),
        },
        Key::Input(l) => {
            if off == 0 {
                format!("[{}]", pretty_loc(l))
            } else {
                format!("[{}{}]", pretty_loc(l), signed_hex(off))
            }
        }
        Key::Load(inner, o, _) => {
            let p = key_text(db, inner, *o);
            if off == 0 {
                format!("[{p}]")
            } else {
                format!("[{p}{}]", signed_hex(off))
            }
        }
        Key::Val(v) => {
            if off == 0 {
                format!("[%{v}]")
            } else {
                format!("[%{v}{}]", signed_hex(off))
            }
        }
    }
}

fn pretty_loc(l: &str) -> String {
    match l.strip_prefix("ZMM") {
        Some(n) if n.chars().all(|c| c.is_ascii_digit()) => format!("XMM{n}"),
        _ => l.to_string(),
    }
}

fn pretty_bits(l: &str, lo: u32, w: u32) -> String {
    let full = matches!(l, "RAX" | "RCX" | "RDX" | "R8" | "R9") && lo == 0 && w == 64;
    if full || (lo == 0 && l.starts_with("ZMM") && w <= 128) {
        pretty_loc(l)
    } else {
        format!("{} bits {lo}..{}", pretty_loc(l), lo + w)
    }
}

fn pretty_ty(t: Ty) -> String {
    match t {
        Ty::Bv(w) => format!("u{w}"),
        Ty::F16 => "f16".into(),
        Ty::F32 => "f32".into(),
        Ty::F64 => "f64".into(),
        Ty::Mem => "mem".into(),
        Ty::None => "none".into(),
    }
}

/// `RCX` -> (`RCX`, 0, 64); `EAX` -> (`RAX`, 0, 32); `XMM1` -> (`ZMM1`, 0, 128).
fn reg_loc(reg: &str) -> Result<(String, u32, u32)> {
    let r = reg.to_ascii_uppercase();
    if let Some(n) = r.strip_prefix("XMM") {
        return Ok((format!("ZMM{n}"), 0, 128));
    }
    if let Some(n) = r.strip_prefix("YMM") {
        return Ok((format!("ZMM{n}"), 0, 256));
    }
    let gpr = |base: &str| -> String {
        match base {
            "A" | "B" | "C" | "D" => format!("R{base}X"),
            "SI" | "DI" | "BP" | "SP" => format!("R{base}"),
            other => other.into(),
        }
    };
    let (loc, w) = if let Some(rest) = r.strip_prefix('R') {
        if let Some(n) = rest.strip_suffix('D') {
            (format!("R{n}"), 32)
        } else if let Some(n) = rest.strip_suffix('W') {
            (format!("R{n}"), 16)
        } else if let Some(n) = rest.strip_suffix('B') {
            (format!("R{n}"), 8)
        } else {
            (r.clone(), 64)
        }
    } else if let Some(rest) = r.strip_prefix('E') {
        (gpr(rest.trim_end_matches('X')), 32)
    } else if r.len() == 2 && r.ends_with('X') {
        (gpr(&r[..1]), 16)
    } else if r.len() == 2 && r.ends_with('L') {
        (gpr(&r[..1]), 8)
    } else {
        bail!("unknown register '{reg}'");
    };
    Ok((loc, 0, w))
}

/// A tree as indented text: `kind text [condition] @ func 0xva: insn`.
pub fn to_text(r: &TraceReport) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    let _ = writeln!(
        s,
        "TRACE {} {} | depth {} | {} | {} source(s), {} lost{}",
        r.direction,
        r.start,
        r.depth,
        if r.complete { "complete" } else { "incomplete" },
        r.leaves.len(),
        r.lost.len(),
        if r.truncated { ", truncated" } else { "" }
    );
    fn line(s: &mut String, n: &Node, indent: usize) {
        let pad = "  ".repeat(indent);
        if let Some(c) = &n.condition {
            let _ = writeln!(s, "{pad}? {c}");
        }
        let at = match (&n.func, n.va) {
            (Some(f), Some(va)) => format!("  @ {f} 0x{va:x}"),
            (Some(f), None) => format!("  @ {f}"),
            (None, Some(va)) => format!("  @ 0x{va:x}"),
            _ => String::new(),
        };
        let insn = n
            .insn
            .as_ref()
            .map(|i| format!(": {i}"))
            .unwrap_or_default();
        let mark = if n.kind == "lost" { "!" } else { "-" };
        let _ = writeln!(s, "{pad}{mark} #{} {} {}{at}{insn}", n.id, n.kind, n.text);
        for note in &n.notes {
            let _ = writeln!(s, "{pad}    note: {note}");
        }
        for c in &n.children {
            line(s, c, indent + 1);
        }
    }
    line(&mut s, &r.root, 0);
    if !r.leaves.is_empty() {
        let _ = writeln!(
            s,
            "\n{} (each with the conditions on its path):",
            if r.direction == "backward" {
                "SOURCES"
            } else {
                "ENDS"
            }
        );
        for l in &r.leaves {
            let _ = writeln!(
                s,
                "  #{} {} {}{}",
                l.node,
                l.kind,
                l.text,
                l.func
                    .as_ref()
                    .map(|f| format!("  @ {f}"))
                    .unwrap_or_default()
            );
            for c in &l.conditions {
                let _ = writeln!(s, "      {c}");
            }
        }
    }
    if !r.lost.is_empty() {
        let _ = writeln!(s, "\nLOST TRACK:");
        for l in &r.lost {
            let _ = writeln!(
                s,
                "  #{} {}{}{}",
                l.node,
                l.text,
                l.func
                    .as_ref()
                    .map(|f| format!("  @ {f}"))
                    .unwrap_or_default(),
                l.va.map(|v| format!(" 0x{v:x}")).unwrap_or_default()
            );
        }
    }
    if !r.assumptions.is_empty() {
        let _ = writeln!(s, "\nASSUMED:");
        for a in &r.assumptions {
            let _ = writeln!(s, "  - {a}");
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_map_to_locations() {
        assert_eq!(reg_loc("rcx").unwrap(), ("RCX".into(), 0, 64));
        assert_eq!(reg_loc("eax").unwrap(), ("RAX".into(), 0, 32));
        assert_eq!(reg_loc("r8d").unwrap(), ("R8".into(), 0, 32));
        assert_eq!(reg_loc("xmm1").unwrap(), ("ZMM1".into(), 0, 128));
        assert_eq!(reg_loc("esi").unwrap(), ("RSI".into(), 0, 32));
        assert_eq!(reg_loc("dl").unwrap(), ("RDX".into(), 0, 8));
        assert!(reg_loc("foo").is_err());
    }

    #[test]
    fn leaf_values_parse() {
        assert_eq!(leaf_value("0x2a (42)"), Some(42));
        assert_eq!(
            leaf_value("DAT_1 in read-only .rdata = 0x140001000 (vt)"),
            Some(0x140001000)
        );
    }

    #[test]
    fn keys_substitute_through_loads() {
        let k = Key::Load(Box::new(Key::Input("RCX".into())), 0x10, 8);
        let (k2, base) = k.subst("RCX", &Key::Input("RDX".into()), 0x20).unwrap();
        assert_eq!(base, 0);
        assert_eq!(k2, Key::Load(Box::new(Key::Input("RDX".into())), 0x30, 8));
    }
}
