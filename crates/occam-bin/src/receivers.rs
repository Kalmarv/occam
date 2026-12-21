//! Which vtables the object of a virtual call can have (`occam bin vcalls --vtable/--func`),
//! from evidence the index and the calling function hold, without a decompiler:
//!
//! - `installed`: the function stores the vtable's address into the object before the call;
//! - `constructed`: a callee it hands the object to (in `rcx`) leaves that vtable in it, as a
//!   constructor does (its last store wins over the base constructors it calls);
//! - `returned`: a callee returns a new object it installed the vtable into (a factory);
//! - `global`: the object is a global that code installs the vtable into;
//! - `stored`: the object pointer is loaded from a global, and the stores into that global put
//!   objects of these vtables there (`partial` when some stored value is not traced);
//! - `this`: the object is `this` of the calling method (`rcx` unchanged since entry), so its
//!   vtable is one holding that method or a vtable derived from one (an inference).
//!
//! Values are followed per function over its blocks through registers, copies, added
//! constants and field loads (`[[rcx+0x40]]`), and callees are summarised a few calls deep.
//! Not followed: stack slots, objects passed in other registers, objects stored to memory and
//! loaded elsewhere (but for globals).

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use anyhow::Result;
use iced_x86::{FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpKind, Register};
use serde::{Deserialize, Serialize};

use crate::cfg::{Cfg, gpr};
use crate::db::BinDb;
use crate::vtables::IcallSite;

/// How many calls deep callees are summarised.
const MAX_DEPTH: u32 = 3;
/// Field loads followed from an object (`[[[rcx+8]+0x10]]`).
const MAX_LOADS: u8 = 3;
const VOLATILE: [usize; 7] = [0, 1, 2, 8, 9, 10, 11];
const RAX: usize = 0;
const RCX: usize = 1;

/// What an object pointer is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Key {
    /// A register as the function was entered.
    Entry(u8),
    /// What the call at this site returned.
    Ret(u32),
    /// The global at this RVA.
    At(u32),
    /// The qword at an object (by id) plus an offset: a field's pointer or a vtable pointer;
    /// the last part counts the loads from a root.
    Field(u32, i64, u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Val {
    /// Object `id` plus an offset.
    Obj(u32, i64),
    /// The address of an indexed vtable.
    Vt(u32),
}

/// How a vtable came to be in an object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum How {
    Installed(u32),
    Constructed(u32),
    Returned(u32),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Fact {
    vtables: BTreeSet<u32>,
    how: How,
}

#[derive(Clone, PartialEq)]
struct State {
    regs: [Option<Val>; 16],
    /// What the qword at `(object, offset)` holds, when it is a known vtable.
    facts: BTreeMap<(u32, i64), Fact>,
}

/// The object a virtual call goes through, in the calling function's terms.
#[derive(Clone, Debug)]
enum Root {
    /// `rcx` as the function was entered.
    This,
    /// The global object at this address.
    Global(u32),
    /// The object whose pointer is loaded from this global.
    Stored(u32),
    Other,
}

#[derive(Clone, Debug)]
struct Hit {
    site: u32,
    root: Root,
    /// Offset of the vtable pointer in the object.
    vptr: i64,
    fact: Option<Fact>,
}

#[derive(Clone, Debug, PartialEq)]
enum RetSum {
    Unset,
    /// Returns `rcx` as passed (a constructor).
    This,
    /// Returns a new object holding one of these vtables.
    Typed(BTreeSet<u32>),
    Mixed,
}

#[derive(Debug)]
struct Summary {
    /// What it leaves in `[rcx+offset]` at its returns: vtables it (or a callee) installs.
    this_facts: BTreeMap<i64, BTreeSet<u32>>,
    ret: RetSum,
    /// Stores of object pointers into globals: the address, the vtables when traced, the site.
    stores: Vec<(u32, Option<BTreeSet<u32>>, u32)>,
    hits: Vec<Hit>,
}

impl Default for Summary {
    fn default() -> Self {
        Self {
            this_facts: BTreeMap::new(),
            ret: RetSum::Unset,
            stores: Vec::new(),
            hits: Vec::new(),
        }
    }
}

/// A vtable by address and name.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VtableRef {
    pub rva: u32,
    pub name: String,
}

/// Which vtables the object of a virtual call can have, and why.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VcallReceiver {
    /// `installed`, `constructed`, `returned`, `global`, `stored` or `this` (see the module
    /// docs).
    pub how: String,
    /// The object: `this` (with `how` `this`), `rcx` (as the function was entered), `[DAT_x]`
    /// (loaded from a global), `&DAT_x` (a global object), or `object` (another value of the
    /// calling function: a callee's return, a field).
    pub object: String,
    /// The evidence: the installing store, the constructor or factory, the calling method, or
    /// the global stored to.
    pub via: String,
    /// Offset of the vtable pointer in the object.
    pub vptr: i64,
    /// Every vtable the object can have (for `this`, with their derived vtables).
    pub vtables: Vec<u32>,
    /// `stored`: some store into the global puts an object there that isn't traced.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub partial: bool,
}

/// A call site through the slot, and its receiver when traced.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VcallSite {
    #[serde(flatten)]
    pub site: IcallSite,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver: Option<VcallReceiverOut>,
    /// With a filter: whether the receiver can have an accepted vtable (`None`: not traced).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched: Option<bool>,
}

/// [`VcallReceiver`] with its vtables named and cut.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VcallReceiverOut {
    pub how: String,
    pub object: String,
    pub via: String,
    pub vptr: i64,
    /// Up to 8 of them; the accepted ones first when filtering.
    pub vtables: Vec<VtableRef>,
    pub total_vtables: usize,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub partial: bool,
}

#[derive(Clone, Debug, Default)]
pub struct VcallsOptions {
    /// Slot byte offset.
    pub offset: i64,
    /// Keep sites whose object can have one of these vtables (or, without `exact`, a vtable
    /// derived from one).
    pub vtables: Vec<u32>,
    /// Keep sites whose object can have a vtable holding this function in the slot.
    pub func: Option<u32>,
    pub exact: bool,
    /// Also list sites whose object is not traced (after the matched ones).
    pub untyped: bool,
    pub limit: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VcallFilter {
    /// The vtables asked for.
    pub vtables: Vec<VtableRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub func: Option<String>,
    pub exact: bool,
    /// The vtables accepted: those asked for and their derived vtables, or those holding
    /// `func` in the slot.
    pub accepted: Vec<VtableRef>,
    /// Sites whose object can have an accepted vtable.
    pub matched: usize,
    /// Sites whose object is traced to other vtables only.
    pub other: usize,
    /// Sites whose object isn't traced.
    pub untyped: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VcallTarget {
    pub func_rva: u32,
    pub va: u64,
    pub func: String,
    pub vtables: Vec<VcallTargetVtable>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VcallTargetVtable {
    pub rva: u32,
    pub name: String,
    pub source: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VcallsReport {
    pub offset: i64,
    pub slot: u32,
    /// Call sites through the slot, before any filter.
    pub total_sites: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filter: Option<VcallFilter>,
    /// Sites listed: all, or those the filter keeps (cut at `limit`).
    pub sites: Vec<VcallSite>,
    /// Sites the filter keeps (`total_sites` without one).
    pub total: usize,
    /// Vtables with the slot (accepted ones only, with a filter).
    pub total_vtables: usize,
    pub total_targets: usize,
    /// Functions in the slot of those vtables (cut at `limit`).
    pub targets: Vec<VcallTarget>,
}

/// Per-function object facts, interned keys and the analysis memo.
struct Ctx<'a> {
    db: &'a BinDb,
    vtables: HashSet<u32>,
    memo: HashMap<u32, Rc<Summary>>,
    busy: HashSet<u32>,
    info: InstructionInfoFactory,
}

/// One function's interned object keys.
#[derive(Default)]
struct Keys {
    keys: Vec<Key>,
    ids: HashMap<Key, u32>,
}

impl Keys {
    fn id(&mut self, k: Key) -> u32 {
        if let Some(&i) = self.ids.get(&k) {
            return i;
        }
        let i = self.keys.len() as u32;
        self.keys.push(k);
        self.ids.insert(k, i);
        i
    }

    fn loads(&self, id: u32) -> u8 {
        match self.keys[id as usize] {
            Key::Field(_, _, n) => n,
            _ => 0,
        }
    }

    /// The pointer loaded from `(id, off)`.
    fn load(&mut self, id: u32, off: i64) -> Option<Val> {
        let n = self.loads(id);
        (n < MAX_LOADS).then(|| Val::Obj(self.id(Key::Field(id, off, n + 1)), 0))
    }
}

fn meet(a: &State, b: &State) -> State {
    let mut regs = [None; 16];
    for (r, v) in regs.iter_mut().enumerate() {
        if a.regs[r] == b.regs[r] {
            *v = a.regs[r];
        }
    }
    let mut facts = a.facts.clone();
    for (k, f) in &b.facts {
        match facts.get_mut(k) {
            Some(old) if old != f => old.vtables.extend(f.vtables.iter().copied()),
            Some(_) => {}
            None => {
                facts.insert(*k, f.clone());
            }
        }
    }
    State { regs, facts }
}

impl Ctx<'_> {
    fn analyze(&mut self, f: u32, depth: u32) -> Rc<Summary> {
        if let Some(s) = self.memo.get(&f) {
            return s.clone();
        }
        if depth > MAX_DEPTH || !self.busy.insert(f) {
            return Rc::new(Summary::default());
        }
        let s = Rc::new(self.run(f, depth));
        self.busy.remove(&f);
        self.memo.insert(f, s.clone());
        s
    }

    fn run(&mut self, f: u32, depth: u32) -> Summary {
        let body = self.db.body(f);
        let insns = &body.insns;
        let mut out = Summary::default();
        if insns.is_empty() {
            return out;
        }
        let cfg = Cfg::build(insns, self.db.va(f), &mut self.info);
        let mut keys = Keys::default();
        let mut start = State {
            regs: [None; 16],
            facts: BTreeMap::new(),
        };
        for r in [1usize, 2, 8, 9] {
            start.regs[r] = Some(Val::Obj(keys.id(Key::Entry(r as u8)), 0));
        }
        let unknown = State {
            regs: [None; 16],
            facts: BTreeMap::new(),
        };
        let mut scratch = Summary::default();
        let states = cfg.solve(start, unknown, meet, |b, st| {
            let (lo, hi) = cfg.blocks[b];
            for (k, ins) in insns.iter().enumerate().take(hi).skip(lo) {
                self.step(
                    &mut keys,
                    ins,
                    cfg.regs[k].1,
                    cfg.tail[k],
                    st,
                    &mut scratch,
                    depth,
                );
            }
        });
        for (b, mut st) in states.into_iter().enumerate() {
            let (lo, hi) = cfg.blocks[b];
            for (k, ins) in insns.iter().enumerate().take(hi).skip(lo) {
                self.step(
                    &mut keys,
                    ins,
                    cfg.regs[k].1,
                    cfg.tail[k],
                    &mut st,
                    &mut out,
                    depth,
                );
            }
        }
        let mut seen = HashSet::new();
        out.hits.retain(|h| seen.insert((h.site, h.vptr)));
        out
    }

    /// The object and offset `ins`'s memory operand addresses.
    fn address(&self, keys: &mut Keys, ins: &Instruction, st: &State) -> Option<(u32, i64)> {
        if matches!(ins.segment_prefix(), Register::GS | Register::FS) {
            return None;
        }
        if ins.is_ip_rel_memory_operand() {
            let g = self.db.pe.ptr_to_rva(ins.ip_rel_memory_address())?;
            return Some((keys.id(Key::At(g)), 0));
        }
        if ins.memory_index() != Register::None {
            return None;
        }
        match gpr(ins.memory_base()).and_then(|b| st.regs[b]) {
            Some(Val::Obj(id, off)) => Some((id, off + ins.memory_displacement64() as i64)),
            _ => None,
        }
    }

    /// The object (and the vtable pointer's offset in it) of a call through `[p+slot]` where
    /// `p` is the object `vp`.
    fn receiver_of(keys: &Keys, vp: u32) -> Option<(u32, i64)> {
        match keys.keys[vp as usize] {
            Key::Field(o, k, _) => Some((o, k)),
            _ => None,
        }
    }

    fn hit(&self, keys: &Keys, site: u32, recv: Option<(u32, i64)>, st: &State, out: &mut Summary) {
        let Some((o, k)) = recv else { return };
        let root = match keys.keys[o as usize] {
            Key::Entry(r) if r as usize == RCX && k == 0 => Root::This,
            Key::At(g) => Root::Global(g.wrapping_add(k as u32)),
            Key::Field(p, d, _) if k == 0 => match keys.keys[p as usize] {
                Key::At(g) => Root::Stored(g.wrapping_add(d as u32)),
                _ => Root::Other,
            },
            _ => Root::Other,
        };
        out.hits.push(Hit {
            site,
            root,
            vptr: k,
            fact: st.facts.get(&(o, k)).cloned(),
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn step(
        &mut self,
        keys: &mut Keys,
        ins: &Instruction,
        writes: u16,
        tail: bool,
        st: &mut State,
        out: &mut Summary,
        depth: u32,
    ) {
        let db = self.db;
        let Some(site) = db.pe.ptr_to_rva(ins.ip()) else {
            return;
        };
        let flow = ins.flow_control();
        let mem = (0..ins.op_count()).any(|n| ins.op_kind(n) == OpKind::Memory);
        let dispatch = db.pe.is_dispatch(ins);
        if dispatch
            || matches!(
                flow,
                FlowControl::IndirectCall | FlowControl::IndirectBranch
            )
        {
            // `call [vptr+slot]`, or the slot loaded into a register (rax for guard dispatch).
            let recv = if dispatch || !mem {
                let r = if dispatch {
                    Some(RAX)
                } else {
                    gpr(ins.op0_register())
                };
                match r.and_then(|r| st.regs[r]) {
                    Some(Val::Obj(q, 0)) => {
                        Self::receiver_of(keys, q).and_then(|(p, _)| Self::receiver_of(keys, p))
                    }
                    _ => None,
                }
            } else {
                match self.address(keys, ins, st) {
                    Some((p, _)) => Self::receiver_of(keys, p),
                    None => None,
                }
            };
            self.hit(keys, site, recv, st, out);
        }
        if matches!(flow, FlowControl::Call | FlowControl::IndirectCall)
            || tail
            || dispatch
            || flow == FlowControl::IndirectBranch
        {
            self.call(keys, ins, site, st, depth, dispatch);
            // A tail call returns what the callee does. An indirect jump (a switch, or a
            // virtual tail call) says nothing about what the function returns.
            if tail {
                self.ret(keys, st, out);
            }
            return;
        }
        if flow == FlowControl::Return {
            self.ret(keys, st, out);
            return;
        }
        let dest = (ins.op_count() > 0 && ins.op0_kind() == OpKind::Register)
            .then(|| ins.op0_register())
            .filter(|r| r.is_gpr64())
            .and_then(gpr);
        let mut defined: Option<Option<Val>> = None;
        match ins.mnemonic() {
            Mnemonic::Lea if mem => {
                defined = Some(if ins.is_ip_rel_memory_operand() {
                    db.pe.ptr_to_rva(ins.ip_rel_memory_address()).map(|g| {
                        if self.vtables.contains(&g) {
                            Val::Vt(g)
                        } else {
                            Val::Obj(keys.id(Key::At(g)), 0)
                        }
                    })
                } else {
                    self.address(keys, ins, st)
                        .map(|(id, off)| Val::Obj(id, off))
                });
            }
            Mnemonic::Mov if ins.op_count() == 2 && ins.op1_kind() == OpKind::Memory => {
                defined = Some(
                    self.address(keys, ins, st)
                        .and_then(|(id, off)| keys.load(id, off)),
                );
            }
            Mnemonic::Mov if ins.op_count() == 2 && ins.op0_kind() == OpKind::Memory => {
                if let Some((id, off)) = self.address(keys, ins, st) {
                    let v = match ins.op1_kind() {
                        OpKind::Register if ins.op1_register().is_gpr64() => {
                            gpr(ins.op1_register()).and_then(|r| st.regs[r])
                        }
                        _ => None,
                    };
                    match v {
                        Some(Val::Vt(vt)) => {
                            st.facts.insert(
                                (id, off),
                                Fact {
                                    vtables: BTreeSet::from([vt]),
                                    how: How::Installed(site),
                                },
                            );
                        }
                        other => {
                            st.facts.remove(&(id, off));
                            // An object pointer stored into a global.
                            if let (Key::At(g), Some(Val::Obj(x, 0))) =
                                (keys.keys[id as usize], other)
                            {
                                out.stores.push((
                                    g.wrapping_add(off as u32),
                                    st.facts.get(&(x, 0)).map(|f| f.vtables.clone()),
                                    site,
                                ));
                            }
                        }
                    }
                }
            }
            Mnemonic::Mov if ins.op_count() == 2 && ins.op1_kind() == OpKind::Register => {
                defined = Some(gpr(ins.op1_register()).and_then(|s| match st.regs[s] {
                    v if ins.op1_register().is_gpr64() => v,
                    _ => None,
                }));
            }
            Mnemonic::Mov if matches!(ins.op1_kind(), OpKind::Immediate64) => {
                defined = Some(
                    db.pe
                        .ptr_to_rva(ins.immediate(1))
                        .filter(|g| self.vtables.contains(g))
                        .map(Val::Vt),
                );
            }
            Mnemonic::Add | Mnemonic::Sub
                if matches!(
                    ins.op1_kind(),
                    OpKind::Immediate8to64 | OpKind::Immediate32to64
                ) =>
            {
                let k = ins.immediate(1) as i64;
                let k = if ins.mnemonic() == Mnemonic::Add {
                    k
                } else {
                    -k
                };
                defined = Some(dest.and_then(|d| match st.regs[d] {
                    Some(Val::Obj(id, off)) => Some(Val::Obj(id, off + k)),
                    _ => None,
                }));
            }
            _ => {}
        }
        for (r, v) in st.regs.iter_mut().enumerate() {
            if writes & (1 << r) != 0 {
                *v = None;
            }
        }
        if let (Some(d), Some(v)) = (dest, defined) {
            st.regs[d] = v;
        }
    }

    /// A call: what a callee given the object in `rcx` leaves in it, and what it returns.
    fn call(
        &mut self,
        keys: &mut Keys,
        ins: &Instruction,
        site: u32,
        st: &mut State,
        depth: u32,
        dispatch: bool,
    ) {
        let db = self.db;
        let callee = (!dispatch
            && matches!(ins.op0_kind(), OpKind::NearBranch64 | OpKind::NearBranch32))
        .then(|| db.pe.ptr_to_rva(ins.near_branch_target()))
        .flatten()
        .map(|t| db.thunk_final(t))
        .filter(|&c| !db.pe.iat_by_rva.contains_key(&c) && db.function_at(c).is_some());
        let this = st.regs[RCX];
        let fresh = Val::Obj(keys.id(Key::Ret(site)), 0);
        let mut result = Some(fresh);
        if let Some(c) = callee
            && depth < MAX_DEPTH
        {
            let s = self.analyze(c, depth + 1);
            if let Some(Val::Obj(o, off)) = this {
                for (k, vts) in &s.this_facts {
                    st.facts.insert(
                        (o, off + k),
                        Fact {
                            vtables: vts.clone(),
                            how: How::Constructed(c),
                        },
                    );
                }
            }
            match &s.ret {
                RetSum::This => result = this,
                RetSum::Typed(vts) => {
                    if let Val::Obj(id, _) = fresh {
                        st.facts.insert(
                            (id, 0),
                            Fact {
                                vtables: vts.clone(),
                                how: How::Returned(c),
                            },
                        );
                    }
                }
                _ => {}
            }
        }
        for r in VOLATILE {
            st.regs[r] = None;
        }
        st.regs[RAX] = result;
    }

    /// A return: what `rcx` as passed holds, and what `rax` is.
    fn ret(&self, keys: &mut Keys, st: &State, out: &mut Summary) {
        let this = keys.id(Key::Entry(RCX as u8));
        for ((o, k), f) in &st.facts {
            if *o == this {
                out.this_facts
                    .entry(*k)
                    .or_default()
                    .extend(f.vtables.iter().copied());
            }
        }
        let r = match st.regs[RAX] {
            Some(Val::Obj(o, 0)) if o == this => RetSum::This,
            Some(Val::Obj(o, 0)) => match st.facts.get(&(o, 0)) {
                Some(f) => RetSum::Typed(f.vtables.clone()),
                None => RetSum::Mixed,
            },
            _ => RetSum::Mixed,
        };
        out.ret = match (std::mem::replace(&mut out.ret, RetSum::Mixed), r) {
            (RetSum::Unset, r) => r,
            (RetSum::This, RetSum::This) => RetSum::This,
            (RetSum::Typed(mut a), RetSum::Typed(b)) => {
                a.extend(b);
                RetSum::Typed(a)
            }
            _ => RetSum::Mixed,
        };
    }
}

impl BinDb {
    /// `vt`, and (unless `exact`) every vtable of a class derived from its class at the same
    /// subobject (RTTI hierarchy; any subobject for a virtual base). A vtable without RTTI is
    /// its own family.
    pub fn vtable_family(&self, vt: u32, exact: bool) -> Result<BTreeSet<u32>> {
        let mut out = BTreeSet::from([vt]);
        if exact {
            return Ok(out);
        }
        let row: Option<(Option<u32>, Option<i64>)> = self
            .conn
            .prepare_cached("SELECT td_rva, offset FROM vtables WHERE rva=?1")?
            .query_map([vt], |r| Ok((r.get(0)?, r.get(1)?)))?
            .next()
            .transpose()?;
        let Some((Some(td), off)) = row else {
            return Ok(out);
        };
        let off = off.unwrap_or(0);
        let derived: Vec<(u32, i64, i64)> = self
            .conn
            .prepare_cached("SELECT td_rva, mdisp, pdisp FROM rtti_bases WHERE base_td_rva=?1")?
            .query_map([td], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let mut of_class = self
            .conn
            .prepare_cached("SELECT rva, offset FROM vtables WHERE td_rva=?1")?;
        for (d, mdisp, pdisp) in derived {
            for row in of_class.query_map([d], |r| {
                Ok((r.get::<_, u32>(0)?, r.get::<_, Option<i64>>(1)?))
            })? {
                let (w, woff) = row?;
                if pdisp >= 0 || woff.unwrap_or(0) == mdisp + off {
                    out.insert(w);
                }
            }
        }
        Ok(out)
    }

    /// Call sites through the slot at byte `offset`, the receivers traced for them, and the
    /// functions in that slot, filtered by the vtables the receiver can have.
    pub fn vcalls(&self, opts: &VcallsOptions) -> Result<VcallsReport> {
        let _snapshot = self.read_snapshot()?;
        let slot = u32::try_from(opts.offset / 8)?;
        let filtering = !opts.vtables.is_empty() || opts.func.is_some();
        let (all, total_sites) = self.icall_sites(opts.offset, usize::MAX)?;
        // Accepted vtables.
        let mut accepted: BTreeSet<u32> = BTreeSet::new();
        for &v in &opts.vtables {
            accepted.extend(self.vtable_family(v, opts.exact)?);
        }
        if let Some(f) = opts.func {
            let holding: BTreeSet<u32> = self
                .vtable_slots_of(f)?
                .into_iter()
                .filter(|s| s.slot == slot)
                .map(|s| s.vtable_rva)
                .collect();
            accepted = if opts.vtables.is_empty() {
                holding
            } else {
                accepted.intersection(&holding).copied().collect()
            };
        }
        // Receivers: every site when filtering, else the ones listed.
        let wanted: Vec<&IcallSite> = if filtering {
            all.iter().collect()
        } else {
            all.iter().take(opts.limit).collect()
        };
        let receivers = self.vcall_receivers(&wanted)?;
        let mut sites = Vec::new();
        let (mut matched, mut other, mut untyped) = (0, 0, 0);
        let mut untyped_sites = Vec::new();
        for s in wanted {
            let recv = receivers.get(&s.rva);
            let m = recv.map(|r| r.vtables.iter().any(|v| accepted.contains(v)));
            let out = VcallSite {
                site: s.clone(),
                receiver: recv.map(|r| self.receiver_out(r, &accepted)),
                matched: filtering.then_some(m).flatten(),
            };
            if !filtering {
                sites.push(out);
                continue;
            }
            match m {
                Some(true) => {
                    matched += 1;
                    sites.push(out);
                }
                Some(false) => other += 1,
                None => {
                    untyped += 1;
                    if opts.untyped {
                        untyped_sites.push(out);
                    }
                }
            }
        }
        sites.extend(untyped_sites);
        let total = if filtering { sites.len() } else { total_sites };
        sites.truncate(opts.limit);
        // Targets: the functions in the slot of every vtable (accepted ones when filtering).
        let mut by_func: BTreeMap<u32, Vec<VcallTargetVtable>> = BTreeMap::new();
        let mut total_vtables = 0;
        for t in self.slot_targets(slot)? {
            if filtering && !accepted.contains(&t.vtable_rva) {
                continue;
            }
            total_vtables += 1;
            by_func
                .entry(t.func_rva)
                .or_default()
                .push(VcallTargetVtable {
                    rva: t.vtable_rva,
                    name: t.vtable,
                    source: t.source,
                });
        }
        let total_targets = by_func.len();
        let targets = by_func
            .into_iter()
            .take(opts.limit)
            .map(|(f, vtables)| VcallTarget {
                func_rva: f,
                va: self.va(f),
                func: self.func_label(f),
                vtables,
            })
            .collect();
        let named = |v: u32| VtableRef {
            rva: v,
            name: self.label(v),
        };
        Ok(VcallsReport {
            offset: opts.offset,
            slot,
            total_sites,
            filter: filtering.then(|| VcallFilter {
                vtables: opts.vtables.iter().map(|&v| named(v)).collect(),
                func: opts.func.map(|f| self.func_label(f)),
                exact: opts.exact,
                accepted: accepted.iter().map(|&v| named(v)).collect(),
                matched,
                other,
                untyped,
            }),
            sites,
            total,
            total_vtables,
            total_targets,
            targets,
        })
    }

    fn receiver_out(&self, r: &VcallReceiver, accepted: &BTreeSet<u32>) -> VcallReceiverOut {
        let mut v = r.vtables.clone();
        v.sort_by_key(|x| (!accepted.contains(x), *x));
        VcallReceiverOut {
            how: r.how.clone(),
            object: r.object.clone(),
            via: r.via.clone(),
            vptr: r.vptr,
            total_vtables: v.len(),
            vtables: v
                .into_iter()
                .take(8)
                .map(|x| VtableRef {
                    rva: x,
                    name: self.label(x),
                })
                .collect(),
            partial: r.partial,
        }
    }

    /// The receivers of the virtual calls at `sites` that can be traced, by site.
    pub fn vcall_receivers(&self, sites: &[&IcallSite]) -> Result<HashMap<u32, VcallReceiver>> {
        let vtables: HashSet<u32> = self
            .conn
            .prepare_cached("SELECT rva FROM vtables")?
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let mut cx = Ctx {
            db: self,
            vtables,
            memo: HashMap::new(),
            busy: HashSet::new(),
            info: InstructionInfoFactory::new(),
        };
        let mut by_func: BTreeMap<u32, HashSet<u32>> = BTreeMap::new();
        for s in sites {
            by_func.entry(s.func_rva).or_default().insert(s.rva);
        }
        let mut families: HashMap<u32, BTreeSet<u32>> = HashMap::new();
        let mut stored: HashMap<u32, Option<(BTreeSet<u32>, bool)>> = HashMap::new();
        let mut out = HashMap::new();
        for (f, want) in by_func {
            let s = cx.analyze(f, 0);
            for h in s.hits.iter().filter(|h| want.contains(&h.site)) {
                let r = match (&h.fact, &h.root) {
                    (Some(fact), _) => {
                        let (how, via) = match fact.how {
                            How::Installed(at) => ("installed", self.site_label(f, at)),
                            How::Constructed(c) => ("constructed", self.func_label(c)),
                            How::Returned(c) => ("returned", self.func_label(c)),
                        };
                        Some(VcallReceiver {
                            how: how.into(),
                            object: self.object_text(&h.root),
                            via,
                            vptr: h.vptr,
                            vtables: fact.vtables.iter().copied().collect(),
                            partial: false,
                        })
                    }
                    (None, Root::This) => {
                        let holding: BTreeSet<u32> = self
                            .vtable_slots_of(f)?
                            .into_iter()
                            .map(|s| s.vtable_rva)
                            .collect();
                        let mut all = BTreeSet::new();
                        for v in holding {
                            let fam = match families.entry(v) {
                                Entry::Occupied(e) => e.into_mut(),
                                Entry::Vacant(e) => e.insert(self.vtable_family(v, false)?),
                            };
                            all.extend(fam.iter().copied());
                        }
                        (!all.is_empty()).then(|| VcallReceiver {
                            how: "this".into(),
                            object: "this".into(),
                            via: self.func_label(f),
                            vptr: 0,
                            vtables: all.into_iter().collect(),
                            partial: false,
                        })
                    }
                    (None, Root::Global(g)) => {
                        let installs: Vec<(u32, u32, u32)> = self
                            .conn
                            .prepare_cached(
                                "SELECT vtable_rva, rva, func_rva FROM vtable_installs WHERE base='rip' AND disp=?1 ORDER BY rva",
                            )?
                            .query_map([*g], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                            .collect::<rusqlite::Result<_>>()?;
                        installs.first().map(|&(_, at, func)| VcallReceiver {
                            how: "global".into(),
                            object: self.object_text(&h.root),
                            via: self.site_label(func, at),
                            vptr: h.vptr,
                            vtables: installs
                                .iter()
                                .map(|i| i.0)
                                .collect::<BTreeSet<_>>()
                                .into_iter()
                                .collect(),
                            partial: false,
                        })
                    }
                    (None, Root::Stored(g)) => {
                        let known = match stored.entry(*g) {
                            Entry::Occupied(e) => e.into_mut(),
                            Entry::Vacant(e) => e.insert(self.stored_vtables(&mut cx, *g)?),
                        };
                        known.as_ref().map(|(vts, partial)| VcallReceiver {
                            how: "stored".into(),
                            object: self.object_text(&h.root),
                            via: self.data_label(*g),
                            vptr: h.vptr,
                            vtables: vts.iter().copied().collect(),
                            partial: *partial,
                        })
                    }
                    (None, Root::Other) => None,
                };
                if let Some(r) = r {
                    out.insert(h.site, r);
                }
            }
        }
        Ok(out)
    }

    fn object_text(&self, root: &Root) -> String {
        match root {
            Root::This => "rcx".into(),
            Root::Global(g) => format!("&{}", self.data_label(*g)),
            Root::Stored(g) => format!("[{}]", self.data_label(*g)),
            Root::Other => "object".into(),
        }
    }

    /// The vtables of the objects code stores a pointer to into the global at `g`, and whether
    /// some stored value isn't traced; `None` when none is.
    fn stored_vtables(&self, cx: &mut Ctx, g: u32) -> Result<Option<(BTreeSet<u32>, bool)>> {
        let writers: Vec<u32> = self
            .conn
            .prepare_cached(
                "SELECT DISTINCT from_func FROM xrefs WHERE to_rva=?1 AND kind='write' AND from_func IS NOT NULL",
            )?
            .query_map([g], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let mut vts = BTreeSet::new();
        let mut partial = false;
        for w in writers {
            let s = cx.analyze(w, 0);
            for (at, v, _) in &s.stores {
                if *at != g {
                    continue;
                }
                match v {
                    Some(v) => vts.extend(v.iter().copied()),
                    None => partial = true,
                }
            }
        }
        Ok((!vts.is_empty()).then_some((vts, partial)))
    }
}
