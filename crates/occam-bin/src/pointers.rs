//! Where a function's pointers to globals go: the memory it reads and writes at a global's
//! address plus an offset, either directly (`[rip+g]`) or through a register holding `&g + n`.
//! The register gets that address from a `lea`, a `mov` of the address, a copy or an added
//! constant. It may also be an argument the function passes to a callee, or a callee's return
//! value. Also tracked: the addresses it lets go where they can't be followed (stored,
//! pushed, passed to an import or an indirect call, indexed).
//!
//! A forward dataflow over the function's blocks; at a join a register keeps its value only if
//! every path agrees. Callees are summarised the same way, with their arguments as symbolic
//! bases, to a fixed depth.

use std::collections::{HashMap, HashSet, VecDeque};
use std::rc::Rc;

use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory,
    InstructionInfoOptions, Mnemonic, OpAccess, OpKind, Register,
};

use crate::db::BinDb;
use crate::deps::writable;

/// How deep callee summaries go; past it, a pointer passed to a call escapes.
const MAX_DEPTH: u32 = 4;
/// Callees this small are summarised for what they return even when passed no pointer.
const GETTER_BYTES: u32 = 128;

/// A function's decoded instructions and its loops (`(head, back-edge)` spans).
pub(crate) struct Body {
    pub insns: Vec<Instruction>,
    pub loops: Vec<(u64, u64)>,
}

/// What a pointer is relative to: a global, or one of the function's register arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Base {
    Global(u32),
    Arg(u8),
}

/// Where a pointer was computed: `(function, site)`.
pub(crate) type Origin = Option<(u32, u32)>;

#[derive(Clone, Copy, Debug)]
enum Val {
    Ptr { base: Base, off: i64, via: Origin },
    Const(u64),
}

impl PartialEq for Val {
    fn eq(&self, o: &Self) -> bool {
        match (self, o) {
            (
                Val::Ptr { base, off, .. },
                Val::Ptr {
                    base: b2, off: o2, ..
                },
            ) => base == b2 && off == o2,
            (Val::Const(a), Val::Const(b)) => a == b,
            _ => false,
        }
    }
}

type State = [Option<Val>; 16];

/// A read or write of `width` bytes at `base + off`.
#[derive(Clone, Debug)]
pub(crate) struct MemUse {
    /// The function the instruction is in (a callee's, for a pointer passed to it).
    pub func: u32,
    pub site: u32,
    pub base: Base,
    pub off: i64,
    pub width: u32,
    pub read: bool,
    pub write: bool,
    /// The constant a write stores.
    pub value: Option<u64>,
    /// Where the pointer was computed; `None` for a direct `[rip+g]` access.
    pub via: Origin,
}

/// `base + off` let go at `site` where it can't be followed.
#[derive(Clone, Debug)]
pub(crate) struct Escape {
    pub func: u32,
    pub site: u32,
    pub base: Base,
    pub off: i64,
}

#[derive(Debug, Default)]
pub(crate) struct Analysis {
    pub uses: Vec<MemUse>,
    pub escapes: Vec<Escape>,
    /// What every `ret` returns in `rax`, when they agree.
    returns: Option<Val>,
    /// Not analysed (a cycle, or past `MAX_DEPTH`): pointers passed in escape.
    opaque: bool,
}

impl Analysis {
    /// The global address the function returns, if it always returns the same one.
    pub fn returns_global(&self) -> Option<u32> {
        match self.returns {
            Some(Val::Ptr {
                base: Base::Global(g),
                off,
                ..
            }) => u32::try_from(g as i64 + off).ok(),
            _ => None,
        }
    }
}

/// Analyses and decoded bodies, cached per function.
pub(crate) struct Pointers<'a> {
    db: &'a BinDb,
    /// By function and the arguments followed (bit `i`: the `i`th register argument).
    memo: HashMap<(u32, u8), Rc<Analysis>>,
    busy: HashSet<(u32, u8)>,
    bodies: HashMap<u32, Rc<Body>>,
    /// A call target's function (through thunks), and whether it is small enough to be a
    /// getter.
    callees: HashMap<u32, (Option<u32>, bool)>,
    info: InstructionInfoFactory,
}

fn gpr(r: Register) -> Option<usize> {
    let f = r.full_register();
    f.is_gpr64().then(|| f.number())
}

const ARGS: [Register; 4] = [Register::RCX, Register::RDX, Register::R8, Register::R9];
const VOLATILE: [Register; 7] = [
    Register::RAX,
    Register::RCX,
    Register::RDX,
    Register::R8,
    Register::R9,
    Register::R10,
    Register::R11,
];

fn mask(v: u64, bytes: u32) -> u64 {
    if bytes >= 8 {
        v
    } else {
        v & ((1u64 << (bytes * 8)) - 1)
    }
}

/// `returns` across `ret`s: unset, one value, or disagreement.
#[derive(Clone, Copy, PartialEq)]
enum Ret {
    Unset,
    One(Val),
    Mixed,
}

impl<'a> Pointers<'a> {
    pub fn new(db: &'a BinDb) -> Self {
        Self {
            db,
            memo: HashMap::new(),
            busy: HashSet::new(),
            bodies: HashMap::new(),
            callees: HashMap::new(),
            info: InstructionInfoFactory::new(),
        }
    }

    pub fn body(&mut self, f: u32) -> Rc<Body> {
        if let Some(b) = self.bodies.get(&f) {
            return b.clone();
        }
        let b = Rc::new(self.db.body(f));
        self.bodies.insert(f, b.clone());
        b
    }

    /// What `f` does with pointers to globals.
    pub fn analyze(&mut self, f: u32) -> Rc<Analysis> {
        self.analyze_at(f, 0, 0)
    }

    /// `args`: also follow the pointers passed in these of `rcx`, `rdx`, `r8`, `r9` (a callee
    /// summary).
    fn analyze_at(&mut self, f: u32, depth: u32, args: u8) -> Rc<Analysis> {
        if let Some(a) = self.memo.get(&(f, args)) {
            return a.clone();
        }
        if depth > MAX_DEPTH || !self.busy.insert((f, args)) {
            return Rc::new(Analysis {
                opaque: true,
                ..Default::default()
            });
        }
        let a = Rc::new(self.run(f, depth, args));
        self.busy.remove(&(f, args));
        self.memo.insert((f, args), a.clone());
        a
    }

    fn run(&mut self, f: u32, depth: u32, args: u8) -> Analysis {
        let body = self.body(f);
        let insns = &body.insns;
        let mut a = Analysis::default();
        if insns.is_empty() {
            return a;
        }
        let index = |ip: u64| {
            let i = insns.partition_point(|x| x.ip() < ip);
            (i < insns.len() && insns[i].ip() == ip).then_some(i)
        };
        // Blocks: start at the entry, branch targets, and after anything that isn't straight
        // flow or a call.
        let mut leaders: Vec<usize> = vec![0];
        for (i, ins) in insns.iter().enumerate() {
            if matches!(
                ins.flow_control(),
                FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
            ) && let Some(t) = index(ins.near_branch_target())
            {
                leaders.push(t);
            }
            let next = insns.get(i + 1);
            if next.is_some_and(|n| n.ip() != ins.next_ip())
                || !matches!(ins.flow_control(), FlowControl::Next | FlowControl::Call)
            {
                leaders.push(i + 1);
            }
        }
        leaders.retain(|&l| l < insns.len());
        leaders.sort_unstable();
        leaders.dedup();
        let block_of = |i: usize| leaders.partition_point(|&l| l <= i) - 1;
        let n = leaders.len();
        let ends: Vec<usize> = (0..n)
            .map(|b| leaders.get(b + 1).copied().unwrap_or(insns.len()))
            .collect();
        let succ = |b: usize| -> Vec<usize> {
            let last = &insns[ends[b] - 1];
            let mut s = Vec::new();
            let falls = ends[b] < insns.len() && insns[ends[b]].ip() == last.next_ip();
            match last.flow_control() {
                FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall => {
                    if falls {
                        s.push(b + 1);
                    }
                }
                FlowControl::ConditionalBranch => {
                    if falls {
                        s.push(b + 1);
                    }
                    if let Some(t) = index(last.near_branch_target()) {
                        s.push(block_of(t));
                    }
                }
                FlowControl::UnconditionalBranch => {
                    if let Some(t) = index(last.near_branch_target()) {
                        s.push(block_of(t));
                    }
                }
                _ => {}
            }
            s
        };
        // A jump out of the function is a tail call.
        let tail = |ins: &Instruction| {
            ins.flow_control() == FlowControl::UnconditionalBranch
                && matches!(ins.op0_kind(), OpKind::NearBranch64 | OpKind::NearBranch32)
                && index(ins.near_branch_target()).is_none()
        };
        // Each instruction's general registers read and written, as bit masks.
        let regs: Vec<(u16, u16)> = insns
            .iter()
            .map(|ins| {
                self.info
                    .info_options(ins, InstructionInfoOptions::NO_MEMORY_USAGE)
                    .used_registers()
                    .iter()
                    .fold((0u16, 0u16), |(rd, wr), u| {
                        let Some(r) = gpr(u.register()) else {
                            return (rd, wr);
                        };
                        let bit = 1u16 << r;
                        match u.access() {
                            OpAccess::Read | OpAccess::CondRead => (rd | bit, wr),
                            OpAccess::Write | OpAccess::CondWrite => (rd, wr | bit),
                            OpAccess::ReadWrite | OpAccess::ReadCondWrite => (rd | bit, wr | bit),
                            _ => (rd, wr),
                        }
                    })
            })
            .collect();
        let entry = index(self.db.va(f)).map(block_of).unwrap_or(0);
        let mut start: State = [None; 16];
        for (i, r) in ARGS
            .iter()
            .enumerate()
            .filter(|(i, _)| args & (1 << i) != 0)
        {
            start[gpr(*r).unwrap()] = Some(Val::Ptr {
                base: Base::Arg(i as u8),
                off: 0,
                via: None,
            });
        }
        let mut ins_state: Vec<Option<State>> = vec![None; n];
        ins_state[entry] = Some(start);
        let mut work: VecDeque<usize> = VecDeque::from([entry]);
        let mut ret = Ret::Unset;
        loop {
            while let Some(b) = work.pop_front() {
                let mut st = ins_state[b].unwrap();
                for k in leaders[b]..ends[b] {
                    let ins = &insns[k];
                    self.step(f, ins, regs[k], tail(ins), &mut st, None, &mut ret, depth);
                }
                for s in succ(b) {
                    let merged = match ins_state[s] {
                        None => st,
                        Some(old) => {
                            let mut m = old;
                            for (r, v) in m.iter_mut().enumerate() {
                                if *v != st[r] {
                                    *v = None;
                                }
                            }
                            m
                        }
                    };
                    if ins_state[s] != Some(merged) {
                        ins_state[s] = Some(merged);
                        work.push_back(s);
                    }
                }
            }
            // Blocks no edge reaches (jump table cases): start them knowing nothing.
            for (b, s) in ins_state.iter_mut().enumerate() {
                if s.is_none() {
                    *s = Some([None; 16]);
                    work.push_back(b);
                }
            }
            if work.is_empty() {
                break;
            }
        }
        ret = Ret::Unset;
        for b in 0..n {
            let mut st = ins_state[b].unwrap();
            for k in leaders[b]..ends[b] {
                let ins = &insns[k];
                self.step(
                    f,
                    ins,
                    regs[k],
                    tail(ins),
                    &mut st,
                    Some(&mut a),
                    &mut ret,
                    depth,
                );
            }
        }
        a.returns = match ret {
            Ret::One(v) => Some(v),
            _ => None,
        };
        let mut seen = HashSet::new();
        a.uses
            .retain(|u| seen.insert((u.func, u.site, u.base, u.off, u.read, u.write)));
        let mut seen = HashSet::new();
        a.escapes
            .retain(|e| seen.insert((e.func, e.site, e.base, e.off)));
        a
    }

    /// One instruction's effect on `st`, recording uses and escapes into `rec`.
    #[allow(clippy::too_many_arguments)]
    fn step(
        &mut self,
        f: u32,
        ins: &Instruction,
        regs: (u16, u16),
        tail: bool,
        st: &mut State,
        mut rec: Option<&mut Analysis>,
        ret: &mut Ret,
        depth: u32,
    ) {
        let db = self.db;
        let pe = &db.pe;
        let Some(site) = pe.ptr_to_rva(ins.ip()) else {
            return;
        };
        let escape = |rec: &mut Option<&mut Analysis>, v: Val| {
            if let (Some(a), Val::Ptr { base, off, .. }) = (rec.as_deref_mut(), v) {
                a.escapes.push(Escape {
                    func: f,
                    site,
                    base,
                    off,
                });
            }
        };
        let global = |va: u64| pe.ptr_to_rva(va).filter(|&g| writable(pe, g));
        let mnem = ins.mnemonic();
        let mut allowed = [false; 16];
        // The register this instruction sets to a tracked value, if any.
        let mut defined: Option<(usize, Option<Val>)> = None;
        let dest = (ins.op_count() > 0 && ins.op0_kind() == OpKind::Register)
            .then(|| ins.op0_register())
            .filter(|r| r.full_register().is_gpr64());
        let dest64 = dest.filter(|r| r.is_gpr64()).and_then(gpr);

        if let Some(n) = (0..ins.op_count()).find(|&n| ins.op_kind(n) == OpKind::Memory) {
            let target = if ins.is_ip_rel_memory_operand() {
                global(ins.ip_rel_memory_address()).map(|g| (Base::Global(g), 0i64, None))
            } else if let Some(b) = gpr(ins.memory_base())
                && let Some(Val::Ptr { base, off, via }) = st[b]
            {
                allowed[b] = true;
                if ins.memory_index() == Register::None {
                    Some((base, off + ins.memory_displacement64() as i64, via))
                } else {
                    if mnem != Mnemonic::Lea {
                        escape(&mut rec, st[b].unwrap());
                    }
                    None
                }
            } else {
                None
            };
            if mnem == Mnemonic::Lea {
                if let Some(d) = dest64 {
                    defined = Some((
                        d,
                        target.map(|(base, off, via)| Val::Ptr {
                            base,
                            off,
                            via: via.or(Some((f, site))),
                        }),
                    ));
                }
            } else if let Some((base, off, via)) = target
                && rec.is_some()
            {
                let opts = InstructionInfoOptions::NO_REGISTER_USAGE
                    | InstructionInfoOptions::NO_MEMORY_USAGE;
                let access = self.info.info_options(ins, opts).op_access(n);
                let read = matches!(
                    access,
                    OpAccess::Read
                        | OpAccess::CondRead
                        | OpAccess::ReadWrite
                        | OpAccess::ReadCondWrite
                );
                let write = matches!(
                    access,
                    OpAccess::Write
                        | OpAccess::CondWrite
                        | OpAccess::ReadWrite
                        | OpAccess::ReadCondWrite
                );
                let width = ins.memory_size().size() as u32;
                let value = (write && mnem == Mnemonic::Mov && n == 0)
                    .then(|| match ins.op1_kind() {
                        OpKind::Register => match gpr(ins.op1_register()).and_then(|r| st[r]) {
                            Some(Val::Const(c)) => Some(c),
                            _ => None,
                        },
                        OpKind::Immediate8
                        | OpKind::Immediate16
                        | OpKind::Immediate32
                        | OpKind::Immediate8to32
                        | OpKind::Immediate32to64 => Some(ins.immediate(1)),
                        _ => None,
                    })
                    .flatten()
                    .map(|v| mask(v, width));
                if let Some(a) = rec.as_deref_mut()
                    && (read || write)
                {
                    a.uses.push(MemUse {
                        func: f,
                        site,
                        base,
                        off,
                        width: width.max(1),
                        read,
                        write,
                        value,
                        via,
                    });
                }
            }
        }

        let flow = ins.flow_control();
        if matches!(flow, FlowControl::Call | FlowControl::IndirectCall)
            || tail
            || (flow == FlowControl::IndirectBranch && ins.is_ip_rel_memory_operand())
        {
            self.call(f, site, ins, st, &mut rec, depth);
            return;
        }
        if flow == FlowControl::Return {
            let r = st[0];
            *ret = match (*ret, r) {
                (Ret::Unset, Some(v)) => Ret::One(v),
                (Ret::One(old), Some(v)) if old == v => Ret::One(old),
                _ => Ret::Mixed,
            };
            return;
        }

        // An immediate holding a global's address.
        for n in 0..ins.op_count() {
            if !matches!(
                ins.op_kind(n),
                OpKind::Immediate64 | OpKind::Immediate32to64
            ) {
                continue;
            }
            if let Some(g) = global(ins.immediate(n)) {
                let v = Val::Ptr {
                    base: Base::Global(g),
                    off: 0,
                    via: Some((f, site)),
                };
                match dest64 {
                    Some(d) if mnem == Mnemonic::Mov => defined = Some((d, Some(v))),
                    _ => escape(&mut rec, v),
                }
            }
        }

        match mnem {
            Mnemonic::Mov if defined.is_none() => {
                if let Some(d) = dest.and_then(gpr) {
                    let size = dest.unwrap().size() as u32;
                    let v = match ins.op1_kind() {
                        OpKind::Register => {
                            let s = gpr(ins.op1_register());
                            if let Some(s) = s {
                                allowed[s] = true;
                            }
                            match (s.and_then(|s| st[s]), size) {
                                (Some(v @ Val::Ptr { .. }), 8) if ins.op1_register().is_gpr64() => {
                                    Some(v)
                                }
                                (Some(Val::Const(c)), 4 | 8) => Some(Val::Const(mask(c, size))),
                                _ => None,
                            }
                        }
                        OpKind::Immediate8
                        | OpKind::Immediate16
                        | OpKind::Immediate32
                        | OpKind::Immediate8to32
                        | OpKind::Immediate32to64
                        | OpKind::Immediate64
                            if size >= 4 =>
                        {
                            Some(Val::Const(mask(ins.immediate(1), size)))
                        }
                        _ => None,
                    };
                    defined = Some((d, v));
                }
            }
            Mnemonic::Xor
                if ins.op_count() == 2
                    && ins.op1_kind() == OpKind::Register
                    && dest.is_some_and(|d| d == ins.op1_register() && d.size() >= 4) =>
            {
                let d = gpr(dest.unwrap()).unwrap();
                allowed[d] = true;
                defined = Some((d, Some(Val::Const(0))));
            }
            Mnemonic::Add | Mnemonic::Sub
                if dest64.is_some()
                    && matches!(
                        ins.op1_kind(),
                        OpKind::Immediate8to64 | OpKind::Immediate32to64
                    ) =>
            {
                let d = dest64.unwrap();
                allowed[d] = true;
                let k = ins.immediate(1) as i64;
                defined = Some((
                    d,
                    match st[d] {
                        Some(Val::Ptr { base, off, via }) => Some(Val::Ptr {
                            base,
                            off: if mnem == Mnemonic::Add {
                                off + k
                            } else {
                                off - k
                            },
                            via,
                        }),
                        _ => None,
                    },
                ));
            }
            // Comparing a pointer doesn't let it go.
            Mnemonic::Cmp | Mnemonic::Test => allowed = [true; 16],
            _ => {}
        }

        // Any other read of a tracked pointer lets it go; any write forgets the register.
        let (reads, writes) = regs;
        for r in 0..16 {
            if reads & (1 << r) != 0
                && !allowed[r]
                && let Some(v) = st[r]
            {
                escape(&mut rec, v);
            }
            if writes & (1 << r) != 0 {
                st[r] = None;
            }
        }
        if let Some((d, v)) = defined {
            st[d] = v;
        }
    }

    /// A call (or tail jump): what the callee does with pointers passed in `rcx`, `rdx`, `r8`,
    /// `r9`, and what it returns.
    fn call(
        &mut self,
        f: u32,
        site: u32,
        ins: &Instruction,
        st: &mut State,
        rec: &mut Option<&mut Analysis>,
        depth: u32,
    ) {
        let db = self.db;
        let target = matches!(ins.op0_kind(), OpKind::NearBranch64 | OpKind::NearBranch32)
            .then(|| db.pe.ptr_to_rva(ins.near_branch_target()))
            .flatten();
        let (callee, small) = match target {
            None => (None, false),
            Some(t) => *self.callees.entry(t).or_insert_with(|| {
                let t = db.thunk_final(t);
                let c = (!db.pe.iat_by_rva.contains_key(&t))
                    .then(|| db.function_at(t))
                    .flatten();
                (
                    c.as_ref().map(|r| r.rva),
                    c.is_some_and(|r| r.end_rva.saturating_sub(r.rva) <= GETTER_BYTES),
                )
            }),
        };
        let args: Vec<Option<Val>> = ARGS.iter().map(|r| st[gpr(*r).unwrap()]).collect();
        // Summarise the callee when it gets a pointer, or is small enough to be a getter.
        let passes = args
            .iter()
            .enumerate()
            .filter(|(_, v)| matches!(v, Some(Val::Ptr { .. })))
            .fold(0u8, |m, (i, _)| m | 1 << i);
        let summary = callee
            .filter(|&c| passes != 0 || small || self.memo.contains_key(&(c, 0)))
            .map(|c| self.analyze_at(c, depth + 1, passes));
        if let Some(a) = rec.as_deref_mut() {
            for (i, v) in args.iter().enumerate() {
                let Some(Val::Ptr { base, off, via }) = *v else {
                    continue;
                };
                match &summary {
                    Some(s) if !s.opaque => {
                        for u in s.uses.iter().filter(|u| u.base == Base::Arg(i as u8)) {
                            a.uses.push(MemUse {
                                base,
                                off: off + u.off,
                                via: u.via.or(via),
                                ..u.clone()
                            });
                        }
                        for e in s.escapes.iter().filter(|e| e.base == Base::Arg(i as u8)) {
                            a.escapes.push(Escape {
                                base,
                                off: off + e.off,
                                ..e.clone()
                            });
                        }
                    }
                    _ => a.escapes.push(Escape {
                        func: f,
                        site,
                        base,
                        off,
                    }),
                }
            }
        }
        for r in VOLATILE {
            st[gpr(r).unwrap()] = None;
        }
        st[0] = match summary.as_deref().and_then(|s| s.returns) {
            Some(Val::Ptr {
                base: Base::Arg(i),
                off,
                ..
            }) => match args.get(i as usize).copied().flatten() {
                Some(Val::Ptr { base, off: o, via }) => Some(Val::Ptr {
                    base,
                    off: o + off,
                    via,
                }),
                _ => None,
            },
            Some(Val::Ptr { base, off, via }) => Some(Val::Ptr {
                base,
                off,
                via: via.or(Some((f, site))),
            }),
            other => other,
        };
    }
}

impl BinDb {
    pub(crate) fn body(&self, f: u32) -> Body {
        let mut ranges = self.function_ranges(f);
        if ranges.is_empty()
            && let Some(row) = self.function_at(f)
        {
            ranges.push((row.rva, row.end_rva));
        }
        let mut insns = Vec::new();
        for (b, e) in &ranges {
            let Some(bytes) = self.pe.slice_at_rva(*b, (e - b) as usize) else {
                continue;
            };
            let mut dec = Decoder::with_ip(64, bytes, self.va(*b), DecoderOptions::NONE);
            while dec.can_decode() {
                let ins = dec.decode();
                if !ins.is_invalid() {
                    insns.push(ins);
                }
            }
        }
        insns.sort_by_key(|i| i.ip());
        let inside = |va: u64| {
            ranges
                .iter()
                .any(|(b, e)| va >= self.va(*b) && va < self.va(*e))
        };
        let loops = insns
            .iter()
            .filter(|i| {
                matches!(
                    i.flow_control(),
                    FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
                ) && matches!(i.op0_kind(), OpKind::NearBranch64 | OpKind::NearBranch32)
                    && i.near_branch_target() <= i.ip()
                    && inside(i.near_branch_target())
            })
            .map(|i| (i.near_branch_target(), i.ip()))
            .collect();
        Body { insns, loops }
    }
}
