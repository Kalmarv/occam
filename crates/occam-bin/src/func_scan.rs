//! One linear pass over a function's instructions for `occam bin analyze`, needing only the
//! loaded image and the function table (so it runs on every core without the database):
//! thin accessors, function addresses taken and where they go (callback registrations),
//! atomic and wait/wake operations on globals or on memory reached through a register
//! argument (a lock wrapper), and the calls that pass a global's address or a register
//! argument on.
//!
//! Registers are followed forward in address order, without merging at joins: a value stays
//! known until something writes the register or a call clobbers it.

use iced_x86::{
    FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register,
};

use crate::cfg::gpr;
use crate::deps::writable;
use crate::getters::{
    ARG_REGS, GETTER_MAX_BYTES, GetterShape, SetterShape, getter_shape_of, setter_shape_of,
};
use crate::pe::PeBinary;

/// What an atomic or synchronizing operation does to its target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Role {
    /// Adds a positive amount (`lock inc`, `lock xadd` of a positive constant, a
    /// `cmpxchg` of the old value plus one).
    Inc,
    /// Adds a negative amount.
    Dec,
    /// Sets bits or a nonzero constant (`lock or`, `lock bts`, `xchg` of a nonzero constant).
    Set,
    /// Clears bits or stores zero (`lock and`, `lock btr`, `xchg` of 0, `ResetEvent`, a plain
    /// store of 0 to an object something sets atomically).
    Clear,
    /// A read-modify-write whose direction is unknown.
    Rmw,
    Acquire,
    Release,
    Wait,
    Wake,
    /// `InitializeCriticalSection`, `InitializeSRWLock`, `DeleteCriticalSection`, ...
    Init,
    /// A plain constant store that is not a release (an initial value or a reset).
    Store,
}

impl Role {
    pub const ALL: [Role; 11] = [
        Role::Inc,
        Role::Dec,
        Role::Set,
        Role::Clear,
        Role::Rmw,
        Role::Acquire,
        Role::Release,
        Role::Wait,
        Role::Wake,
        Role::Init,
        Role::Store,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Role::Inc => "inc",
            Role::Dec => "dec",
            Role::Set => "set",
            Role::Clear => "clear",
            Role::Rmw => "rmw",
            Role::Acquire => "acquire",
            Role::Release => "release",
            Role::Wait => "wait",
            Role::Wake => "wake",
            Role::Init => "init",
            Role::Store => "store",
        }
    }

    /// The roles that undo each other; a lock with only one side of a pair is asymmetric.
    pub const PAIRS: [(Role, Role); 4] = [
        (Role::Inc, Role::Dec),
        (Role::Set, Role::Clear),
        (Role::Acquire, Role::Release),
        (Role::Wait, Role::Wake),
    ];

    /// Taking side (`dec`, `set`, `acquire`, `wait`) or giving side (`inc`, `clear`,
    /// `release`, `wake`); `rmw` is either.
    pub fn sides(self) -> (bool, bool) {
        match self {
            Role::Dec | Role::Set | Role::Acquire | Role::Wait => (true, false),
            Role::Inc | Role::Clear | Role::Release | Role::Wake => (false, true),
            Role::Rmw => (true, true),
            Role::Init | Role::Store => (false, false),
        }
    }
}

/// The role of a Windows synchronization import on what its first argument points at (or, for
/// handles, on the global the handle was loaded from).
pub(crate) fn sync_api(name: &str) -> Option<Role> {
    let n = name.rsplit('!').next().unwrap_or(name);
    Some(match n {
        "EnterCriticalSection"
        | "TryEnterCriticalSection"
        | "AcquireSRWLockExclusive"
        | "AcquireSRWLockShared"
        | "TryAcquireSRWLockExclusive"
        | "TryAcquireSRWLockShared" => Role::Acquire,
        "LeaveCriticalSection"
        | "ReleaseSRWLockExclusive"
        | "ReleaseSRWLockShared"
        | "ReleaseMutex"
        | "ReleaseSemaphore" => Role::Release,
        "WaitForSingleObject"
        | "WaitForSingleObjectEx"
        | "WaitOnAddress"
        | "SleepConditionVariableCS"
        | "SleepConditionVariableSRW" => Role::Wait,
        "SetEvent"
        | "WakeByAddressSingle"
        | "WakeByAddressAll"
        | "WakeConditionVariable"
        | "WakeAllConditionVariable" => Role::Wake,
        "ResetEvent" => Role::Clear,
        "InitializeCriticalSection"
        | "InitializeCriticalSectionAndSpinCount"
        | "InitializeCriticalSectionEx"
        | "DeleteCriticalSection"
        | "InitializeSRWLock"
        | "InitializeConditionVariable" => Role::Init,
        _ => return None,
    })
}

/// The function table the scan resolves code addresses against.
pub(crate) struct FuncTable {
    /// Function entries, sorted.
    pub entries: Vec<u32>,
    /// Thunk -> what it jumps to.
    pub thunks: std::collections::HashMap<u32, u32>,
}

impl FuncTable {
    pub fn is_entry(&self, rva: u32) -> bool {
        self.entries.binary_search(&rva).is_ok()
    }

    /// Follow thunks to their final target.
    pub fn final_target(&self, rva: u32) -> u32 {
        let mut cur = rva;
        for _ in 0..8 {
            match self.thunks.get(&cur) {
                Some(&t) => cur = t,
                None => break,
            }
        }
        cur
    }
}

/// Where a call goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Callee {
    Func(u32),
    /// Through an import slot (directly or through a thunk).
    Import(u32),
    Indirect,
}

impl Callee {
    pub fn rva(self) -> Option<u32> {
        match self {
            Callee::Func(r) | Callee::Import(r) => Some(r),
            Callee::Indirect => None,
        }
    }
}

/// A function address taken and where it went first.
#[derive(Clone, Debug)]
pub(crate) struct CallbackSite {
    pub site: u32,
    pub target: u32,
    /// `global` (stored into a global), `field` (stored into memory through a register),
    /// `stack` (stored on the stack), `arg` (passed to a call) or `taken` (none of these
    /// within the function).
    pub how: &'static str,
    /// The global stored into, for `global`.
    pub sink: Option<u32>,
    /// The call it was passed to, for `arg`.
    pub callee: Option<Callee>,
    pub arg: Option<u8>,
}

/// An atomic or synchronizing operation on a global.
#[derive(Clone, Debug)]
pub(crate) struct SyncSite {
    pub site: u32,
    pub global: u32,
    pub role: Role,
    /// The mnemonic or import name.
    pub op: String,
    /// The wrapper it went through (a function given the global's address).
    pub via: Option<u32>,
}

/// An atomic or synchronizing operation on `[arg + disp]`: the function is a wrapper.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct ArgSync {
    pub arg: u8,
    pub disp: i64,
    pub role: Role,
    pub op: String,
}

/// A call passing `&global` in register argument `arg`.
#[derive(Clone, Debug)]
pub(crate) struct GlobalArg {
    pub site: u32,
    pub callee: u32,
    pub arg: u8,
    pub global: u32,
}

/// A call passing the function's own register argument `from` (plus `disp`) on as `arg`.
#[derive(Clone, Debug)]
pub(crate) struct ArgPass {
    pub callee: u32,
    pub arg: u8,
    pub from: u8,
    pub disp: i64,
}

/// A plain store of a constant into a global (a lock released by `mov [g], 0`).
#[derive(Clone, Debug)]
pub(crate) struct ConstStore {
    pub site: u32,
    pub global: u32,
    pub zero: bool,
}

#[derive(Default)]
pub(crate) struct FnFacts {
    pub getter: Option<GetterShape>,
    pub setter: Option<SetterShape>,
    pub callbacks: Vec<CallbackSite>,
    pub sync: Vec<SyncSite>,
    pub arg_sync: Vec<ArgSync>,
    pub global_args: Vec<GlobalArg>,
    pub arg_pass: Vec<ArgPass>,
    pub stores: Vec<ConstStore>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum V {
    Unknown,
    /// The address of a writable global (plus an offset already folded in).
    Addr(u32),
    /// The value loaded from a global, plus `delta`.
    Val {
        g: u32,
        delta: i64,
    },
    Const(i64),
    /// Register argument `.0` as passed in, plus `.1`.
    Arg(u8, i64),
    /// A function's address, taken at `site`.
    Func {
        target: u32,
        site: u32,
    },
}

enum Mem {
    Global(u32),
    Arg(u8, i64),
    Stack,
    Other,
}

struct Scan<'a> {
    pe: &'a PeBinary,
    funcs: &'a FuncTable,
    regs: [V; 16],
    /// Function address sites not yet consumed, with their targets.
    pending: Vec<(u32, u32)>,
    out: FnFacts,
}

impl Scan<'_> {
    fn rva(&self, va: u64) -> Option<u32> {
        self.pe.ptr_to_rva(va)
    }

    fn reg(&self, r: Register) -> V {
        gpr(r).map(|i| self.regs[i]).unwrap_or(V::Unknown)
    }

    fn mem(&self, ins: &Instruction) -> Mem {
        if ins.is_ip_rel_memory_operand() {
            return match self.rva(ins.ip_rel_memory_address()) {
                Some(t) if writable(self.pe, t) => Mem::Global(t),
                _ => Mem::Other,
            };
        }
        let base = ins.memory_base();
        if matches!(base.full_register(), Register::RSP | Register::RBP) {
            return Mem::Stack;
        }
        if ins.memory_index() != Register::None {
            return Mem::Other;
        }
        let disp = ins.memory_displacement64() as i64;
        match self.reg(base) {
            V::Addr(g) => (g as i64)
                .checked_add(disp)
                .and_then(|a| u32::try_from(a).ok())
                .map_or(Mem::Other, Mem::Global),
            V::Arg(a, off) => Mem::Arg(a, off + disp),
            _ => Mem::Other,
        }
    }

    fn sync(&mut self, ins: &Instruction, at: Mem, role: Role, op: String) {
        let site = self.rva(ins.ip()).unwrap_or(0);
        match at {
            Mem::Global(g) => self.out.sync.push(SyncSite {
                site,
                global: g,
                role,
                op,
                via: None,
            }),
            Mem::Arg(arg, disp) => self.out.arg_sync.push(ArgSync {
                arg,
                disp,
                role,
                op,
            }),
            Mem::Stack | Mem::Other => {}
        }
    }

    fn consume(
        &mut self,
        site: u32,
        how: &'static str,
        sink: Option<u32>,
        callee: Option<Callee>,
        arg: Option<u8>,
    ) {
        if let Some(i) = self.pending.iter().position(|&(s, _)| s == site) {
            let (_, target) = self.pending.swap_remove(i);
            self.out.callbacks.push(CallbackSite {
                site,
                target,
                how,
                sink,
                callee,
                arg,
            });
        }
    }

    /// The sign of what an atomic adds, from an immediate or a register holding a constant.
    fn delta_role(&self, ins: &Instruction, op: u32, negate: bool) -> Role {
        let c = match ins.op_kind(op) {
            OpKind::Register => match self.reg(ins.op_register(op)) {
                V::Const(c) => Some(c),
                _ => None,
            },
            OpKind::Immediate8
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32
            | OpKind::Immediate32to64 => Some(ins.immediate(op) as i64),
            _ => None,
        };
        match c.map(|c| if negate { -c } else { c }) {
            Some(c) if c > 0 => Role::Inc,
            Some(c) if c < 0 => Role::Dec,
            _ => Role::Rmw,
        }
    }

    fn atomic(&mut self, ins: &Instruction) {
        let Some(mi) = (0..ins.op_count()).find(|&i| ins.op_kind(i) == OpKind::Memory) else {
            return;
        };
        let other = if mi == 0 { 1 } else { 0 };
        let m = ins.mnemonic();
        let role = match m {
            Mnemonic::Inc => Role::Inc,
            Mnemonic::Dec => Role::Dec,
            Mnemonic::Add | Mnemonic::Xadd => self.delta_role(ins, 1, false),
            Mnemonic::Sub => self.delta_role(ins, 1, true),
            Mnemonic::Or | Mnemonic::Bts => Role::Set,
            Mnemonic::And | Mnemonic::Btr => Role::Clear,
            Mnemonic::Xchg => match self.reg(ins.op_register(other)) {
                V::Const(0) => Role::Clear,
                V::Const(_) => Role::Set,
                _ => Role::Rmw,
            },
            Mnemonic::Cmpxchg => match self.reg(ins.op1_register()) {
                V::Const(0) => Role::Clear,
                V::Const(_) => Role::Set,
                V::Val { delta, .. } if delta > 0 => Role::Inc,
                V::Val { delta, .. } if delta < 0 => Role::Dec,
                _ => Role::Rmw,
            },
            _ => Role::Rmw,
        };
        let at = self.mem(ins);
        let op = format!("{m:?}").to_ascii_lowercase();
        self.sync(ins, at, role, op);
    }

    fn callee(&self, ins: &Instruction) -> Callee {
        match ins.op0_kind() {
            OpKind::NearBranch64 | OpKind::NearBranch32 => {
                let Some(t) = self.rva(ins.near_branch_target()) else {
                    return Callee::Indirect;
                };
                let f = self.funcs.final_target(t);
                if self.pe.iat_by_rva.contains_key(&f) {
                    Callee::Import(f)
                } else {
                    Callee::Func(f)
                }
            }
            OpKind::Memory if ins.is_ip_rel_memory_operand() => {
                match self.rva(ins.ip_rel_memory_address()) {
                    Some(t) if self.pe.iat_by_rva.contains_key(&t) => Callee::Import(t),
                    _ => Callee::Indirect,
                }
            }
            _ => Callee::Indirect,
        }
    }

    fn call(&mut self, ins: &Instruction) {
        let site = self.rva(ins.ip()).unwrap_or(0);
        let callee = self.callee(ins);
        for (i, r) in ARG_REGS.into_iter().enumerate() {
            let v = self.reg(r);
            match v {
                V::Func { site: s, .. } => {
                    self.consume(s, "arg", None, Some(callee), Some(i as u8))
                }
                V::Addr(g) => {
                    if let Callee::Func(c) = callee {
                        self.out.global_args.push(GlobalArg {
                            site,
                            callee: c,
                            arg: i as u8,
                            global: g,
                        });
                    }
                }
                V::Arg(from, disp) => {
                    if let Callee::Func(c) = callee {
                        self.out.arg_pass.push(ArgPass {
                            callee: c,
                            arg: i as u8,
                            from,
                            disp,
                        });
                    }
                }
                _ => {}
            }
        }
        if let Callee::Import(slot) = callee
            && let Some(name) = self.pe.iat_by_rva.get(&slot)
            && let Some(role) = sync_api(name)
        {
            let op = name.rsplit('!').next().unwrap_or(name).to_string();
            match self.reg(Register::RCX) {
                V::Addr(g) | V::Val { g, .. } => self.out.sync.push(SyncSite {
                    site,
                    global: g,
                    role,
                    op,
                    via: None,
                }),
                V::Arg(arg, disp) => self.out.arg_sync.push(ArgSync {
                    arg,
                    disp,
                    role,
                    op,
                }),
                _ => {}
            }
        }
        for r in [
            Register::RAX,
            Register::RCX,
            Register::RDX,
            Register::R8,
            Register::R9,
            Register::R10,
            Register::R11,
        ] {
            self.regs[gpr(r).unwrap()] = V::Unknown;
        }
    }

    fn store(&mut self, ins: &Instruction) {
        let src = match ins.op1_kind() {
            OpKind::Register => self.reg(ins.op1_register()),
            OpKind::Immediate8
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64 => V::Const(ins.immediate(1) as i64),
            _ => V::Unknown,
        };
        let at = self.mem(ins);
        match (src, at) {
            (V::Func { site, .. }, Mem::Global(g)) => {
                self.consume(site, "global", Some(g), None, None)
            }
            (V::Func { site, .. }, Mem::Stack) => self.consume(site, "stack", None, None, None),
            (V::Func { site, .. }, _) => self.consume(site, "field", None, None, None),
            (V::Const(c), Mem::Global(g)) => {
                let site = self.rva(ins.ip()).unwrap_or(0);
                self.out.stores.push(ConstStore {
                    site,
                    global: g,
                    zero: c == 0,
                })
            }
            _ => {}
        }
    }

    /// The value an instruction leaves in its destination register.
    fn value(&self, ins: &Instruction) -> V {
        let dst = ins.op0_register();
        let wide = dst.size() == 8;
        let src = |i: u32| match ins.op_kind(i) {
            OpKind::Register => self.reg(ins.op_register(i)),
            OpKind::Immediate8
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64 => V::Const(ins.immediate(i) as i64),
            _ => V::Unknown,
        };
        let add = |v: V, c: i64| match v {
            V::Addr(g) => (g as i64)
                .checked_add(c)
                .and_then(|a| u32::try_from(a).ok())
                .map_or(V::Unknown, V::Addr),
            V::Val { g, delta } => V::Val {
                g,
                delta: delta.wrapping_add(c),
            },
            V::Const(k) => V::Const(k.wrapping_add(c)),
            V::Arg(a, d) => V::Arg(a, d.wrapping_add(c)),
            _ => V::Unknown,
        };
        match ins.mnemonic() {
            Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd => {
                match ins.op1_kind() {
                    OpKind::Memory => match self.mem(ins) {
                        Mem::Global(g) => V::Val { g, delta: 0 },
                        _ => V::Unknown,
                    },
                    _ => match src(1) {
                        V::Const(c) if wide => V::Const(c),
                        V::Const(c) => V::Const(c as u32 as i64),
                        v if wide && ins.mnemonic() == Mnemonic::Mov => v,
                        _ => V::Unknown,
                    },
                }
            }
            Mnemonic::Lea if wide => {
                if ins.is_ip_rel_memory_operand() {
                    return match self.rva(ins.ip_rel_memory_address()) {
                        Some(t) if self.funcs.is_entry(t) => V::Func {
                            target: t,
                            site: self.rva(ins.ip()).unwrap_or(0),
                        },
                        Some(t) if writable(self.pe, t) => V::Addr(t),
                        _ => V::Unknown,
                    };
                }
                let disp = ins.memory_displacement64() as i64;
                let base = self.reg(ins.memory_base());
                if ins.memory_index() == Register::None {
                    return add(base, disp);
                }
                if ins.memory_index_scale() != 1 {
                    return V::Unknown;
                }
                match (base, self.reg(ins.memory_index())) {
                    (v, V::Const(c)) | (V::Const(c), v) => add(add(v, c), disp),
                    _ => V::Unknown,
                }
            }
            Mnemonic::Add if wide => match src(1) {
                V::Const(c) => add(self.reg(dst), c),
                v => match self.reg(dst) {
                    V::Const(c) => add(v, c),
                    _ => V::Unknown,
                },
            },
            Mnemonic::Sub if wide => match src(1) {
                V::Const(c) => add(self.reg(dst), c.wrapping_neg()),
                _ => V::Unknown,
            },
            Mnemonic::Xor
                if ins.op1_kind() == OpKind::Register
                    && ins.op1_register().full_register() == dst.full_register() =>
            {
                V::Const(0)
            }
            _ => V::Unknown,
        }
    }
}

/// Scan one function: `size` is its entry chunk's length (accessors are at most 64 bytes).
pub(crate) fn scan_function(
    pe: &PeBinary,
    funcs: &FuncTable,
    insns: &[Instruction],
    size: u32,
    info: &mut InstructionInfoFactory,
) -> FnFacts {
    let mut s = Scan {
        pe,
        funcs,
        regs: [V::Unknown; 16],
        pending: Vec::new(),
        out: FnFacts::default(),
    };
    if size <= GETTER_MAX_BYTES {
        s.out.getter = getter_shape_of(pe, insns);
        if s.out.getter.is_none() {
            s.out.setter = setter_shape_of(pe, insns);
        }
    }
    for (i, r) in ARG_REGS.into_iter().enumerate() {
        s.regs[gpr(r).unwrap()] = V::Arg(i as u8, 0);
    }
    for ins in insns {
        let fc = ins.flow_control();
        let mnem = ins.mnemonic();
        let has_mem = (0..ins.op_count()).any(|i| ins.op_kind(i) == OpKind::Memory);
        if has_mem
            && (ins.has_lock_prefix()
                || matches!(
                    mnem,
                    Mnemonic::Xchg | Mnemonic::Cmpxchg | Mnemonic::Cmpxchg8b | Mnemonic::Cmpxchg16b
                ))
        {
            s.atomic(ins);
        } else if ins.op0_kind() == OpKind::Memory
            && ins.op_count() == 2
            && matches!(mnem, Mnemonic::Mov)
        {
            s.store(ins);
        }
        if fc == FlowControl::Call {
            s.call(ins);
            continue;
        }
        if matches!(
            fc,
            FlowControl::UnconditionalBranch | FlowControl::IndirectBranch
        ) && !matches!(ins.op0_kind(), OpKind::NearBranch64 | OpKind::NearBranch32)
        {
            continue;
        }
        if fc == FlowControl::UnconditionalBranch {
            // A tail jump to another function passes the registers on like a call.
            if let Some(t) = s.rva(ins.near_branch_target())
                && s.funcs.is_entry(s.funcs.final_target(t))
                && insns
                    .binary_search_by_key(&ins.near_branch_target(), |x| x.ip())
                    .is_err()
            {
                s.call(ins);
            }
            continue;
        }
        // Registers this instruction writes lose what they held, then the destination gets
        // what it computes.
        let writes = |a: OpAccess| {
            matches!(
                a,
                OpAccess::Write
                    | OpAccess::CondWrite
                    | OpAccess::ReadWrite
                    | OpAccess::ReadCondWrite
            )
        };
        let inf = info.info(ins);
        let mut written = 0u16;
        for u in inf.used_registers() {
            if writes(u.access())
                && let Some(r) = gpr(u.register())
            {
                written |= 1 << r;
            }
        }
        let new =
            (ins.op_count() > 0 && ins.op0_kind() == OpKind::Register && writes(inf.op0_access()))
                .then(|| gpr(ins.op0_register()).map(|d| (d, s.value(ins))))
                .flatten();
        for (r, v) in s.regs.iter_mut().enumerate() {
            if written & (1 << r) != 0 {
                *v = V::Unknown;
            }
        }
        if let Some((d, v)) = new {
            if let V::Func { target, site } = v {
                s.pending.push((site, target));
            }
            s.regs[d] = v;
        }
    }
    for (site, target) in std::mem::take(&mut s.pending) {
        s.out.callbacks.push(CallbackSite {
            site,
            target,
            how: "taken",
            sink: None,
            callee: None,
            arg: None,
        });
    }
    s.out.callbacks.sort_by_key(|c| c.site);
    s.out
}
