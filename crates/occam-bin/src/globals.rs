//! Calls through function pointers held in globals: `call [g]`, or `mov reg, [g]` then
//! `call reg`, resolved to the functions stored into `g`, whether by its initial value in the
//! file or by code that loads a function's address (`lea reg, fn` / `mov reg, imm64`) and
//! stores it there, directly or through a setter that stores its argument.

use std::collections::BTreeSet;

use anyhow::Result;
use iced_x86::{FlowControl, Instruction, Mnemonic, OpKind, Register};

use crate::db::BinDb;
use crate::deps::writable;

/// How far back from a store the stored register's definition is looked for.
const BACK: usize = 32;
/// How far forward from a load the call through the loaded register is looked for.
const AHEAD: usize = 8;

const ARGS: [Register; 4] = [Register::RCX, Register::RDX, Register::R8, Register::R9];

impl BinDb {
    /// The calls `func` makes through function pointers in globals: `(target, global)`.
    pub fn global_callees(&self, func: u32) -> Result<Vec<(u32, u32)>> {
        let mut st = self.conn.prepare_cached(
            "SELECT DISTINCT from_rva, to_rva FROM xrefs WHERE from_func=?1 AND kind IN ('read','icall','ijmp')",
        )?;
        let reads: Vec<(u32, u32)> = st
            .query_map([func], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let mut out = BTreeSet::new();
        let mut body = None;
        for (site, g) in reads {
            if !writable(&self.pe, g) || self.pe.iat_by_rva.contains_key(&g) {
                continue;
            }
            let body = body.get_or_insert_with(|| self.body(func));
            let i = body.insns.partition_point(|x| x.ip() < self.va(site));
            let Some(ins) = body.insns.get(i).filter(|x| x.ip() == self.va(site)) else {
                continue;
            };
            if !calls_through(&body.insns, i, ins) {
                continue;
            }
            for t in self.global_targets(g)? {
                out.insert((t, g));
            }
        }
        Ok(out.into_iter().collect())
    }

    /// The functions stored into the function pointer at `g`.
    pub fn global_targets(&self, g: u32) -> Result<Vec<u32>> {
        let mut out = BTreeSet::new();
        // Its initial value.
        if let Some(b) = self.pe.slice_at_rva(g, 8).filter(|b| b.len() == 8)
            && let Some(t) = self
                .pe
                .ptr_to_rva(u64::from_le_bytes(b.try_into().unwrap()))
            && self.function_at(t).is_some()
        {
            out.insert(t);
        }
        let mut st = self.conn.prepare_cached(
            "SELECT from_rva, from_func FROM xrefs WHERE to_rva=?1 AND kind='write' AND from_func IS NOT NULL",
        )?;
        let writes: Vec<(u32, u32)> = st
            .query_map([g], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        for (site, w) in writes {
            let body = self.body(w);
            let i = body.insns.partition_point(|x| x.ip() < self.va(site));
            let Some(ins) = body.insns.get(i).filter(|x| x.ip() == self.va(site)) else {
                continue;
            };
            if ins.mnemonic() != Mnemonic::Mov
                || ins.op0_kind() != OpKind::Memory
                || ins.op1_kind() != OpKind::Register
                || !ins.op1_register().is_gpr64()
            {
                continue;
            }
            match self.defined_function(&body.insns, i, ins.op1_register()) {
                Def::Function(t) => {
                    out.insert(t);
                }
                // A setter storing its argument: what its callers pass.
                Def::Arg(a) => {
                    let mut callers = self.conn.prepare_cached(
                        "SELECT from_rva, from_func FROM xrefs WHERE to_rva=?1 AND kind IN ('call','jmp') AND from_func IS NOT NULL",
                    )?;
                    let sites: Vec<(u32, u32)> = callers
                        .query_map([w], |r| Ok((r.get(0)?, r.get(1)?)))?
                        .collect::<rusqlite::Result<_>>()?;
                    for (cs, c) in sites {
                        let cb = self.body(c);
                        let k = cb.insns.partition_point(|x| x.ip() < self.va(cs));
                        if cb.insns.get(k).is_some_and(|x| x.ip() == self.va(cs))
                            && let Def::Function(t) = self.defined_function(&cb.insns, k, a)
                        {
                            out.insert(t);
                        }
                    }
                }
                Def::Unknown => {}
            }
        }
        Ok(out.into_iter().collect())
    }

    /// What `reg` holds just before `insns[at]`, looking back along straight-line code.
    fn defined_function(&self, insns: &[Instruction], at: usize, reg: Register) -> Def {
        let mut reg = reg.full_register();
        for j in (at.saturating_sub(BACK)..at).rev() {
            let p = &insns[j];
            if matches!(
                p.flow_control(),
                FlowControl::UnconditionalBranch
                    | FlowControl::Return
                    | FlowControl::IndirectBranch
            ) {
                return Def::Unknown;
            }
            if p.flow_control() == FlowControl::Call && reg_volatile(reg) {
                return Def::Unknown;
            }
            let dest = p.op_count() > 0
                && p.op0_kind() == OpKind::Register
                && p.op0_register().full_register() == reg;
            if !dest {
                continue;
            }
            return match (p.mnemonic(), p.op1_kind()) {
                (Mnemonic::Lea, OpKind::Memory) if p.is_ip_rel_memory_operand() => {
                    self.function_va(p.ip_rel_memory_address())
                }
                (Mnemonic::Mov, OpKind::Immediate64) => self.function_va(p.immediate64()),
                (Mnemonic::Mov, OpKind::Register) if p.op1_register().is_gpr64() => {
                    reg = p.op1_register();
                    continue;
                }
                _ => Def::Unknown,
            };
        }
        // Not set in the function before the store: an argument, if it is one and the walk
        // reached the entry.
        match ARGS.iter().position(|&a| a == reg) {
            Some(_) if at <= BACK && insns.first().is_some_and(|f| self.function_at_va(f.ip())) => {
                Def::Arg(reg)
            }
            _ => Def::Unknown,
        }
    }

    fn function_va(&self, va: u64) -> Def {
        match self.pe.ptr_to_rva(va) {
            Some(t) if self.function_at(t).is_some() => Def::Function(t),
            _ => Def::Unknown,
        }
    }

    fn function_at_va(&self, va: u64) -> bool {
        self.pe
            .ptr_to_rva(va)
            .is_some_and(|r| self.function_at(r).is_some())
    }
}

enum Def {
    Function(u32),
    Arg(Register),
    Unknown,
}

fn reg_volatile(r: Register) -> bool {
    matches!(
        r,
        Register::RAX
            | Register::RCX
            | Register::RDX
            | Register::R8
            | Register::R9
            | Register::R10
            | Register::R11
    )
}

/// The read at `insns[i]` is a call (or jump) through the global: `call [g]`, or a load whose
/// register is called before it changes.
fn calls_through(insns: &[Instruction], i: usize, ins: &Instruction) -> bool {
    if matches!(
        ins.flow_control(),
        FlowControl::IndirectCall | FlowControl::IndirectBranch
    ) {
        return true;
    }
    if ins.mnemonic() != Mnemonic::Mov
        || ins.op0_kind() != OpKind::Register
        || !ins.op0_register().is_gpr64()
    {
        return false;
    }
    let reg = ins.op0_register();
    for next in insns.iter().skip(i + 1).take(AHEAD) {
        if matches!(
            next.flow_control(),
            FlowControl::IndirectCall | FlowControl::IndirectBranch
        ) && next.op0_kind() == OpKind::Register
            && next.op0_register() == reg
        {
            return true;
        }
        let writes = next.op_count() > 0
            && next.op0_kind() == OpKind::Register
            && next.op0_register().full_register() == reg
            && next.mnemonic() != Mnemonic::Test
            && next.mnemonic() != Mnemonic::Cmp;
        if writes
            || !matches!(
                next.flow_control(),
                FlowControl::Next | FlowControl::ConditionalBranch
            )
        {
            return false;
        }
    }
    false
}
