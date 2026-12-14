//! A function's blocks and a forward dataflow over them, for the analyses that follow values
//! through a function (`pointers`, `sources`).

use std::collections::VecDeque;

use iced_x86::{
    FlowControl, Instruction, InstructionInfoFactory, InstructionInfoOptions, OpAccess, OpKind,
    Register,
};

/// Blocks over a function's decoded instructions (sorted by address).
pub(crate) struct Cfg {
    /// Each block's first instruction and one past its last.
    pub blocks: Vec<(usize, usize)>,
    pub succ: Vec<Vec<usize>>,
    pub entry: usize,
    /// Per instruction: a jump out of the function (a tail call).
    pub tail: Vec<bool>,
    /// Per instruction: the general registers it reads and writes, as bit masks.
    pub regs: Vec<(u16, u16)>,
}

/// A general register's number (`rax` 0 ... `r15` 15) for any of its sizes.
pub(crate) fn gpr(r: Register) -> Option<usize> {
    let f = r.full_register();
    f.is_gpr64().then(|| f.number())
}

impl Cfg {
    pub fn build(insns: &[Instruction], entry_va: u64, info: &mut InstructionInfoFactory) -> Self {
        let index = |ip: u64| {
            let i = insns.partition_point(|x| x.ip() < ip);
            (i < insns.len() && insns[i].ip() == ip).then_some(i)
        };
        // Blocks start at the entry, branch targets, and after anything that isn't straight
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
        let blocks: Vec<(usize, usize)> = (0..leaders.len())
            .map(|b| {
                (
                    leaders[b],
                    leaders.get(b + 1).copied().unwrap_or(insns.len()),
                )
            })
            .collect();
        let succ = blocks
            .iter()
            .enumerate()
            .map(|(b, &(_, end))| {
                let last = &insns[end - 1];
                let falls = end < insns.len() && insns[end].ip() == last.next_ip();
                let mut s = Vec::new();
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
            })
            .collect();
        let tail = insns
            .iter()
            .map(|ins| {
                ins.flow_control() == FlowControl::UnconditionalBranch
                    && matches!(ins.op0_kind(), OpKind::NearBranch64 | OpKind::NearBranch32)
                    && index(ins.near_branch_target()).is_none()
            })
            .collect();
        let regs = insns
            .iter()
            .map(|ins| {
                info.info_options(ins, InstructionInfoOptions::NO_MEMORY_USAGE)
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
        let entry = index(entry_va).map(block_of).unwrap_or(0);
        Self {
            blocks,
            succ,
            entry,
            tail,
            regs,
        }
    }

    /// Each block's state on entry, from `start` at the entry: `transfer` runs a block, `meet`
    /// joins two states where paths meet (it must only lose facts). Blocks no edge reaches
    /// (jump table cases) start from `unknown`.
    pub fn solve<S: Clone + PartialEq>(
        &self,
        start: S,
        unknown: S,
        meet: impl Fn(&S, &S) -> S,
        mut transfer: impl FnMut(usize, &mut S),
    ) -> Vec<S> {
        let n = self.blocks.len();
        let mut state: Vec<Option<S>> = vec![None; n];
        state[self.entry] = Some(start);
        let mut work: VecDeque<usize> = VecDeque::from([self.entry]);
        loop {
            while let Some(b) = work.pop_front() {
                let mut st = state[b].clone().unwrap();
                transfer(b, &mut st);
                for &s in &self.succ[b] {
                    let merged = match &state[s] {
                        None => st.clone(),
                        Some(old) => meet(old, &st),
                    };
                    if state[s].as_ref() != Some(&merged) {
                        state[s] = Some(merged);
                        work.push_back(s);
                    }
                }
            }
            for (b, s) in state.iter_mut().enumerate() {
                if s.is_none() {
                    *s = Some(unknown.clone());
                    work.push_back(b);
                }
            }
            if work.is_empty() {
                break;
            }
        }
        state.into_iter().map(Option::unwrap).collect()
    }
}
