//! SLEIGH runtime: instruction decoding and p-code generation over a decoded [`Sla`].
//!
//! A port of `Sleigh::resolve`, `Sleigh::resolveHandles` and `SleighBuilder` (`sleigh.cc`,
//! `context.cc`, `semantics.cc`). It produces the exact raw p-code Ghidra would hand the
//! decompiler, which is what `decompile.exe` asks its client for via `getPcode`.

use anyhow::{Result, bail};

use crate::sla::{
    BinOp, ConstKind, ConstTpl, ConstructTpl, ContextChange, Disjoint, Expr, HandleTpl,
    PatternBlock, Sla, SpaceKind, SymKind, V_OFFSET, V_OFFSET_PLUS, V_SIZE, V_SPACE, VarnodeTpl,
    calc_mask, opc,
};

const MAX_OPERAND: usize = 20;
const MAX_DEPTH: usize = 32;
const MAX_INSTRUCTION_LEN: usize = 16;
const NONE: u32 = u32::MAX;

/// A raw p-code varnode. `space` is a `.sla` space index (0 = const).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Varnode {
    pub space: u32,
    pub offset: u64,
    pub size: u32,
}

#[derive(Clone, Debug)]
pub struct PcodeOp {
    pub opc: u32,
    pub out: Option<Varnode>,
    pub ins: Vec<Varnode>,
}

/// One decoded instruction: its length and raw p-code.
#[derive(Clone, Debug)]
pub struct Lifted {
    pub addr: u64,
    pub length: u32,
    pub ops: Vec<PcodeOp>,
}

#[derive(Clone, Copy, Debug, Default)]
struct FixedHandle {
    space: u32,
    size: u32,
    offset_space: Option<u32>,
    offset_offset: u64,
    offset_size: u32,
    temp_space: u32,
    temp_offset: u64,
}

#[derive(Clone, Copy)]
struct CState {
    ct: u32,
    hand: FixedHandle,
    resolve: [u32; MAX_OPERAND],
    parent: u32,
    length: i32,
    offset: u32,
}

impl Default for CState {
    fn default() -> Self {
        Self {
            ct: NONE,
            hand: FixedHandle::default(),
            resolve: [NONE; MAX_OPERAND],
            parent: NONE,
            length: 0,
            offset: 0,
        }
    }
}

/// Where an expression is evaluated: a node of the constructor tree, or an out-of-band node
/// built by `OperandValue::getValue`.
#[derive(Clone, Copy)]
enum Point {
    State(u32),
    Temp { offset: u32, ct: u32 },
}

struct Parse<'a> {
    sla: &'a Sla,
    buf: [u8; MAX_INSTRUCTION_LEN + 8],
    context: Vec<u32>,
    addr: u64,
    naddr: u64,
    states: Vec<CState>,
}

struct Walker {
    point: u32,
    depth: usize,
    breadcrumb: [i32; MAX_DEPTH],
}

impl Walker {
    fn base() -> Self {
        Self {
            point: 0,
            depth: 0,
            breadcrumb: [0; MAX_DEPTH],
        }
    }
}

impl<'a> Parse<'a> {
    fn ip_space(&self) -> u32 {
        self.sla.default_space
    }

    fn state_offset(&self, p: Point) -> u32 {
        match p {
            Point::State(i) => self.states[i as usize].offset,
            Point::Temp { offset, .. } => offset,
        }
    }

    fn instruction_bytes(&self, p: Point, bytestart: i32, size: i32) -> Result<u32> {
        let off = self.state_offset(p) as usize + bytestart as usize;
        if off >= MAX_INSTRUCTION_LEN {
            bail!("instruction is using more than {MAX_INSTRUCTION_LEN} bytes");
        }
        let mut res = 0u32;
        for i in 0..size as usize {
            res = (res << 8) | self.buf[off + i] as u32;
        }
        Ok(res)
    }

    fn instruction_bits(&self, p: Point, startbit: i32, size: i32) -> Result<u32> {
        let off = self.state_offset(p) as usize + (startbit / 8) as usize;
        if off >= MAX_INSTRUCTION_LEN {
            bail!("instruction is using more than {MAX_INSTRUCTION_LEN} bytes");
        }
        let startbit = (startbit % 8) as u32;
        let bytesize = ((startbit as i32 + size - 1) / 8 + 1) as u32;
        let mut res = 0u64;
        for i in 0..bytesize as usize {
            res = (res << 8) | self.buf[off + i] as u64;
        }
        res <<= 64 - 8 * bytesize + startbit;
        Ok((res >> (64 - size as u32)) as u32)
    }

    fn context_bytes(&self, bytestart: i32, size: i32) -> u32 {
        let mut intstart = (bytestart / 4) as usize;
        let mut res = self.context[intstart];
        let byte_offset = (bytestart % 4) as u32;
        let unused = 4 - size as u32;
        res = shl32(res, byte_offset * 8);
        res = shr32(res, unused * 8);
        let remaining = size - 4 + byte_offset as i32;
        intstart += 1;
        if remaining > 0 && intstart < self.context.len() {
            let res2 = shr32(self.context[intstart], (4 - remaining as u32) * 8);
            res |= res2;
        }
        res
    }

    fn context_bits(&self, startbit: i32, size: i32) -> u32 {
        let mut intstart = (startbit / 32) as usize;
        let mut res = self.context[intstart];
        let bit_offset = (startbit % 32) as u32;
        let unused = 32 - size as u32;
        res = shl32(res, bit_offset);
        res = shr32(res, unused);
        let remaining = size - 32 + bit_offset as i32;
        intstart += 1;
        if remaining > 0 && intstart < self.context.len() {
            res |= shr32(self.context[intstart], 32 - remaining as u32);
        }
        res
    }

    fn eval(&self, x: &Expr, p: Point) -> Result<i64> {
        Ok(match x {
            Expr::Token {
                bigendian,
                signbit,
                bitstart,
                bitend,
                bytestart,
                byteend,
                shift,
            } => {
                let size = byteend - bytestart + 1;
                let mut res: i64 = 0;
                let mut start = *bytestart;
                let mut tmpsize = size;
                while tmpsize >= 4 {
                    let tmp = self.instruction_bytes(p, start, 4)?;
                    res = (res << 32) | tmp as i64;
                    start += 4;
                    tmpsize -= 4;
                }
                if tmpsize > 0 {
                    let tmp = self.instruction_bytes(p, start, tmpsize)?;
                    res = (res << (8 * tmpsize)) | tmp as i64;
                }
                if !bigendian {
                    res = byte_swap(res, size as u32);
                }
                res >>= shift;
                extend(res, bitend - bitstart, *signbit)
            }
            Expr::Context {
                signbit,
                startbit,
                endbit,
                startbyte,
                endbyte,
                shift,
            } => {
                let mut res: i64 = 0;
                let mut start = *startbyte;
                let mut size = endbyte - start + 1;
                while size >= 4 {
                    let tmp = self.context_bytes(start, 4);
                    res = (res << 32) | tmp as i64;
                    start += 4;
                    size = endbyte - start + 1;
                }
                if size > 0 {
                    let tmp = self.context_bytes(start, size);
                    res = (res << (8 * size)) | tmp as i64;
                }
                res >>= shift;
                extend(res, endbit - startbit, *signbit)
            }
            Expr::Const(v) => *v,
            Expr::Start => self.addr as i64,
            Expr::End => self.naddr as i64,
            Expr::Next2 => bail!("inst_next2 is not supported"),
            Expr::Operand { index, table, ct } => self.operand_value(*index, *table, *ct, p)?,
            Expr::Bin(op, l, r) => {
                let l = self.eval(l, p)?;
                let r = self.eval(r, p)?;
                match op {
                    BinOp::Plus => l.wrapping_add(r),
                    BinOp::Sub => l.wrapping_sub(r),
                    BinOp::Mult => l.wrapping_mul(r),
                    BinOp::Lshift => {
                        if (0..64).contains(&r) {
                            l.wrapping_shl(r as u32)
                        } else {
                            0
                        }
                    }
                    BinOp::Rshift => {
                        if (0..64).contains(&r) {
                            l >> r
                        } else if l < 0 {
                            -1
                        } else {
                            0
                        }
                    }
                    BinOp::And => l & r,
                    BinOp::Or => l | r,
                    BinOp::Xor => l ^ r,
                    BinOp::Div => {
                        if r == 0 {
                            bail!("division by zero in pattern expression");
                        }
                        l.wrapping_div(r)
                    }
                }
            }
            Expr::Minus(x) => self.eval(x, p)?.wrapping_neg(),
            Expr::Not(x) => !self.eval(x, p)?,
        })
    }

    /// `OperandValue::getValue` with `ParserWalker::setOutOfBandState`.
    fn operand_value(&self, index: usize, table: u32, ct_local: usize, p: Point) -> Result<i64> {
        let SymKind::Subtable { ctors, .. } = &self.sla.symbols[table as usize].kind else {
            bail!("operand expression table is not a subtable");
        };
        let ct = *ctors
            .get(ct_local)
            .ok_or_else(|| anyhow::anyhow!("bad operand constructor"))? as u32;
        let opsym_id = self.sla.ctors[ct as usize].operands[index];
        let SymKind::Operand(op) = &self.sla.symbols[opsym_id as usize].kind else {
            bail!("operand is not an operand symbol");
        };
        let patexp: Option<&Expr> = match &op.defexp {
            Some(x) => Some(x),
            None => op.triple.and_then(|t| self.pattern_expression(t)),
        };
        let Some(patexp) = patexp else {
            return Ok(0);
        };
        // Find the node built by `ct` along the path from the current point to the root.
        let temp_offset = match p {
            Point::State(mut i) => {
                loop {
                    if self.states[i as usize].ct == ct {
                        break;
                    }
                    let parent = self.states[i as usize].parent;
                    if parent == NONE {
                        bail!("operand value constructor not on walk path");
                    }
                    i = parent;
                }
                let st = &self.states[i as usize];
                if op.offsetbase < 0 {
                    st.offset + op.reloffset as u32
                } else {
                    let r = st.resolve[index];
                    if r == NONE {
                        bail!("operand value referenced before it was parsed");
                    }
                    self.states[r as usize].offset
                }
            }
            Point::Temp { offset, ct: tct } => {
                if tct != ct || op.offsetbase >= 0 {
                    bail!("nested out-of-band operand value");
                }
                offset + op.reloffset as u32
            }
        };
        self.eval(
            patexp,
            Point::Temp {
                offset: temp_offset,
                ct,
            },
        )
    }

    fn pattern_expression(&self, sym: u32) -> Option<&'a Expr> {
        match &self.sla.symbols[sym as usize].kind {
            SymKind::Value(x)
            | SymKind::ValueMap(x, _)
            | SymKind::Name(x, _)
            | SymKind::VarList(x, _)
            | SymKind::Context { expr: x, .. } => Some(x),
            _ => None,
        }
    }

    fn pattern_match(&self, pb: &PatternBlock, context: bool, p: Point) -> Result<bool> {
        if pb.nonzero <= 0 {
            return Ok(pb.nonzero == 0);
        }
        let mut off = pb.offset;
        for (m, v) in pb.mask.iter().zip(&pb.val) {
            let data = if context {
                self.context_bytes(off, 4)
            } else {
                self.instruction_bytes(p, off, 4)?
            };
            if m & data != *v {
                return Ok(false);
            }
            off += 4;
        }
        Ok(true)
    }

    fn disjoint_match(&self, d: &Disjoint, p: Point) -> Result<bool> {
        Ok(match d {
            Disjoint::Instr(pb) => self.pattern_match(pb, false, p)?,
            Disjoint::Context(pb) => self.pattern_match(pb, true, p)?,
            Disjoint::Combine { context, instr } => {
                self.pattern_match(instr, false, p)? && self.pattern_match(context, true, p)?
            }
        })
    }

    /// `TripleSymbol::resolve`: a constructor for subtables, validation for table symbols.
    fn resolve_symbol(&self, sym: u32, p: Point) -> Result<Option<u32>> {
        match &self.sla.symbols[sym as usize].kind {
            SymKind::Subtable { decision, .. } => {
                let mut node = decision;
                loop {
                    if node.bitsize == 0 {
                        for (pat, ct) in &node.list {
                            if self.disjoint_match(pat, p)? {
                                return Ok(Some(*ct as u32));
                            }
                        }
                        bail!("0x{:x}: unable to resolve constructor", self.addr);
                    }
                    let val = if node.context {
                        self.context_bits(node.startbit, node.bitsize)
                    } else {
                        self.instruction_bits(p, node.startbit, node.bitsize)?
                    };
                    node = node
                        .children
                        .get(val as usize)
                        .ok_or_else(|| anyhow::anyhow!("decision tree index out of range"))?;
                }
            }
            SymKind::ValueMap(x, tab) => {
                let ind = self.eval(x, p)?;
                if ind < 0 || ind as usize >= tab.len() || tab[ind as usize] == 0xBADBEEF {
                    bail!("0x{:x}: no corresponding entry in valuetable", self.addr);
                }
                Ok(None)
            }
            SymKind::Name(x, tab) => {
                let ind = self.eval(x, p)?;
                if ind < 0 || ind as usize >= tab.len() || tab[ind as usize].is_none() {
                    bail!("0x{:x}: no corresponding entry in nametable", self.addr);
                }
                Ok(None)
            }
            SymKind::VarList(x, tab) => {
                let ind = self.eval(x, p)?;
                if ind < 0 || ind as usize >= tab.len() || tab[ind as usize].is_none() {
                    bail!("0x{:x}: no corresponding entry in varnode list", self.addr);
                }
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    fn alloc_state(&mut self) -> u32 {
        self.states.push(CState::default());
        (self.states.len() - 1) as u32
    }

    fn apply_context(&mut self, ct: u32, point: u32) -> Result<()> {
        let sla = self.sla;
        for ch in &sla.ctors[ct as usize].context {
            if let ContextChange::Op {
                num,
                shift,
                mask,
                expr,
            } = ch
            {
                let val = (self.eval(expr, Point::State(point))? as u32).wrapping_shl(*shift);
                let w = &mut self.context[*num];
                *w = (*w & !mask) | (mask & val);
            }
            // Commits (globalset) only affect later addresses; the decompiler client applies
            // fixed per-address context, so they are dropped here.
        }
        Ok(())
    }

    /// `Sleigh::resolve`.
    fn resolve(&mut self) -> Result<()> {
        let sla = self.sla;
        self.states.clear();
        let root = self.alloc_state();
        let mut w = Walker::base();
        w.point = root;
        let ct = self
            .resolve_symbol(sla.root, Point::State(root))?
            .ok_or_else(|| anyhow::anyhow!("root table produced no constructor"))?;
        self.states[root as usize].ct = ct;
        self.apply_context(ct, root)?;
        while w.point != NONE {
            let ct = self.states[w.point as usize].ct;
            let ctor = &sla.ctors[ct as usize];
            let mut oper = w.breadcrumb[w.depth] as usize;
            let numoper = ctor.operands.len();
            while oper < numoper {
                let opsym_id = ctor.operands[oper];
                let SymKind::Operand(sym) = &sla.symbols[opsym_id as usize].kind else {
                    bail!("constructor operand is not an operand symbol");
                };
                let base = if sym.offsetbase < 0 {
                    self.states[w.point as usize].offset
                } else {
                    let r = self.states[w.point as usize].resolve[sym.offsetbase as usize];
                    let st = &self.states[r as usize];
                    (st.offset as i32 + st.length) as u32
                };
                let off = (base as i32 + sym.reloffset) as u32;
                // allocateOperand
                if oper >= MAX_OPERAND {
                    bail!("SLEIGH parser out of state space");
                }
                let child = self.alloc_state();
                self.states[child as usize].parent = w.point;
                self.states[w.point as usize].resolve[oper] = child;
                if w.depth > MAX_DEPTH - 2 {
                    bail!("SLEIGH exceeded maximum parse depth");
                }
                w.breadcrumb[w.depth] += 1;
                w.depth += 1;
                w.point = child;
                w.breadcrumb[w.depth] = 0;
                self.states[child as usize].offset = off;
                if let Some(t) = sym.triple
                    && let Some(subct) = self.resolve_symbol(t, Point::State(child))?
                {
                    self.states[child as usize].ct = subct;
                    self.apply_context(subct, child)?;
                    break;
                }
                self.states[child as usize].length = sym.minlen;
                w.point = self.states[child as usize].parent;
                w.depth -= 1;
                oper += 1;
            }
            if oper >= numoper {
                // calcCurrentLength
                let p = w.point as usize;
                let mut length = ctor.minlen + self.states[p].offset as i32;
                for i in 0..numoper {
                    let sub = &self.states[self.states[p].resolve[i] as usize];
                    let sublen = sub.length + sub.offset as i32;
                    if sublen > length {
                        length = sublen;
                    }
                }
                self.states[p].length = length - self.states[p].offset as i32;
                w.point = self.states[p].parent;
                w.depth = w.depth.saturating_sub(1);
                if let Some(t) = &ctor.templ
                    && t.delayslot > 0
                {
                    bail!("delay slots are not supported");
                }
            }
        }
        self.naddr = self
            .addr
            .wrapping_add(self.states[root as usize].length as u64);
        Ok(())
    }

    fn const_space(&self) -> u32 {
        0
    }

    fn handle_of(&self, point: u32, i: usize) -> FixedHandle {
        let r = self.states[point as usize].resolve[i];
        self.states[r as usize].hand
    }

    /// `ConstTpl::fix`. Space "pointers" are represented by space indices.
    fn fix(&self, c: &ConstTpl, point: u32) -> Result<u64> {
        Ok(match c.kind {
            ConstKind::Start => self.addr,
            ConstKind::Next => self.naddr,
            ConstKind::Next2 => bail!("inst_next2 is not supported"),
            ConstKind::FlowRef | ConstKind::FlowDest => 0,
            ConstKind::FlowRefSize | ConstKind::FlowDestSize => 0,
            ConstKind::CurSpaceSize => self.sla.spaces[self.ip_space() as usize].size as u64,
            ConstKind::CurSpace => self.ip_space() as u64,
            ConstKind::Handle => {
                let h = self.handle_of(point, c.handle);
                match c.select {
                    V_SPACE => match h.offset_space {
                        None => h.space as u64,
                        Some(_) => h.temp_space as u64,
                    },
                    V_OFFSET => match h.offset_space {
                        None => h.offset_offset,
                        Some(_) => h.temp_offset,
                    },
                    V_SIZE => h.size as u64,
                    V_OFFSET_PLUS => {
                        if h.space != self.const_space() {
                            let base = match h.offset_space {
                                None => h.offset_offset,
                                Some(_) => h.temp_offset,
                            };
                            base.wrapping_add(c.real & 0xffff)
                        } else {
                            let val = match h.offset_space {
                                None => h.offset_offset,
                                Some(_) => h.temp_offset,
                            };
                            let sa = 8 * (c.real >> 16);
                            if sa >= 64 { 0 } else { val >> sa }
                        }
                    }
                    _ => bail!("bad handle selector"),
                }
            }
            ConstKind::Relative | ConstKind::Real => c.real,
            ConstKind::SpaceId => c.space as u64,
        })
    }

    fn fix_space(&self, c: &ConstTpl, point: u32) -> Result<u32> {
        match c.kind {
            ConstKind::CurSpace => Ok(self.ip_space()),
            ConstKind::Handle if c.select == V_SPACE => {
                let h = self.handle_of(point, c.handle);
                Ok(match h.offset_space {
                    None => h.space,
                    Some(_) => h.temp_space,
                })
            }
            ConstKind::SpaceId => Ok(c.space),
            _ => bail!("ConstTpl is not a spaceid as expected"),
        }
    }

    /// `HandleTpl::fix`.
    fn fix_handle(&self, t: &HandleTpl, point: u32) -> Result<FixedHandle> {
        let mut hand = FixedHandle::default();
        if t.ptrspace.kind == ConstKind::Real {
            // fillinSpace
            hand.space = match t.space.kind {
                ConstKind::CurSpace => self.ip_space(),
                ConstKind::Handle if t.space.select == V_SPACE => {
                    self.handle_of(point, t.space.handle).space
                }
                ConstKind::SpaceId => t.space.space,
                _ => bail!("ConstTpl is not a spaceid as expected"),
            };
            hand.size = self.fix(&t.size, point)? as u32;
            // fillinOffset
            if t.ptroffset.kind == ConstKind::Handle {
                let o = self.handle_of(point, t.ptroffset.handle);
                hand.offset_space = o.offset_space;
                hand.offset_offset = o.offset_offset;
                hand.offset_size = o.offset_size;
                hand.temp_space = o.temp_space;
                hand.temp_offset = o.temp_offset;
            } else {
                hand.offset_space = None;
                hand.offset_offset =
                    self.sla.spaces[hand.space as usize].wrap(self.fix(&t.ptroffset, point)?);
            }
        } else {
            hand.space = self.fix_space(&t.space, point)?;
            hand.size = self.fix(&t.size, point)? as u32;
            hand.offset_offset = self.fix(&t.ptroffset, point)?;
            let ospace = self.fix_space(&t.ptrspace, point)?;
            if self.sla.spaces[ospace as usize].kind == SpaceKind::Constant {
                hand.offset_space = None;
                let sp = &self.sla.spaces[hand.space as usize];
                hand.offset_offset = sp.wrap(hand.offset_offset.wrapping_mul(sp.wordsize as u64));
            } else {
                hand.offset_space = Some(ospace);
                hand.offset_size = self.fix(&t.ptrsize, point)? as u32;
                hand.temp_space = self.fix_space(&t.temp_space, point)?;
                hand.temp_offset = self.fix(&t.temp_offset, point)?;
            }
        }
        Ok(hand)
    }

    /// `TripleSymbol::getFixedHandle` for non-subtable operand symbols.
    fn symbol_handle(&self, sym: u32, point: u32) -> Result<FixedHandle> {
        let p = Point::State(point);
        let cs = self.const_space();
        let constant = |v: u64| FixedHandle {
            space: cs,
            size: 0,
            offset_space: None,
            offset_offset: v,
            ..Default::default()
        };
        Ok(match &self.sla.symbols[sym as usize].kind {
            SymKind::Epsilon => constant(0),
            SymKind::Value(x) | SymKind::Name(x, _) | SymKind::Context { expr: x, .. } => {
                constant(self.eval(x, p)? as u64)
            }
            SymKind::ValueMap(x, tab) => {
                let ind = self.eval(x, p)? as u32 as usize;
                constant(*tab.get(ind).unwrap_or(&0) as u64)
            }
            SymKind::Varnode {
                space,
                offset,
                size,
            } => FixedHandle {
                space: *space,
                size: *size,
                offset_space: None,
                offset_offset: *offset,
                ..Default::default()
            },
            SymKind::VarList(x, tab) => {
                let ind = self.eval(x, p)? as u32 as usize;
                let vsym = tab
                    .get(ind)
                    .copied()
                    .flatten()
                    .ok_or_else(|| anyhow::anyhow!("bad varnode list index"))?;
                self.symbol_handle(vsym, point)?
            }
            SymKind::Operand(op) => {
                let parent = self.states[point as usize].parent;
                self.handle_of(parent, op.hand)
            }
            SymKind::Start => FixedHandle {
                space: self.ip_space(),
                size: self.sla.spaces[self.ip_space() as usize].size,
                offset_space: None,
                offset_offset: self.addr,
                ..Default::default()
            },
            SymKind::End => FixedHandle {
                space: self.ip_space(),
                size: self.sla.spaces[self.ip_space() as usize].size,
                offset_space: None,
                offset_offset: self.naddr,
                ..Default::default()
            },
            SymKind::Next2 => bail!("inst_next2 is not supported"),
            other => bail!("symbol {other:?} has no fixed handle"),
        })
    }

    /// `Sleigh::resolveHandles`.
    fn resolve_handles(&mut self) -> Result<()> {
        let sla = self.sla;
        let mut w = Walker::base();
        w.point = 0;
        while w.point != NONE {
            let ct = self.states[w.point as usize].ct;
            let ctor = &sla.ctors[ct as usize];
            let mut oper = w.breadcrumb[w.depth] as usize;
            let numoper = ctor.operands.len();
            while oper < numoper {
                let opsym_id = ctor.operands[oper];
                let SymKind::Operand(sym) = &sla.symbols[opsym_id as usize].kind else {
                    bail!("constructor operand is not an operand symbol");
                };
                // pushOperand
                if w.depth > MAX_DEPTH - 2 {
                    bail!("SLEIGH exceeded maximum parse depth");
                }
                w.breadcrumb[w.depth] = oper as i32 + 1;
                w.depth += 1;
                w.point = self.states[w.point as usize].resolve[oper];
                w.breadcrumb[w.depth] = 0;
                if let Some(t) = sym.triple {
                    if matches!(sla.symbols[t as usize].kind, SymKind::Subtable { .. }) {
                        break;
                    }
                    let h = self.symbol_handle(t, w.point)?;
                    self.states[w.point as usize].hand = h;
                } else {
                    let x = sym
                        .defexp
                        .as_ref()
                        .ok_or_else(|| anyhow::anyhow!("operand without definition"))?;
                    let res = self.eval(x, Point::State(w.point))?;
                    self.states[w.point as usize].hand = FixedHandle {
                        space: self.const_space(),
                        offset_space: None,
                        offset_offset: res as u64,
                        size: 0,
                        ..Default::default()
                    };
                }
                w.point = self.states[w.point as usize].parent;
                w.depth -= 1;
                oper += 1;
            }
            if oper >= numoper {
                if let Some(Some(res)) = ctor.templ.as_ref().map(|t| t.result.as_ref()) {
                    let h = self.fix_handle(res, w.point)?;
                    self.states[w.point as usize].hand = h;
                }
                w.point = self.states[w.point as usize].parent;
                w.depth = w.depth.saturating_sub(1);
            }
        }
        Ok(())
    }
}

/// Per-instruction p-code builder (`SleighBuilder` + `PcodeCacher`).
struct Builder<'p, 'a> {
    parse: &'p Parse<'a>,
    uniqueoffset: u64,
    ops: Vec<PcodeOp>,
    labels: Vec<u64>,
    label_refs: Vec<(usize, usize, usize)>,
    labelbase: u32,
    labelcount: u32,
}

impl<'p, 'a> Builder<'p, 'a> {
    fn sla(&self) -> &'a Sla {
        self.parse.sla
    }

    fn location(&self, t: &VarnodeTpl, point: u32) -> Result<Varnode> {
        let p = self.parse;
        let space = p.fix_space(&t.space, point)?;
        let size = p.fix(&t.size, point)? as u32;
        let raw = p.fix(&t.offset, point)?;
        let sp = &self.sla().spaces[space as usize];
        let offset = match sp.kind {
            SpaceKind::Constant => raw & calc_mask(size),
            SpaceKind::Unique => raw | self.uniqueoffset,
            _ => sp.wrap(raw),
        };
        Ok(Varnode {
            space,
            offset,
            size,
        })
    }

    fn pointer(&self, t: &VarnodeTpl, point: u32) -> Result<(Varnode, u32)> {
        let h = self.parse.handle_of(point, t.offset.handle);
        let space = h.offset_space.unwrap_or(0);
        let sp = &self.sla().spaces[space as usize];
        let offset = match sp.kind {
            SpaceKind::Constant => h.offset_offset & calc_mask(h.offset_size),
            SpaceKind::Unique => h.offset_offset | self.uniqueoffset,
            _ => sp.wrap(h.offset_offset),
        };
        Ok((
            Varnode {
                space,
                offset,
                size: h.offset_size,
            },
            h.space,
        ))
    }

    fn is_dynamic(&self, t: &VarnodeTpl, point: u32) -> bool {
        t.offset.kind == ConstKind::Handle
            && self
                .parse
                .handle_of(point, t.offset.handle)
                .offset_space
                .is_some()
    }

    /// `generatePointerAdd`: fold a truncation offset into the pointer of a LOAD/STORE.
    fn pointer_add(&mut self, op_index: usize, t: &VarnodeTpl) {
        let plus = t.offset.real & 0xffff;
        if plus == 0 {
            return;
        }
        let ptr = self.ops[op_index].ins[1];
        let tmp = Varnode {
            space: self.sla().unique_space(),
            offset: self.sla().uniqbase + 0x100,
            size: ptr.size,
        };
        self.ops[op_index].ins[1] = tmp;
        self.ops.insert(
            op_index,
            PcodeOp {
                opc: opc::INT_ADD,
                out: Some(tmp),
                ins: vec![
                    ptr,
                    Varnode {
                        space: 0,
                        offset: plus,
                        size: ptr.size,
                    },
                ],
            },
        );
    }

    fn dump(&mut self, op: &crate::sla::OpTpl, point: u32) -> Result<()> {
        let mut ins = Vec::with_capacity(op.ins.len());
        for t in &op.ins {
            let vn = self.location(t, point)?;
            if self.is_dynamic(t, point) {
                let (ptr, spc) = self.pointer(t, point)?;
                let idx = self.ops.len();
                self.ops.push(PcodeOp {
                    opc: opc::LOAD,
                    out: Some(vn),
                    ins: vec![
                        Varnode {
                            space: 0,
                            offset: spc as u64,
                            size: 8,
                        },
                        ptr,
                    ],
                });
                if t.offset.select == V_OFFSET_PLUS {
                    self.pointer_add(idx, t);
                }
            }
            ins.push(vn);
        }
        let mut relative = None;
        if let Some(first) = op.ins.first()
            && first.offset.kind == ConstKind::Relative
        {
            ins[0].offset = ins[0].offset.wrapping_add(self.labelbase as u64);
            relative = Some(self.ops.len());
        }
        let mut out = None;
        let mut store = None;
        if let Some(t) = &op.out {
            let vn = self.location(t, point)?;
            out = Some(vn);
            if self.is_dynamic(t, point) {
                let (ptr, spc) = self.pointer(t, point)?;
                store = Some((
                    PcodeOp {
                        opc: opc::STORE,
                        out: None,
                        ins: vec![
                            Varnode {
                                space: 0,
                                offset: spc as u64,
                                size: 8,
                            },
                            ptr,
                            vn,
                        ],
                    },
                    t.offset.select == V_OFFSET_PLUS,
                    *t,
                ));
            }
        }
        let this_index = self.ops.len();
        if let Some(ci) = relative {
            self.label_refs.push((ci, 0, this_index));
        }
        self.ops.push(PcodeOp {
            opc: op.opc,
            out,
            ins,
        });
        if let Some((st, plus, t)) = store {
            let idx = self.ops.len();
            self.ops.push(st);
            if plus {
                self.pointer_add(idx, &t);
            }
        }
        Ok(())
    }

    fn build(&mut self, tpl: Option<&ConstructTpl>, point: u32, secnum: i32) -> Result<()> {
        let Some(tpl) = tpl else {
            bail!("unimplemented");
        };
        let oldbase = self.labelbase;
        self.labelbase = self.labelcount;
        self.labelcount += tpl.numlabels;
        for op in &tpl.ops {
            match op.opc {
                opc::BUILD => self.append_build(op, point, secnum)?,
                opc::DELAY_SLOT => bail!("delay slots are not supported"),
                opc::CROSSBUILD => bail!("crossbuild is not supported"),
                opc::MACROBUILD => bail!("unexpanded macro build"),
                opc::LABELBUILD => {
                    let id = (op.ins[0].offset.real as u32 + self.labelbase) as usize;
                    if self.labels.len() <= id {
                        self.labels.resize(id + 1, u64::MAX);
                    }
                    self.labels[id] = self.ops.len() as u64;
                }
                _ => self.dump(op, point)?,
            }
        }
        self.labelbase = oldbase;
        Ok(())
    }

    fn build_empty(&mut self, point: u32, secnum: i32) -> Result<()> {
        let sla = self.sla();
        let ct = &sla.ctors[self.parse.states[point as usize].ct as usize];
        for (i, &opsym) in ct.operands.iter().enumerate() {
            let SymKind::Operand(sym) = &sla.symbols[opsym as usize].kind else {
                continue;
            };
            let Some(t) = sym.triple else { continue };
            if !matches!(sla.symbols[t as usize].kind, SymKind::Subtable { .. }) {
                continue;
            }
            let child = self.parse.states[point as usize].resolve[i];
            let cct = &sla.ctors[self.parse.states[child as usize].ct as usize];
            match cct.named.get(secnum as usize).and_then(|t| t.as_ref()) {
                Some(t) => self.build(Some(t), child, secnum)?,
                None => self.build_empty(child, secnum)?,
            }
        }
        Ok(())
    }

    fn append_build(&mut self, op: &crate::sla::OpTpl, point: u32, secnum: i32) -> Result<()> {
        let sla = self.sla();
        let index = op.ins[0].offset.real as usize;
        let ct = &sla.ctors[self.parse.states[point as usize].ct as usize];
        let opsym = ct.operands[index];
        let SymKind::Operand(sym) = &sla.symbols[opsym as usize].kind else {
            return Ok(());
        };
        let Some(t) = sym.triple else { return Ok(()) };
        if !matches!(sla.symbols[t as usize].kind, SymKind::Subtable { .. }) {
            return Ok(());
        }
        let child = self.parse.states[point as usize].resolve[index];
        let cct = &sla.ctors[self.parse.states[child as usize].ct as usize];
        if secnum >= 0 {
            match cct.named.get(secnum as usize).and_then(|t| t.as_ref()) {
                Some(t) => self.build(Some(t), child, secnum),
                None => self.build_empty(child, secnum),
            }
        } else {
            self.build(cct.templ.as_ref(), child, -1)
        }
    }

    fn resolve_relatives(&mut self) -> Result<()> {
        for &(op_index, slot, calling) in &self.label_refs {
            let vn = &mut self.ops[op_index].ins[slot];
            let id = vn.offset as usize;
            let target = *self
                .labels
                .get(id)
                .filter(|&&l| l != u64::MAX)
                .ok_or_else(|| anyhow::anyhow!("reference to non-existent sleigh label"))?;
            vn.offset = target.wrapping_sub(calling as u64) & calc_mask(vn.size);
        }
        Ok(())
    }
}

fn shl32(v: u32, s: u32) -> u32 {
    if s >= 32 { 0 } else { v << s }
}

fn shr32(v: u32, s: u32) -> u32 {
    if s >= 32 { 0 } else { v >> s }
}

fn byte_swap(val: i64, size: u32) -> i64 {
    let mut res: u64 = 0;
    let mut v = val as u64;
    for _ in 0..size {
        res = (res << 8) | (v & 0xff);
        v >>= 8;
    }
    res as i64
}

fn extend(val: i64, bit: i32, signed: bool) -> i64 {
    let sa = 64 - (bit + 1);
    if !(0..64).contains(&sa) {
        return val;
    }
    if signed {
        (val << sa) >> sa
    } else {
        (((val as u64) << sa) >> sa) as i64
    }
}

/// Lifts machine code to raw p-code using a loaded `.sla`.
pub struct Lifter {
    pub sla: Sla,
    default_context: Vec<u32>,
}

impl Lifter {
    /// `context_defaults` are `<context_set>` values from the processor spec (`.pspec`).
    pub fn new(sla: Sla, context_defaults: &[(String, u32)]) -> Self {
        let mut ctx = vec![0u32; sla.context_words];
        for (name, val) in context_defaults {
            if let Some(v) = sla.context_vars.get(name) {
                v.set(&mut ctx, *val);
            }
        }
        Self {
            sla,
            default_context: ctx,
        }
    }

    fn parse<'a>(&'a self, addr: u64, bytes: &[u8]) -> Result<Parse<'a>> {
        let mut buf = [0u8; MAX_INSTRUCTION_LEN + 8];
        let n = bytes.len().min(MAX_INSTRUCTION_LEN);
        buf[..n].copy_from_slice(&bytes[..n]);
        let mut p = Parse {
            sla: &self.sla,
            buf,
            context: self.default_context.clone(),
            addr,
            naddr: addr,
            states: Vec::with_capacity(32),
        };
        p.resolve()?;
        Ok(p)
    }

    /// Decode only the instruction length.
    pub fn length(&self, addr: u64, bytes: &[u8]) -> Result<u32> {
        let p = self.parse(addr, bytes)?;
        Ok(p.states[0].length as u32)
    }

    /// Decode one instruction at `addr` (bytes start at `addr`) and build its p-code.
    pub fn lift(&self, addr: u64, bytes: &[u8]) -> Result<Lifted> {
        let mut p = self.parse(addr, bytes)?;
        p.resolve_handles()?;
        let mask = self.sla.uniqmask;
        let mut b = Builder {
            parse: &p,
            uniqueoffset: (addr & mask) << 8,
            ops: Vec::new(),
            labels: Vec::new(),
            label_refs: Vec::new(),
            labelbase: 0,
            labelcount: 0,
        };
        let root_ct = &self.sla.ctors[p.states[0].ct as usize];
        b.build(root_ct.templ.as_ref(), 0, -1)?;
        b.resolve_relatives()?;
        Ok(Lifted {
            addr,
            length: p.states[0].length as u32,
            ops: b.ops,
        })
    }
}
