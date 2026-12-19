//! Thin accessors of a global (`occam bin reads`, `xrefs --through-getters`, `flow`): small
//! straight-line functions that hand back the global's address, its value, or a value reached
//! from it through field loads and an indexed element (`return g[i]->field_1d50`), in `rax`,
//! in `xmm0`, or through an out pointer argument (`*out = g[i]->v`).

use iced_x86::{FlowControl, Instruction, Mnemonic, OpKind, Register};
use rusqlite::params;
use serde::{Deserialize, Serialize};

use anyhow::Result;

use crate::cfg::gpr;
use crate::db::BinDb;
use crate::deps::writable;
use crate::query::XrefHit;

/// Functions at most this long can be getters.
pub const GETTER_MAX_BYTES: u32 = 64;
/// A getter's first access may start this far below the global (a field of a global object).
pub(crate) const GETTER_REACH: u32 = 0x400;
const MAX_INSNS: usize = 24;
/// An indexed access covers a global when its array starts at most this far below it.
pub(crate) const ARRAY_REACH: u32 = 0x40;

/// One step of an access path: add `off` (plus an index times `scale`) to the value so far.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Step {
    pub off: i64,
    pub scale: Option<u32>,
}

/// `&global`, then for each step after the first: load from the address so far and add the
/// step. `[(0, i*8), (0x1d50), (0)]` is `[[g+i*8]+0x1d50]`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Path {
    pub global: u32,
    pub steps: Vec<Step>,
}

impl Path {
    fn load(&self) -> Path {
        let mut p = self.clone();
        p.steps.push(Step {
            off: 0,
            scale: None,
        });
        p
    }

    fn offset(&self, disp: i64, scale: Option<u32>) -> Option<Path> {
        let mut p = self.clone();
        let last = p.steps.last_mut()?;
        if scale.is_some() && last.scale.is_some() {
            return None;
        }
        last.off += disp;
        last.scale = last.scale.or(scale);
        Some(p)
    }

    /// Loads between the global and the value.
    pub fn loads(&self) -> u32 {
        self.steps.len() as u32 - 1
    }

    /// The first address the path reads (or its value, when it loads nothing).
    pub fn first(&self) -> i64 {
        self.global as i64 + self.steps[0].off
    }

    pub fn render(&self, db: &BinDb) -> String {
        let mut s = db.data_label(self.global);
        let n = self.steps.len();
        for (k, st) in self.steps.iter().enumerate() {
            let mut a = s.clone();
            match st.off {
                0 => {}
                o if o > 0 => a.push_str(&format!("+0x{o:x}")),
                o => a.push_str(&format!("-0x{:x}", o.unsigned_abs())),
            }
            if let Some(sc) = st.scale {
                a.push_str(&format!("+i*{sc}"));
            }
            s = if k + 1 < n {
                format!("[{a}]")
            } else if n == 1 {
                format!("&{a}")
            } else {
                a
            };
        }
        s
    }
}

/// How a getter hands its value back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Ret {
    Rax,
    Xmm0,
    /// Stored at `disp` through the pointer in register argument `arg` (0 is `rcx`).
    Out {
        arg: u8,
        disp: i64,
    },
}

pub(crate) const ARG_NAMES: [&str; 4] = ["rcx", "rdx", "r8", "r9"];

impl Ret {
    pub fn text(&self) -> String {
        match *self {
            Ret::Rax => "rax".into(),
            Ret::Xmm0 => "xmm0".into(),
            Ret::Out { arg, disp: 0 } => format!("[{}]", ARG_NAMES[arg as usize]),
            Ret::Out { arg, disp } => format!("[{}+0x{disp:x}]", ARG_NAMES[arg as usize]),
        }
    }
}

/// What a getter hands back and how.
#[derive(Clone, Debug)]
pub(crate) struct GetterShape {
    pub path: Path,
    pub how: Ret,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GetterCaller {
    pub rva: u32,
    pub va: u64,
    pub func_rva: u32,
    pub at: String,
    /// `call`, or `jmp` for a tail call (the caller returns the value in turn).
    pub kind: String,
}

/// A getter of a global and who calls it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Getter {
    pub rva: u32,
    pub va: u64,
    pub name: String,
    /// The value as an expression: `&DAT_x+0x8`, `[DAT_x]`, `[[DAT_x+i*8]+0x1d50]`.
    pub returns: String,
    /// `rax`, `xmm0`, or the out pointer it stores through (`[rcx]`).
    pub how: String,
    /// Loads between the global and the value: 0 for its address, 1 for its value.
    pub loads: u32,
    pub callers: Vec<GetterCaller>,
    pub total_callers: usize,
}

fn vec_index(r: Register) -> Option<usize> {
    r.is_vector_register().then(|| r.number() & 31)
}

fn same_or_overlapping(a: i64, aw: i64, b: i64, bw: i64) -> bool {
    a < b + bw && b < a + aw
}

impl BinDb {
    /// The access path a small straight-line function returns, if it starts at a writable
    /// global: `rax` at `ret`, else `xmm0`, else what it stores through an argument pointer.
    pub(crate) fn getter_shape(&self, f: u32) -> Option<GetterShape> {
        let row = self.function_at(f)?;
        if row.end_rva.saturating_sub(row.rva) > GETTER_MAX_BYTES {
            return None;
        }
        let body = self.body(f);
        if body.insns.len() > MAX_INSNS {
            return None;
        }
        let pe = &self.pe;
        let mut g: [Option<Path>; 16] = Default::default();
        let mut x: [Option<Path>; 32] = Default::default();
        // Registers still holding a register argument, and which.
        let mut arg: [Option<u8>; 16] = [None; 16];
        for (i, r) in [Register::RCX, Register::RDX, Register::R8, Register::R9]
            .into_iter()
            .enumerate()
        {
            arg[gpr(r).unwrap()] = Some(i as u8);
        }
        let mut out: Option<(Path, Ret)> = None;
        let mem_path = |ins: &Instruction, g: &[Option<Path>; 16]| -> Option<Path> {
            if ins.is_ip_rel_memory_operand() {
                let t = pe.ptr_to_rva(ins.ip_rel_memory_address())?;
                if !writable(pe, t) {
                    return None;
                }
                return Some(Path {
                    global: t,
                    steps: vec![Step {
                        off: 0,
                        scale: None,
                    }],
                });
            }
            let base = g[gpr(ins.memory_base())?].as_ref()?;
            let scale = (ins.memory_index() != Register::None).then(|| ins.memory_index_scale());
            base.offset(ins.memory_displacement64() as i64, scale)
        };
        for ins in &body.insns {
            match ins.flow_control() {
                FlowControl::Return => {
                    // The deepest value is the result; what is left in the other registers is a
                    // step on the way to it (ties go to rax, then the out pointer: xmm0 holding
                    // what was stored is a scratch copy).
                    let mut best: Option<(Path, Ret)> = None;
                    for c in [
                        g[0].clone().map(|p| (p, Ret::Rax)),
                        out.clone(),
                        x[0].clone().map(|p| (p, Ret::Xmm0)),
                    ]
                    .into_iter()
                    .flatten()
                    {
                        if best
                            .as_ref()
                            .is_none_or(|(b, _)| c.0.steps.len() > b.steps.len())
                        {
                            best = Some(c);
                        }
                    }
                    let (path, how) = best?;
                    return Some(GetterShape { path, how });
                }
                FlowControl::Next => {}
                _ => return None,
            }
            let op0 = ins.op0_kind();
            let mem_op = (0..ins.op_count()).find(|&i| ins.op_kind(i) == OpKind::Memory);
            // A store through an argument pointer is an out parameter; any other store is a
            // side effect no getter has.
            if op0 == OpKind::Memory {
                if matches!(
                    ins.mnemonic(),
                    Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Bt
                ) {
                    continue;
                }
                let a = gpr(ins.memory_base()).and_then(|b| arg[b]);
                let src = (ins.op_count() > 1 && ins.op1_kind() == OpKind::Register)
                    .then(|| ins.op1_register());
                let p = src.and_then(|r| {
                    gpr(r)
                        .and_then(|i| g[i].clone())
                        .or_else(|| vec_index(r).and_then(|i| x[i].clone()))
                });
                match (a, p) {
                    (Some(a), Some(p)) if ins.memory_index() == Register::None => {
                        let disp = ins.memory_displacement64() as i64;
                        out = Some((p, Ret::Out { arg: a, disp }));
                    }
                    _ => return None,
                }
                continue;
            }
            if op0 != OpKind::Register {
                continue;
            }
            let dst = ins.op0_register();
            let value: Option<Path> = match ins.mnemonic() {
                Mnemonic::Lea => mem_path(ins, &g),
                Mnemonic::Add | Mnemonic::Sub
                    if matches!(
                        ins.op1_kind(),
                        OpKind::Immediate8to64 | OpKind::Immediate32to64 | OpKind::Immediate8
                    ) =>
                {
                    let imm = ins.immediate(1) as i64;
                    let imm = if ins.mnemonic() == Mnemonic::Sub {
                        -imm
                    } else {
                        imm
                    };
                    gpr(dst)
                        .and_then(|i| g[i].clone())
                        .and_then(|p| p.offset(imm, None))
                }
                Mnemonic::Mov
                | Mnemonic::Movzx
                | Mnemonic::Movsx
                | Mnemonic::Movsxd
                | Mnemonic::Movaps
                | Mnemonic::Movups
                | Mnemonic::Movss
                | Mnemonic::Movsd
                | Mnemonic::Movq
                | Mnemonic::Movd
                | Mnemonic::Vmovaps
                | Mnemonic::Vmovups
                | Mnemonic::Vmovss
                | Mnemonic::Vmovsd
                | Mnemonic::Vmovq
                | Mnemonic::Vmovd
                | Mnemonic::Vmovdqa
                | Mnemonic::Vmovdqu
                | Mnemonic::Movdqa
                | Mnemonic::Movdqu => match mem_op {
                    Some(_) => mem_path(ins, &g).map(|p| p.load()),
                    None if ins.op1_kind() == OpKind::Register => {
                        let s = ins.op1_register();
                        if let (Some(d), Some(si)) = (gpr(dst), gpr(s)) {
                            arg[d] = arg[si].filter(|_| dst.size() == 8);
                        }
                        gpr(s)
                            .and_then(|i| g[i].clone())
                            .or_else(|| vec_index(s).and_then(|i| x[i].clone()))
                    }
                    None => None,
                },
                _ => None,
            };
            if let Some(d) = gpr(dst) {
                if !(matches!(ins.mnemonic(), Mnemonic::Mov) && ins.op1_kind() == OpKind::Register)
                {
                    arg[d] = None;
                }
                g[d] = value;
            } else if let Some(d) = vec_index(dst) {
                x[d] = value;
            }
        }
        None
    }

    /// Getters of the `size` bytes at `rva`: functions of at most [`GETTER_MAX_BYTES`] whose
    /// returned access path starts on it (or, through an index, at an array starting below it),
    /// with every call and tail jump to them.
    pub fn getters(&self, rva: u32, size: u32) -> Result<Vec<Getter>> {
        let cands: Vec<u32> = self
            .conn
            .prepare_cached(
                "SELECT DISTINCT x.from_func FROM xrefs x JOIN functions f ON f.rva = x.from_func \
                 WHERE x.to_rva BETWEEN ?1 AND ?2 AND x.kind IN ('read','lea') AND f.size <= ?3 \
                 ORDER BY x.from_func",
            )?
            .query_map(
                params![
                    rva.saturating_sub(GETTER_REACH),
                    rva.saturating_add(size.max(1) - 1),
                    GETTER_MAX_BYTES
                ],
                |r| r.get(0),
            )?
            .collect::<rusqlite::Result<_>>()?;
        let mut callers = self.conn.prepare_cached(
            "SELECT from_rva, from_func, kind FROM xrefs WHERE to_rva=?1 AND kind IN ('call','jmp') \
             AND from_func IS NOT NULL AND from_func != ?1 ORDER BY from_rva",
        )?;
        let mut out = Vec::new();
        for f in cands {
            let Some(shape) = self.getter_shape(f) else {
                continue;
            };
            if !shape.covers(rva, size) {
                continue;
            }
            let cs: Vec<GetterCaller> = callers
                .query_map([f], |r| {
                    Ok((
                        r.get::<_, u32>(0)?,
                        r.get::<_, u32>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
                .into_iter()
                .map(|(site, func, kind)| GetterCaller {
                    rva: site,
                    va: self.va(site),
                    func_rva: func,
                    at: self.site_label(func, site),
                    kind,
                })
                .collect();
            out.push(Getter {
                rva: f,
                va: self.va(f),
                name: self.func_label(f),
                returns: shape.path.render(self),
                how: shape.how.text(),
                loads: shape.path.loads(),
                total_callers: cs.len(),
                callers: cs,
            });
        }
        Ok(out)
    }

    /// Every call and tail jump to a getter of the 8 bytes at `rva`, as references of kind
    /// `getter` whose `base` is `GETTER() = PATH`. In address order.
    pub fn xrefs_through_getters(&self, rva: u32) -> Result<Vec<XrefHit>> {
        let mut out = Vec::new();
        for g in self.getters(rva, 8)? {
            for c in &g.callers {
                let mut h = self.xref_hit(c.rva, rva, "getter".into(), Some(c.func_rva));
                h.base = Some(format!("{}() = {}", g.name, g.returns));
                out.push(h);
            }
        }
        out.sort_by_key(|h| h.from_rva);
        Ok(out)
    }
}

impl GetterShape {
    /// Its access path starts on the `size` bytes at `rva`, or indexes an array that starts at
    /// most [`ARRAY_REACH`] below it.
    pub(crate) fn covers(&self, rva: u32, size: u32) -> bool {
        let first = self.path.first();
        let (rva, size) = (rva as i64, size.max(1) as i64);
        if self.path.steps.len() == 1 {
            // An address: of the global or a field of it.
            return same_or_overlapping(first, 1, rva, size);
        }
        same_or_overlapping(first, 8, rva, size)
            || (self.path.steps[0].scale.is_some()
                && first <= rva
                && rva - first < ARRAY_REACH as i64)
    }
}
