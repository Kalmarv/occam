//! SSE/AVX/AVX2/F16C and AES instructions that SLEIGH lifts as userops (`CALLOTHER`), lowered
//! lane by lane to typed ops (`docs/json-schemas.md`, "Vector userops"). Every lane access is
//! checked against the operand widths, so an unexpected operand shape stays opaque.

use super::*;

/// A value and its width in bits.
#[derive(Clone, Copy)]
struct V(Arg, u32);

/// Rounding mode names (`pred`) by imm8 bits 0-1 of `round*` and `cvtps2ph`.
const MODES: [&str; 4] = ["rne", "rtn", "rtp", "rtz"];

impl Lower<'_> {
    /// Bits `[lo, lo + bits)` of `v`, or `None` past its width.
    fn ex(&mut self, v: V, lo: u32, bits: u32, va: u64) -> Option<Arg> {
        if lo + bits > v.1 {
            return None;
        }
        if lo == 0 && bits == v.1 {
            return Some(v.0);
        }
        Some(Arg::Val(self.emit_full(
            "extract",
            Ty::Bv(bits),
            vec![v.0],
            va,
            None,
            Some(lo),
            None,
        )))
    }

    /// Lanes `[first, first + n)` of width `w`.
    fn lanes(&mut self, v: V, w: u32, first: u32, n: u32, va: u64) -> Option<Vec<Arg>> {
        (first..first + n)
            .map(|i| self.ex(v, i * w, w, va))
            .collect()
    }

    /// Parts low first, zero-extended to `bits`.
    fn join(&mut self, parts: &[(Arg, u32)], bits: u32, va: u64) -> Option<Arg> {
        let (mut acc, mut w) = *parts.first()?;
        for &(p, pw) in &parts[1..] {
            w += pw;
            acc = Arg::Val(self.emit("concat", Ty::Bv(w), vec![p, acc], va));
        }
        if w > bits {
            return None;
        }
        if w < bits {
            acc = Arg::Val(self.emit("zext", Ty::Bv(bits), vec![acc], va));
        }
        Some(acc)
    }

    fn join_lanes(&mut self, lanes: &[Arg], w: u32, bits: u32, va: u64) -> Option<Arg> {
        let parts: Vec<(Arg, u32)> = lanes.iter().map(|&a| (a, w)).collect();
        self.join(&parts, bits, va)
    }

    fn bv(&mut self, name: &'static str, bits: u32, args: Vec<Arg>, va: u64) -> Arg {
        Arg::Val(self.emit(name, Ty::Bv(bits), args, va))
    }

    /// A `bv8` in {0, 1}.
    fn test(&mut self, name: &'static str, a: Arg, b: Arg, va: u64) -> Arg {
        self.bv(name, 8, vec![a, b], va)
    }

    fn sel(&mut self, c: Arg, a: Arg, b: Arg, bits: u32, va: u64) -> Arg {
        self.bv("select", bits, vec![c, a, b], va)
    }

    fn k(&mut self, value: u64, bits: u32) -> Arg {
        self.konst(value, bits / 8)
    }

    fn float_ty(w: u32) -> Option<Ty> {
        match w {
            16 => Some(Ty::F16),
            32 => Some(Ty::F32),
            64 => Some(Ty::F64),
            _ => None,
        }
    }

    fn as_float(&mut self, a: Arg, w: u32, va: u64) -> Arg {
        Arg::Val(self.emit("bitcast", Self::float_ty(w).unwrap(), vec![a], va))
    }

    fn as_bits(&mut self, a: Arg, w: u32, va: u64) -> Arg {
        self.bv("bitcast", w, vec![a], va)
    }

    /// A float op on bit lanes: `bitcast` in, `bitcast` out.
    fn flane(&mut self, name: &'static str, w: u32, xs: &[Arg], va: u64) -> Arg {
        let fs: Vec<Arg> = xs.iter().map(|&x| self.as_float(x, w, va)).collect();
        let r = Arg::Val(self.emit(name, Self::float_ty(w).unwrap(), fs, va));
        self.as_bits(r, w, va)
    }

    fn fcmp_pred(&mut self, pred: &'static str, x: Arg, y: Arg, va: u64) -> Arg {
        let id = self.emit("fcmp", Ty::Bv(8), vec![x, y], va);
        self.stmts.last_mut().unwrap().pred = Some(pred);
        Arg::Val(id)
    }

    fn bool_not(&mut self, b: Arg, va: u64) -> Arg {
        self.bv("bool_not", 8, vec![b], va)
    }

    /// All ones where `c`, else zero.
    fn mask(&mut self, c: Arg, w: u32, va: u64) -> Arg {
        let (ones, zero) = (self.k(u64::MAX, w), self.k(0, w));
        self.sel(c, ones, zero, w, va)
    }

    fn negative(&mut self, x: Arg, w: u32, va: u64) -> Arg {
        let zero = self.k(0, w);
        self.test("slt", x, zero, va)
    }

    /// `x` (signed, `from` bits) clamped to the signed or unsigned range of `to` bits.
    fn saturate(&mut self, x: Arg, from: u32, to: u32, signed_out: bool, va: u64) -> Arg {
        let (lo, hi) = if signed_out {
            ((1u64 << (to - 1)).wrapping_neg(), (1u64 << (to - 1)) - 1)
        } else {
            (0, (1u64 << to) - 1)
        };
        let (klo, khi) = (self.k(lo, from), self.k(hi, from));
        let low = self.test("slt", x, klo, va);
        let high = self.test("slt", khi, x, va);
        let t = self.ex(V(x, from), 0, to, va).unwrap();
        let (tlo, thi) = (self.k(lo, to), self.k(hi, to));
        let h = self.sel(high, thi, t, to, va);
        self.sel(low, tlo, h, to, va)
    }

    /// The imm8 compare predicate of `cmpps`/`cmpss`/... on two float lanes.
    fn cmp_imm(&mut self, imm: u64, a: Arg, b: Arg, va: u64) -> Arg {
        // imm8 & 16 only picks signalling vs quiet, which no flag observes.
        match imm & 15 {
            0 => self.fcmp_pred("oeq", a, b, va),
            1 => self.fcmp_pred("olt", a, b, va),
            2 => self.fcmp_pred("ole", a, b, va),
            3 => self.fcmp_pred("uno", a, b, va),
            4 => self.fcmp_pred("une", a, b, va),
            5 => {
                let c = self.fcmp_pred("olt", a, b, va);
                self.bool_not(c, va)
            }
            6 => {
                let c = self.fcmp_pred("ole", a, b, va);
                self.bool_not(c, va)
            }
            7 => {
                let c = self.fcmp_pred("uno", a, b, va);
                self.bool_not(c, va)
            }
            8 => {
                let (e, u) = (
                    self.fcmp_pred("oeq", a, b, va),
                    self.fcmp_pred("uno", a, b, va),
                );
                self.bv("bool_or", 8, vec![e, u], va)
            }
            9 => {
                let c = self.fcmp_pred("ole", b, a, va);
                self.bool_not(c, va)
            }
            10 => {
                let c = self.fcmp_pred("olt", b, a, va);
                self.bool_not(c, va)
            }
            11 => self.k(0, 8),
            12 => {
                let (n, u) = (
                    self.fcmp_pred("une", a, b, va),
                    self.fcmp_pred("uno", a, b, va),
                );
                let o = self.bool_not(u, va);
                self.bv("bool_and", 8, vec![n, o], va)
            }
            13 => self.fcmp_pred("ole", b, a, va),
            14 => self.fcmp_pred("olt", b, a, va),
            _ => self.k(1, 8),
        }
    }

    /// A select chain picking `lanes[idx]` for a dynamic `idx` (`bits` wide, already masked).
    fn pick(&mut self, lanes: &[Arg], idx: Arg, ibits: u32, w: u32, va: u64) -> Arg {
        let mut r = *lanes.last().unwrap();
        for (j, &l) in lanes.iter().enumerate().rev().skip(1) {
            let kj = self.k(j as u64, ibits);
            let c = self.test("eq", idx, kj, va);
            r = self.sel(c, l, r, w, va);
        }
        r
    }

    /// SSE/AVX userops lowered to typed ops; false leaves the userop opaque.
    pub(super) fn lower_vector_userop(
        &mut self,
        name: &str,
        ins: &[Varnode],
        out: Varnode,
        va: u64,
    ) -> bool {
        let (base, vex) = match ["_avx2", "_avx", "_f16c"]
            .iter()
            .find_map(|s| name.strip_suffix(s))
        {
            Some(b) => (b.strip_prefix('v').unwrap_or(b), true),
            None => (name, false),
        };
        let imm = match ins.last() {
            Some(v) if v.space == 0 => Some(v.offset),
            _ => None,
        };
        let regs: Vec<&Varnode> = ins.iter().filter(|v| v.space != 0).collect();
        let ob = out.size * 8;
        let vs: Vec<V> = regs
            .iter()
            .map(|v| V(self.read(v, va), v.size * 8))
            .collect();
        let mem_operand = regs.get(1).is_some_and(|v| v.space != self.reg_space);
        let Some(r) = self.vector_op(base, &vs, imm, ob, out, mem_operand, vex, va) else {
            return false;
        };
        // A GPR write zero-extends (SLEIGH's output is 4 or 8 bytes, or a temporary the
        // memory form stores), and VEX zeroes a vector register above the result; SLEIGH's
        // spec leaves both out for some of these instructions.
        let gpr = matches!(base, "extractps" | "movmskps" | "movmskpd");
        let full = match out.space == self.reg_space {
            true if gpr => Some(8),
            true if vex && matches!(out.size, 16 | 32) => Some(64),
            false if gpr => Some(out.size),
            _ => None,
        };
        // Anything else must already be exactly as wide as SLEIGH's output.
        let bits = match r {
            Arg::Val(v) => ty_width(self.vals[v as usize].0),
            Arg::Loc(l) => Some(self.locs.sizes[l] * 8),
        };
        let fits = match full {
            Some(n) => bits.is_some_and(|b| b <= n * 8),
            None => bits == Some(ob),
        };
        if !fits {
            return false;
        }
        match full {
            Some(n) => {
                let z = self.bv("zext", n * 8, vec![r], va);
                self.write(&Varnode { size: n, ..out }, z, va);
            }
            None => self.write(&out, r, va),
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn vector_op(
        &mut self,
        base: &str,
        vs: &[V],
        imm: Option<u64>,
        ob: u32,
        out: Varnode,
        mem_operand: bool,
        vex: bool,
        va: u64,
    ) -> Option<Arg> {
        let float_sfx = |s: &str| match s {
            "ps" => Some((32, false)),
            "pd" => Some((64, false)),
            "ss" => Some((32, true)),
            "sd" => Some((64, true)),
            _ => None,
        };
        let src = vs.last().copied();
        let blocks = ob / 128;

        // Float lane ops: packed over every lane, scalar on lane 0 with src1's upper lanes.
        for (stem, op) in [
            ("add", "fadd"),
            ("sub", "fsub"),
            ("mul", "fmul"),
            ("div", "fdiv"),
            ("sqrt", "fsqrt"),
            ("rsqrt", "frsqrte"),
            ("rcp", "frcpe"),
            ("min", ""),
            ("max", ""),
        ] {
            let Some((w, scalar)) = base.strip_prefix(stem).and_then(float_sfx) else {
                continue;
            };
            let unary = matches!(stem, "sqrt" | "rsqrt" | "rcp");
            let approx = matches!(stem, "rsqrt" | "rcp");
            if approx && w != 32 {
                return None;
            }
            // Packed unary forms take only the source.
            let (a, b) = match (unary && !scalar, vs) {
                (true, [.., s]) => (*s, *s),
                (_, [a, b]) => (*a, *b),
                _ => return None,
            };
            let n = if scalar { 1 } else { ob / w };
            let mut lanes = Vec::new();
            for i in 0..n {
                let x = self.ex(a, i * w, w, va)?;
                let y = self.ex(b, i * w, w, va)?;
                lanes.push(match stem {
                    "min" | "max" => {
                        let (fx, fy) = (self.as_float(x, w, va), self.as_float(y, w, va));
                        let c = if stem == "min" {
                            self.fcmp_pred("olt", fx, fy, va)
                        } else {
                            self.fcmp_pred("olt", fy, fx, va)
                        };
                        self.sel(c, x, y, w, va)
                    }
                    // Each lane's estimate is an `fp_approx` entry naming its op.
                    _ if approx => {
                        let f = self.as_float(y, w, va);
                        let id = self.emit(op, Ty::F32, vec![f], va);
                        self.unsupported.push(Unsupported {
                            va,
                            text: self.cur_text.clone(),
                            kind: "fp_approx",
                            detail: format!("{op}: an approximation whose exact bits are implementation-defined (relative error at most 1.5*2^-12)"),
                            value: Some(id),
                            block: self.cur_block as u32,
                        });
                        self.as_bits(Arg::Val(id), w, va)
                    }
                    _ if unary => self.flane(op, w, &[y], va),
                    _ => self.flane(op, w, &[x, y], va),
                });
            }
            return self.finish(&lanes, w, scalar.then_some(a), ob, va);
        }
        if let Some((w, scalar)) = base.strip_prefix("cmp").and_then(float_sfx) {
            let [a, b] = vs else { return None };
            let n = if scalar { 1 } else { ob / w };
            let mut lanes = Vec::new();
            for i in 0..n {
                let x = self.ex(*a, i * w, w, va)?;
                let y = self.ex(*b, i * w, w, va)?;
                let (fx, fy) = (self.as_float(x, w, va), self.as_float(y, w, va));
                // The legacy encoding reads imm8 bits 0-2 only (8 predicates).
                let c = self.cmp_imm(imm? & if vex { 31 } else { 7 }, fx, fy, va);
                lanes.push(self.mask(c, w, va));
            }
            return self.finish(&lanes, w, scalar.then_some(*a), ob, va);
        }
        if let Some((w, scalar)) = base.strip_prefix("round").and_then(float_sfx) {
            let i = imm?;
            let mode = if i & 4 != 0 {
                "froundeven"
            } else {
                ["froundeven", "ffloor", "fceil", "ftrunc"][(i & 3) as usize]
            };
            let (keep, s) = match vs {
                [a, s] => (*a, *s),
                [s] if !scalar => (*s, *s),
                _ => return None,
            };
            let n = if scalar { 1 } else { ob / w };
            let mut lanes = Vec::new();
            for j in 0..n {
                let x = self.ex(s, j * w, w, va)?;
                lanes.push(self.flane(mode, w, &[x], va));
            }
            return self.finish(&lanes, w, scalar.then_some(keep), ob, va);
        }

        match base {
            // Blends: lane from the second source where the mask lane's sign (or imm bit) is set.
            "blendvps" | "blendvpd" | "pblendvb" => {
                let w = match base {
                    "blendvps" => 32,
                    "blendvpd" => 64,
                    _ => 8,
                };
                let [a, b, m] = vs else { return None };
                let mut lanes = Vec::new();
                for i in 0..ob / w {
                    let (x, y, s) = (
                        self.ex(*a, i * w, w, va)?,
                        self.ex(*b, i * w, w, va)?,
                        self.ex(*m, i * w, w, va)?,
                    );
                    let c = self.negative(s, w, va);
                    lanes.push(self.sel(c, y, x, w, va));
                }
                self.join_lanes(&lanes, w, ob, va)
            }
            "blendps" | "blendpd" | "pblendd" | "pblendw" => {
                let w = match base {
                    "blendpd" => 64,
                    "pblendw" => 16,
                    _ => 32,
                };
                let ([a, b], Some(i)) = (vs, imm) else {
                    return None;
                };
                let mut lanes = Vec::new();
                for j in 0..ob / w {
                    let bit = if w == 16 { j % 8 } else { j };
                    let v = if (i >> bit) & 1 != 0 { b } else { a };
                    lanes.push(self.ex(*v, j * w, w, va)?);
                }
                self.join_lanes(&lanes, w, ob, va)
            }
            // Horizontal pairs within each 128-bit block: a's pairs, then b's.
            "haddps" | "haddpd" | "hsubps" | "hsubpd" | "phaddw" | "phaddd" | "phsubw"
            | "phsubd" => {
                let w = match base {
                    "haddpd" | "hsubpd" => 64,
                    "phaddw" | "phsubw" => 16,
                    _ => 32,
                };
                let sub = base.contains("sub");
                let (a, b) = match vs {
                    [a, b] | [_, a, b] => (*a, *b),
                    _ => return None,
                };
                let m = 128 / w;
                let mut lanes = Vec::new();
                for blk in 0..blocks {
                    for s in [a, b] {
                        let l = self.lanes(s, w, blk * m, m, va)?;
                        for p in l.chunks(2) {
                            lanes.push(if base.starts_with('p') {
                                self.bv(if sub { "sub" } else { "add" }, w, vec![p[0], p[1]], va)
                            } else {
                                self.flane(if sub { "fsub" } else { "fadd" }, w, &[p[0], p[1]], va)
                            });
                        }
                    }
                }
                self.join_lanes(&lanes, w, ob, va)
            }
            "addsubps" | "addsubpd" => {
                let w = if base.ends_with("ps") { 32 } else { 64 };
                let [a, b] = vs else { return None };
                let mut lanes = Vec::new();
                for i in 0..ob / w {
                    let (x, y) = (self.ex(*a, i * w, w, va)?, self.ex(*b, i * w, w, va)?);
                    let op = if i % 2 == 0 { "fsub" } else { "fadd" };
                    lanes.push(self.flane(op, w, &[x, y], va));
                }
                self.join_lanes(&lanes, w, ob, va)
            }
            // Shuffles within 128-bit blocks.
            "shufps" | "shufpd" => {
                let ([a, b], Some(i)) = (vs, imm) else {
                    return None;
                };
                let w = if base == "shufps" { 32 } else { 64 };
                let m = 128 / w;
                let mut lanes = Vec::new();
                for blk in 0..blocks {
                    let (la, lb) = (
                        self.lanes(*a, w, blk * m, m, va)?,
                        self.lanes(*b, w, blk * m, m, va)?,
                    );
                    if w == 32 {
                        for (j, l) in [&la, &la, &lb, &lb].iter().enumerate() {
                            lanes.push(l[((i >> (2 * j)) & 3) as usize]);
                        }
                    } else {
                        lanes.push(la[((i >> (2 * blk)) & 1) as usize]);
                        lanes.push(lb[((i >> (2 * blk + 1)) & 1) as usize]);
                    }
                }
                self.join_lanes(&lanes, w, ob, va)
            }
            "pshufd" | "pshufhw" | "pshuflw" | "permilps" | "permilpd" | "movshdup"
            | "movsldup" => {
                // The source is the last vector (after SSE's destination), or the first beside
                // a control vector.
                let s = match (imm, vs) {
                    (None, [s, _]) if base.starts_with("permil") => *s,
                    _ => *vs.last()?,
                };
                let (w, m) = match base {
                    "pshufhw" | "pshuflw" => (16, 8),
                    "permilpd" => (64, 2),
                    _ => (32, 4),
                };
                let mut lanes = Vec::new();
                for blk in 0..blocks {
                    let l = self.lanes(s, w, blk * m, m, va)?;
                    for j in 0..m {
                        let pick = match (base, imm) {
                            ("movshdup", _) => Some(j | 1),
                            ("movsldup", _) => Some(j & !1),
                            ("pshufhw", Some(i)) if j >= 4 => {
                                Some(4 + ((i >> (2 * (j - 4))) & 3) as u32)
                            }
                            ("pshuflw", Some(i)) if j < 4 => Some(((i >> (2 * j)) & 3) as u32),
                            ("pshufhw" | "pshuflw", Some(_)) => Some(j),
                            ("permilpd", Some(i)) => Some(((i >> (blk * 2 + j)) & 1) as u32),
                            (_, Some(i)) => Some(((i >> (2 * j)) & 3) as u32),
                            // Variable `vpermilps`/`vpermilpd`: the control vector's lanes.
                            _ => None,
                        };
                        lanes.push(match pick {
                            Some(p) => l[p as usize],
                            None => {
                                let [_, c] = vs else { return None };
                                let ctl = self.ex(*c, (blk * m + j) * w, w, va)?;
                                let (shift, ibits) = if w == 64 { (1, 64) } else { (0, 32) };
                                let sh = self.k(shift, 8);
                                let t = self.bv("lshr", ibits, vec![ctl, sh], va);
                                let msk = self.k(m as u64 - 1, ibits);
                                let idx = self.bv("and", ibits, vec![t, msk], va);
                                self.pick(&l, idx, ibits, w, va)
                            }
                        });
                    }
                }
                self.join_lanes(&lanes, w, ob, va)
            }
            "unpcklps" | "unpckhps" | "unpcklpd" | "unpckhpd" | "punpcklbw" | "punpckhbw"
            | "punpcklwd" | "punpckhwd" | "punpckldq" | "punpckhdq" | "punpcklqdq"
            | "punpckhqdq" => {
                let [a, b] = vs else { return None };
                let w = match base {
                    "unpcklps" | "unpckhps" | "punpckldq" | "punpckhdq" => 32,
                    "unpcklpd" | "unpckhpd" | "punpcklqdq" | "punpckhqdq" => 64,
                    "punpcklbw" | "punpckhbw" => 8,
                    _ => 16,
                };
                let high = base.contains("unpckh");
                let m = 128 / w;
                let mut lanes = Vec::new();
                for blk in 0..blocks {
                    let first = blk * m + if high { m / 2 } else { 0 };
                    let (la, lb) = (
                        self.lanes(*a, w, first, m / 2, va)?,
                        self.lanes(*b, w, first, m / 2, va)?,
                    );
                    for (x, y) in la.into_iter().zip(lb) {
                        lanes.push(x);
                        lanes.push(y);
                    }
                }
                self.join_lanes(&lanes, w, ob, va)
            }
            "movlhps" | "movhlps" => {
                let [a, b] = vs else { return None };
                let (q0, q1) = if base == "movlhps" {
                    (self.ex(*a, 0, 64, va)?, self.ex(*b, 0, 64, va)?)
                } else {
                    (self.ex(*b, 64, 64, va)?, self.ex(*a, 64, 64, va)?)
                };
                self.join_lanes(&[q0, q1], 64, ob, va)
            }
            // Load forms (a, m64) merge one qword; store forms (s) take one.
            "movlps" | "movlpd" | "movhps" | "movhpd" => {
                let low = base.starts_with("movl");
                match vs {
                    [a, m] => {
                        let mq = self.ex(*m, 0, 64, va)?;
                        let lanes = if low {
                            [mq, self.ex(*a, 64, 64, va)?]
                        } else {
                            [self.ex(*a, 0, 64, va)?, mq]
                        };
                        self.join_lanes(&lanes, 64, ob, va)
                    }
                    [s] if ob == 64 => self.ex(*s, if low { 0 } else { 64 }, 64, va),
                    _ => None,
                }
            }
            "movntps" | "movntpd" | "movntdq" => {
                let [s] = vs else { return None };
                (s.1 == ob).then_some(s.0)
            }
            "insertps" => {
                let ([a, b], Some(i)) = (vs, imm) else {
                    return None;
                };
                // A memory source is the dword itself; a register source picks lane imm[7:6].
                let lane = if mem_operand {
                    0
                } else {
                    ((i >> 6) & 3) as u32
                };
                let e = self.ex(*b, lane * 32, 32, va)?;
                let mut lanes = self.lanes(*a, 32, 0, 4, va)?;
                lanes[((i >> 4) & 3) as usize] = e;
                for (j, l) in lanes.iter_mut().enumerate() {
                    if (i >> j) & 1 != 0 {
                        *l = self.k(0, 32);
                    }
                }
                self.join_lanes(&lanes, 32, ob, va)
            }
            "extractps" => self.ex(src?, ((imm? & 3) * 32) as u32, 32, va),
            "pinsrb" | "pinsrw" => {
                let w = if base == "pinsrb" { 8 } else { 16 };
                let ([a, x], Some(i)) = (vs, imm) else {
                    return None;
                };
                let n = a.1 / w;
                let mut lanes = self.lanes(*a, w, 0, n, va)?;
                lanes[(i as u32 % n) as usize] = self.ex(*x, 0, w, va)?;
                self.join_lanes(&lanes, w, ob, va)
            }
            "movmskps" | "movmskpd" => {
                let w = if base == "movmskps" { 32 } else { 64 };
                let s = src?;
                let mut acc = self.k(0, ob);
                for i in 0..s.1 / w {
                    let top = self.ex(s, i * w + w - 8, 8, va)?;
                    let seven = self.k(7, 8);
                    let bit = self.bv("lshr", 8, vec![top, seven], va);
                    let wide = self.bv("zext", ob, vec![bit], va);
                    let ki = self.k(i as u64, 8);
                    let at = self.bv("shl", ob, vec![wide, ki], va);
                    acc = self.bv("or", ob, vec![acc, at], va);
                }
                Some(acc)
            }
            // Masked moves: a load form (mask, memory) zeroes masked-off lanes; the store
            // form's full-width store keeps memory's old contents there.
            "maskmovps" | "maskmovpd" | "pmaskmovd" | "pmaskmovq" => {
                let w = if matches!(base, "maskmovps" | "pmaskmovd") {
                    32
                } else {
                    64
                };
                let [m, s] = vs else { return None };
                let addr = self.stored_at.get(&out).copied();
                let mut lanes = Vec::new();
                for i in 0..ob / w {
                    let (ml, sl) = (self.ex(*m, i * w, w, va)?, self.ex(*s, i * w, w, va)?);
                    let c = self.negative(ml, w, va);
                    let other = match addr {
                        Some(av) => {
                            let a = self.read(&av, va);
                            let off = self.k((i * w / 8) as u64, av.size * 8);
                            let at = self.bv("add", av.size * 8, vec![a, off], va);
                            let mem = self.cur(MEM);
                            Arg::Val(self.emit_full(
                                "load",
                                Ty::Bv(w),
                                vec![mem, at],
                                va,
                                None,
                                None,
                                Some(w / 8),
                            ))
                        }
                        None => self.k(0, w),
                    };
                    lanes.push(self.sel(c, sl, other, w, va));
                }
                self.join_lanes(&lanes, w, ob, va)
            }
            // Cross-block permutes.
            "permq" | "permpd" => {
                let s = src?;
                let i = imm?;
                let l = self.lanes(s, 64, 0, 4, va)?;
                let lanes: Vec<Arg> = (0..4).map(|j| l[((i >> (2 * j)) & 3) as usize]).collect();
                self.join_lanes(&lanes, 64, ob, va)
            }
            "permd" | "permps" => {
                let [idx, s] = vs else { return None };
                let l = self.lanes(*s, 32, 0, 8, va)?;
                let mut lanes = Vec::new();
                for j in 0..8 {
                    let c = self.ex(*idx, j * 32, 32, va)?;
                    let seven = self.k(7, 32);
                    let t = self.bv("and", 32, vec![c, seven], va);
                    lanes.push(self.pick(&l, t, 32, 32, va));
                }
                self.join_lanes(&lanes, 32, ob, va)
            }
            "perm2f128" | "perm2i128" => {
                let ([a, b], Some(i)) = (vs, imm) else {
                    return None;
                };
                let halves = [
                    self.ex(*a, 0, 128, va)?,
                    self.ex(*a, 128, 128, va)?,
                    self.ex(*b, 0, 128, va)?,
                    self.ex(*b, 128, 128, va)?,
                ];
                let mut lanes = Vec::new();
                for h in 0..2 {
                    let c = i >> (4 * h);
                    lanes.push((
                        if c & 8 != 0 {
                            let z = self.k(0, 64);
                            self.bv("zext", 128, vec![z], va)
                        } else {
                            halves[(c & 3) as usize]
                        },
                        128,
                    ));
                }
                self.join(&lanes, ob, va)
            }
            "pshufb" => {
                let [a, ix] = vs else { return None };
                let mut lanes = Vec::new();
                for blk in 0..blocks {
                    let block = self.ex(*a, blk * 128, 128, va)?;
                    for j in 0..16 {
                        let idx = self.ex(*ix, blk * 128 + j * 8, 8, va)?;
                        let f = self.k(15, 8);
                        let low = self.bv("and", 8, vec![idx, f], va);
                        let wide = self.bv("zext", 16, vec![low], va);
                        let three = self.k(3, 16);
                        let amount = self.bv("shl", 16, vec![wide, three], va);
                        let shifted = self.bv("lshr", 128, vec![block, amount], va);
                        let byte = self.ex(V(shifted, 128), 0, 8, va)?;
                        let c = self.negative(idx, 8, va);
                        let z = self.k(0, 8);
                        lanes.push(self.sel(c, z, byte, 8, va));
                    }
                }
                self.join_lanes(&lanes, 8, ob, va)
            }
            "palignr" | "pslldq" | "psrldq" => {
                let i = imm?;
                let mut parts = Vec::new();
                for blk in 0..blocks {
                    let r = match (base, vs) {
                        ("palignr", [a, b]) => {
                            let (ha, hb) = (
                                self.ex(*a, blk * 128, 128, va)?,
                                self.ex(*b, blk * 128, 128, va)?,
                            );
                            let both = self.bv("concat", 256, vec![ha, hb], va);
                            let amt = self.k(i * 8, 16);
                            let s = self.bv("lshr", 256, vec![both, amt], va);
                            self.ex(V(s, 256), 0, 128, va)?
                        }
                        (_, [s]) => {
                            let h = self.ex(*s, blk * 128, 128, va)?;
                            let amt = self.k(i * 8, 16);
                            let op = if base == "pslldq" { "shl" } else { "lshr" };
                            self.bv(op, 128, vec![h, amt], va)
                        }
                        _ => return None,
                    };
                    parts.push((r, 128));
                }
                self.join(&parts, ob, va)
            }
            "pand" | "por" | "pxor" | "pandn" => {
                let [a, b] = vs else { return None };
                if a.1 != ob || b.1 != ob {
                    return None;
                }
                let (x, op) = match base {
                    "pandn" => (self.bv("not", ob, vec![a.0], va), "and"),
                    "pand" => (a.0, "and"),
                    "por" => (a.0, "or"),
                    _ => (a.0, "xor"),
                };
                Some(self.bv(op, ob, vec![x, b.0], va))
            }
            "pmulld" | "pmullw" | "pmulhuw" | "pmulhw" | "pmuludq" | "pmuldq" | "pmaddwd"
            | "psadbw" => {
                let [a, b] = vs else { return None };
                let (w, inw) = match base {
                    "pmulld" => (32, 32),
                    "pmuludq" | "pmuldq" | "psadbw" => (64, 0),
                    "pmaddwd" => (32, 16),
                    _ => (16, 16),
                };
                let mut lanes = Vec::new();
                for i in 0..ob / w {
                    let r = match base {
                        "pmulld" | "pmullw" => {
                            let (x, y) = (self.ex(*a, i * w, w, va)?, self.ex(*b, i * w, w, va)?);
                            self.bv("mul", w, vec![x, y], va)
                        }
                        "pmulhuw" | "pmulhw" => {
                            let ext = if base == "pmulhw" { "sext" } else { "zext" };
                            let (x, y) = (self.ex(*a, i * w, w, va)?, self.ex(*b, i * w, w, va)?);
                            let (x, y) =
                                (self.bv(ext, 32, vec![x], va), self.bv(ext, 32, vec![y], va));
                            let p = self.bv("mul", 32, vec![x, y], va);
                            self.ex(V(p, 32), 16, 16, va)?
                        }
                        "pmuludq" | "pmuldq" => {
                            let ext = if base == "pmuldq" { "sext" } else { "zext" };
                            let (x, y) =
                                (self.ex(*a, i * 64, 32, va)?, self.ex(*b, i * 64, 32, va)?);
                            let (x, y) =
                                (self.bv(ext, 64, vec![x], va), self.bv(ext, 64, vec![y], va));
                            self.bv("mul", 64, vec![x, y], va)
                        }
                        "pmaddwd" => {
                            let mut sum = None;
                            for h in 0..2 {
                                let lo = i * 32 + h * inw;
                                let (x, y) = (self.ex(*a, lo, 16, va)?, self.ex(*b, lo, 16, va)?);
                                let (x, y) = (
                                    self.bv("sext", 32, vec![x], va),
                                    self.bv("sext", 32, vec![y], va),
                                );
                                let p = self.bv("mul", 32, vec![x, y], va);
                                sum = Some(match sum {
                                    None => p,
                                    Some(s) => self.bv("add", 32, vec![s, p], va),
                                });
                            }
                            sum?
                        }
                        _ => {
                            // psadbw: the sum of |a - b| over eight bytes, in a qword.
                            let mut sum = self.k(0, 16);
                            for j in 0..8 {
                                let lo = i * 64 + j * 8;
                                let (x, y) = (self.ex(*a, lo, 8, va)?, self.ex(*b, lo, 8, va)?);
                                let c = self.test("ult", x, y, va);
                                let (d1, d2) = (
                                    self.bv("sub", 8, vec![y, x], va),
                                    self.bv("sub", 8, vec![x, y], va),
                                );
                                let d = self.sel(c, d1, d2, 8, va);
                                let dz = self.bv("zext", 16, vec![d], va);
                                sum = self.bv("add", 16, vec![sum, dz], va);
                            }
                            self.bv("zext", 64, vec![sum], va)
                        }
                    };
                    lanes.push(r);
                }
                self.join_lanes(&lanes, w, ob, va)
            }
            "packsswb" | "packssdw" | "packuswb" | "packusdw" => {
                let [a, b] = vs else { return None };
                let (from, signed) = match base {
                    "packsswb" => (16, true),
                    "packssdw" => (32, true),
                    "packuswb" => (16, false),
                    _ => (32, false),
                };
                let to = from / 2;
                let m = 128 / from;
                let mut lanes = Vec::new();
                for blk in 0..blocks {
                    for s in [a, b] {
                        for x in self.lanes(*s, from, blk * m, m, va)? {
                            lanes.push(self.saturate(x, from, to, signed, va));
                        }
                    }
                }
                self.join_lanes(&lanes, to, ob, va)
            }
            "phminposuw" => {
                let s = src?;
                let l = self.lanes(s, 16, 0, 8, va)?;
                let (mut min, mut idx) = (l[0], self.k(0, 16));
                for (j, &x) in l.iter().enumerate().skip(1) {
                    let c = self.test("ult", x, min, va);
                    min = self.sel(c, x, min, 16, va);
                    let kj = self.k(j as u64, 16);
                    idx = self.sel(c, kj, idx, 16, va);
                }
                self.join_lanes(&[min, idx], 16, ob, va)
            }
            "cvtdq2ps" | "cvtdq2pd" | "cvtps2pd" | "cvtpd2ps" | "cvtps2dq" | "cvttps2dq"
            | "cvtpd2dq" | "cvttpd2dq" | "cvtph2ps" | "cvtps2ph" => {
                let s = src?;
                let (from, to) = match base {
                    "cvtdq2ps" | "cvtps2dq" | "cvttps2dq" => (32, 32),
                    "cvtdq2pd" | "cvtps2pd" => (32, 64),
                    "cvtpd2ps" | "cvtpd2dq" | "cvttpd2dq" => (64, 32),
                    "cvtph2ps" => (16, 32),
                    _ => (32, 16),
                };
                // Narrowing reads every source lane; widening fills the output.
                let n = if to < from { s.1 / from } else { ob / to };
                let mut lanes = Vec::new();
                for i in 0..n {
                    let x = self.ex(s, i * from, from, va)?;
                    lanes.push(match base {
                        "cvtdq2ps" | "cvtdq2pd" => {
                            let f = Arg::Val(self.emit("sitofp", Self::float_ty(to)?, vec![x], va));
                            self.as_bits(f, to, va)
                        }
                        "cvtps2dq" | "cvttps2dq" | "cvtpd2dq" | "cvttpd2dq" => {
                            let mut f = self.as_float(x, from, va);
                            if !base.starts_with("cvtt") {
                                let fty = Self::float_ty(from)?;
                                f = Arg::Val(self.emit("froundeven", fty, vec![f], va));
                            }
                            self.bv("fptosi", 32, vec![f], va)
                        }
                        _ => {
                            let f = self.as_float(x, from, va);
                            let op = if to > from { "fpext" } else { "fptrunc" };
                            let r = self.emit(op, Self::float_ty(to)?, vec![f], va);
                            if base == "cvtps2ph" && imm? & 4 == 0 {
                                self.stmts.last_mut().unwrap().pred =
                                    Some(MODES[(imm? & 3) as usize]);
                            }
                            self.as_bits(Arg::Val(r), to, va)
                        }
                    });
                }
                self.join_lanes(&lanes, to, ob, va)
            }
            // Dot products per 128-bit block: imm8 bits 4-7 (dppd: 4-5) pick the products
            // (a skipped one is +0), summed as (p0 + p1) + (p2 + p3); bits 0-3 pick the lanes
            // that get the sum (the others are +0).
            "dpps" | "dppd" => {
                let ([a, b], Some(i)) = (vs, imm) else {
                    return None;
                };
                let w = if base == "dpps" { 32 } else { 64 };
                let m = 128 / w;
                let zero = self.k(0, w);
                let mut lanes = Vec::new();
                for blk in 0..blocks {
                    let mut p = Vec::new();
                    for j in 0..m {
                        p.push(if (i >> (4 + j)) & 1 != 0 {
                            let (x, y) = (
                                self.ex(*a, (blk * m + j) * w, w, va)?,
                                self.ex(*b, (blk * m + j) * w, w, va)?,
                            );
                            self.flane("fmul", w, &[x, y], va)
                        } else {
                            zero
                        });
                    }
                    let sum = if m == 4 {
                        let lo = self.flane("fadd", w, &[p[0], p[1]], va);
                        let hi = self.flane("fadd", w, &[p[2], p[3]], va);
                        self.flane("fadd", w, &[lo, hi], va)
                    } else {
                        self.flane("fadd", w, &[p[0], p[1]], va)
                    };
                    for j in 0..m {
                        lanes.push(if (i >> j) & 1 != 0 { sum } else { zero });
                    }
                }
                self.join_lanes(&lanes, w, ob, va)
            }
            "pavgb" | "pavgw" | "pmulhrsw" | "pmaddubsw" => {
                let [a, b] = vs else { return None };
                let w = if base == "pavgb" { 8 } else { 16 };
                let mut lanes = Vec::new();
                for i in 0..ob / w {
                    let r = match base {
                        // (a + b + 1) >> 1, unsigned, without overflow.
                        "pavgb" | "pavgw" => {
                            let (x, y) = (self.ex(*a, i * w, w, va)?, self.ex(*b, i * w, w, va)?);
                            let (x, y) = (
                                self.bv("zext", 2 * w, vec![x], va),
                                self.bv("zext", 2 * w, vec![y], va),
                            );
                            let one = self.k(1, 2 * w);
                            let s = self.bv("add", 2 * w, vec![x, y], va);
                            let s = self.bv("add", 2 * w, vec![s, one], va);
                            let s = self.bv("lshr", 2 * w, vec![s, one], va);
                            self.ex(V(s, 2 * w), 0, w, va)?
                        }
                        // ((a * b >> 14) + 1) >> 1, signed, the low word.
                        "pmulhrsw" => {
                            let (x, y) =
                                (self.ex(*a, i * 16, 16, va)?, self.ex(*b, i * 16, 16, va)?);
                            let (x, y) = (
                                self.bv("sext", 32, vec![x], va),
                                self.bv("sext", 32, vec![y], va),
                            );
                            let p = self.bv("mul", 32, vec![x, y], va);
                            let (k14, one) = (self.k(14, 8), self.k(1, 32));
                            let t = self.bv("ashr", 32, vec![p, k14], va);
                            let t = self.bv("add", 32, vec![t, one], va);
                            let k1 = self.k(1, 8);
                            let t = self.bv("ashr", 32, vec![t, k1], va);
                            self.ex(V(t, 32), 0, 16, va)?
                        }
                        // Unsigned bytes of a times signed bytes of b, pairs summed with
                        // signed saturation.
                        _ => {
                            let mut sum = None;
                            for h in 0..2 {
                                let lo = i * 16 + h * 8;
                                let (x, y) = (self.ex(*a, lo, 8, va)?, self.ex(*b, lo, 8, va)?);
                                let (x, y) = (
                                    self.bv("zext", 32, vec![x], va),
                                    self.bv("sext", 32, vec![y], va),
                                );
                                let p = self.bv("mul", 32, vec![x, y], va);
                                sum = Some(match sum {
                                    None => p,
                                    Some(s) => self.bv("add", 32, vec![s, p], va),
                                });
                            }
                            self.saturate(sum?, 32, 16, true, va)
                        }
                    };
                    lanes.push(r);
                }
                self.join_lanes(&lanes, w, ob, va)
            }
            "aesenc" | "aesenclast" | "aesdec" | "aesdeclast" | "aesimc" | "aeskeygenassist" => {
                if ob != 128 {
                    return None;
                }
                let op = match base {
                    "aesenc" => "aesenc",
                    "aesenclast" => "aesenclast",
                    "aesdec" => "aesdec",
                    "aesdeclast" => "aesdeclast",
                    "aesimc" => "aesimc",
                    _ => "aeskeygenassist",
                };
                let mut args: Vec<Arg> = vs.iter().map(|v| v.0).collect();
                if vs.iter().any(|v| v.1 != 128) {
                    return None;
                }
                match (op, args.len()) {
                    ("aesimc", 1) => {}
                    ("aeskeygenassist", 1) => args.push(self.k(imm?, 8)),
                    (_, 2) if op != "aesimc" && op != "aeskeygenassist" => {}
                    _ => return None,
                }
                Some(self.bv(op, 128, args, va))
            }
            _ => self.int_lanes(base, vs, imm, ob, va),
        }
    }

    /// Integer lane ops named by a suffix: `padd*`, `psub*`, saturating forms, min/max, abs,
    /// sign, compares, shifts, `pmovsx*`/`pmovzx*`.
    fn int_lanes(
        &mut self,
        base: &str,
        vs: &[V],
        imm: Option<u64>,
        ob: u32,
        va: u64,
    ) -> Option<Arg> {
        let w_of = |s: &str| match s {
            "b" => Some(8),
            "w" => Some(16),
            "d" => Some(32),
            "q" => Some(64),
            _ => None,
        };
        if let Some(rest) = base
            .strip_prefix("pmovsx")
            .map(|r| (r, "sext"))
            .or_else(|| base.strip_prefix("pmovzx").map(|r| (r, "zext")))
        {
            let ((r, ext), Some(s)) = (rest, vs.last()) else {
                return None;
            };
            let mut cs = r.chars().map(|c| w_of(&c.to_string()));
            let (from, to) = (cs.next()??, cs.next()??);
            let mut lanes = Vec::new();
            for i in 0..ob / to {
                let x = self.ex(*s, i * from, from, va)?;
                lanes.push(self.bv(ext, to, vec![x], va));
            }
            return self.join_lanes(&lanes, to, ob, va);
        }
        // (stem, needs a second vector, per-lane op)
        let stems = [
            "paddus", "padds", "psubus", "psubs", "padd", "psub", "pminu", "pmins", "pmaxu",
            "pmaxs", "pabs", "psign", "pcmpeq", "pcmpgt", "psllv", "psrlv", "psrav", "psll",
            "psrl", "psra",
        ];
        let (stem, w) = stems
            .iter()
            .find_map(|s| base.strip_prefix(s).and_then(w_of).map(|w| (*s, w)))?;
        let n = ob / w;
        let a = *vs.first()?;
        let mut lanes = Vec::new();
        for i in 0..n {
            let x = self.ex(if stem == "pabs" { *vs.last()? } else { a }, i * w, w, va)?;
            let r = match stem {
                "pabs" => {
                    let c = self.negative(x, w, va);
                    let nx = self.bv("neg", w, vec![x], va);
                    self.sel(c, nx, x, w, va)
                }
                "psll" | "psrl" | "psra" => {
                    // Count: imm8, or the low qword of the second operand; at least the
                    // width gives zero (`psra*`: the sign).
                    let amount = match (imm, vs) {
                        (Some(k), _) => self.k(k, 8),
                        (None, [_, c]) => self.ex(*c, 0, 64, va)?,
                        _ => return None,
                    };
                    let op = match stem {
                        "psll" => "shl",
                        "psrl" => "lshr",
                        _ => "ashr",
                    };
                    self.bv(op, w, vec![x, amount], va)
                }
                _ => {
                    let [_, b] = vs else { return None };
                    let y = self.ex(*b, i * w, w, va)?;
                    match stem {
                        "padd" => self.bv("add", w, vec![x, y], va),
                        "psub" => self.bv("sub", w, vec![x, y], va),
                        "paddus" | "padds" | "psubs" => {
                            let signed = stem != "paddus";
                            let ext = if signed { "sext" } else { "zext" };
                            let (xw, yw) = (
                                self.bv(ext, 2 * w, vec![x], va),
                                self.bv(ext, 2 * w, vec![y], va),
                            );
                            let op = if stem == "psubs" { "sub" } else { "add" };
                            let s = self.bv(op, 2 * w, vec![xw, yw], va);
                            self.saturate(s, 2 * w, w, signed, va)
                        }
                        "psubus" => {
                            let c = self.test("ult", x, y, va);
                            let (z, d) = (self.k(0, w), self.bv("sub", w, vec![x, y], va));
                            self.sel(c, z, d, w, va)
                        }
                        "pminu" | "pmins" | "pmaxu" | "pmaxs" => {
                            let lt = if stem.ends_with('u') { "ult" } else { "slt" };
                            let c = self.test(lt, x, y, va);
                            if stem.starts_with("pmin") {
                                self.sel(c, x, y, w, va)
                            } else {
                                self.sel(c, y, x, w, va)
                            }
                        }
                        "psign" => {
                            let neg = self.negative(y, w, va);
                            let z = self.k(0, w);
                            let zero = self.test("eq", y, z, va);
                            let nx = self.bv("neg", w, vec![x], va);
                            let keep = self.sel(zero, z, x, w, va);
                            self.sel(neg, nx, keep, w, va)
                        }
                        "pcmpeq" | "pcmpgt" => {
                            let c = if stem == "pcmpeq" {
                                self.test("eq", x, y, va)
                            } else {
                                self.test("slt", y, x, va)
                            };
                            self.mask(c, w, va)
                        }
                        _ => {
                            let op = match stem {
                                "psllv" => "shl",
                                "psrlv" => "lshr",
                                _ => "ashr",
                            };
                            self.bv(op, w, vec![x, y], va)
                        }
                    }
                }
            };
            lanes.push(r);
        }
        self.join_lanes(&lanes, w, ob, va)
    }

    /// Result lanes, then (scalar forms) `keep`'s upper lanes, zero-extended to `ob`.
    fn finish(&mut self, lanes: &[Arg], w: u32, keep: Option<V>, ob: u32, va: u64) -> Option<Arg> {
        let mut parts: Vec<(Arg, u32)> = lanes.iter().map(|&a| (a, w)).collect();
        if let Some(k) = keep {
            let used = lanes.len() as u32 * w;
            if k.1 != ob {
                return None;
            }
            parts.push((self.ex(k, used, ob - used, va)?, ob - used));
        }
        self.join(&parts, ob, va)
    }
}
