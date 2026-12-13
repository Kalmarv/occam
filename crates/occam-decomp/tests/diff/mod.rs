//! Shared by `cpu_diff.rs`: everything needed to run an instruction on the CPU and through its
//! lifted IR on the same inputs.
//!
//! - [`Bv`]: a bit vector of up to 512 bits.
//! - [`interp`]: an interpreter for `occam.bin.ir`, written from `docs/json-schemas.md` alone (it
//!   shares no code with the lifter), plus a type checker for the op table.
//! - [`native`]: executable memory and a trampoline assembled at run time that loads every
//!   register, runs the instruction and stores every register back.
//! - [`forms`]: every legacy and VEX instruction form iced-x86 can encode, with operands chosen
//!   so the instruction touches only the registers and the buffer the trampoline controls.
#![allow(dead_code)]

pub mod forms;
pub mod interp;
pub mod native;

use std::cmp::Ordering;

pub const LIMBS: usize = 8;

/// A bit vector of `w` bits (at most 512), little-endian limbs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Bv {
    pub w: u32,
    pub v: [u64; LIMBS],
}

impl Bv {
    pub fn zero(w: u32) -> Bv {
        assert!(w as usize <= 64 * LIMBS, "{w} bits");
        Bv { w, v: [0; LIMBS] }
    }

    pub fn new(w: u32, x: u64) -> Bv {
        let mut b = Bv::zero(w);
        b.v[0] = x;
        b.trim()
    }

    pub fn from_u128(w: u32, x: u128) -> Bv {
        let mut b = Bv::zero(w);
        b.v[0] = x as u64;
        b.v[1] = (x >> 64) as u64;
        b.trim()
    }

    pub fn ones(w: u32) -> Bv {
        Bv {
            w,
            v: [u64::MAX; LIMBS],
        }
        .trim()
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Bv {
        let mut b = Bv::zero(bytes.len() as u32 * 8);
        for (i, &x) in bytes.iter().enumerate() {
            b.v[i / 8] |= (x as u64) << (8 * (i % 8));
        }
        b
    }

    pub fn byte(&self, i: usize) -> u8 {
        (self.v[i / 8] >> (8 * (i % 8))) as u8
    }

    pub fn trim(mut self) -> Bv {
        for i in 0..LIMBS {
            let lo = i as u32 * 64;
            if lo >= self.w {
                self.v[i] = 0;
            } else if self.w - lo < 64 {
                self.v[i] &= (1u64 << (self.w - lo)) - 1;
            }
        }
        self
    }

    pub fn lo64(&self) -> u64 {
        self.v[0]
    }

    pub fn u128(&self) -> u128 {
        self.v[0] as u128 | (self.v[1] as u128) << 64
    }

    pub fn is_zero(&self) -> bool {
        self.v.iter().all(|&x| x == 0)
    }

    pub fn bit(&self, i: u32) -> bool {
        i < self.w && (self.v[(i / 64) as usize] >> (i % 64)) & 1 != 0
    }

    pub fn sign(&self) -> bool {
        self.w > 0 && self.bit(self.w - 1)
    }

    fn zip(&self, o: &Bv, f: impl Fn(u64, u64) -> u64) -> Bv {
        let mut r = *self;
        for i in 0..LIMBS {
            r.v[i] = f(self.v[i], o.v[i]);
        }
        r.trim()
    }

    pub fn and(&self, o: &Bv) -> Bv {
        self.zip(o, |a, b| a & b)
    }

    pub fn or(&self, o: &Bv) -> Bv {
        self.zip(o, |a, b| a | b)
    }

    pub fn xor(&self, o: &Bv) -> Bv {
        self.zip(o, |a, b| a ^ b)
    }

    pub fn not(&self) -> Bv {
        self.zip(self, |a, _| !a)
    }

    pub fn add(&self, o: &Bv) -> Bv {
        let mut r = *self;
        let mut carry = false;
        for i in 0..LIMBS {
            let (s, c1) = self.v[i].overflowing_add(o.v[i]);
            let (s, c2) = s.overflowing_add(carry as u64);
            r.v[i] = s;
            carry = c1 || c2;
        }
        r.trim()
    }

    pub fn neg(&self) -> Bv {
        self.not().add(&Bv::new(self.w, 1))
    }

    pub fn sub(&self, o: &Bv) -> Bv {
        self.add(&o.resize(self.w).neg())
    }

    pub fn mul(&self, o: &Bv) -> Bv {
        let mut r = [0u64; LIMBS];
        for i in 0..LIMBS {
            let mut carry = 0u128;
            for j in 0..LIMBS - i {
                let t = self.v[i] as u128 * o.v[j] as u128 + r[i + j] as u128 + carry;
                r[i + j] = t as u64;
                carry = t >> 64;
            }
        }
        Bv { w: self.w, v: r }.trim()
    }

    /// A shift amount as a number, saturated.
    pub fn amount(&self) -> u64 {
        if self.v[1..].iter().any(|&x| x != 0) {
            u64::MAX
        } else {
            self.v[0]
        }
    }

    #[allow(clippy::needless_range_loop)]
    pub fn shl(&self, n: u64) -> Bv {
        if n >= self.w as u64 {
            return Bv::zero(self.w);
        }
        let (ws, bs) = ((n / 64) as usize, (n % 64) as u32);
        let mut r = [0u64; LIMBS];
        for i in ws..LIMBS {
            r[i] = self.v[i - ws] << bs;
            if bs > 0 && i > ws {
                r[i] |= self.v[i - ws - 1] >> (64 - bs);
            }
        }
        Bv { w: self.w, v: r }.trim()
    }

    #[allow(clippy::needless_range_loop)]
    pub fn lshr(&self, n: u64) -> Bv {
        if n >= self.w as u64 {
            return Bv::zero(self.w);
        }
        let (ws, bs) = ((n / 64) as usize, (n % 64) as u32);
        let mut r = [0u64; LIMBS];
        for i in 0..LIMBS - ws {
            r[i] = self.v[i + ws] >> bs;
            if bs > 0 && i + ws + 1 < LIMBS {
                r[i] |= self.v[i + ws + 1] << (64 - bs);
            }
        }
        Bv { w: self.w, v: r }.trim()
    }

    pub fn ashr(&self, n: u64) -> Bv {
        let n = n.min(self.w as u64);
        let r = self.lshr(n);
        if !self.sign() {
            return r;
        }
        r.or(&Bv::ones(self.w).shl(self.w as u64 - n))
    }

    /// Zero-extend or truncate to `w` bits.
    pub fn resize(&self, w: u32) -> Bv {
        assert!(w as usize <= 64 * LIMBS, "{w} bits");
        Bv { w, v: self.v }.trim()
    }

    pub fn sext(&self, w: u32) -> Bv {
        let r = self.resize(w);
        if !self.sign() || w <= self.w {
            return r;
        }
        r.or(&Bv::ones(w).shl(self.w as u64))
    }

    pub fn extract(&self, lo: u32, w: u32) -> Bv {
        self.lshr(lo as u64).resize(w)
    }

    pub fn insert(&self, part: &Bv, lo: u32) -> Bv {
        let hole = Bv::ones(part.w).resize(self.w).shl(lo as u64).not();
        self.and(&hole).or(&part.resize(self.w).shl(lo as u64))
    }

    pub fn concat(hi: &Bv, lo: &Bv) -> Bv {
        let w = hi.w + lo.w;
        lo.resize(w).or(&hi.resize(w).shl(lo.w as u64))
    }

    pub fn ucmp(&self, o: &Bv) -> Ordering {
        for i in (0..LIMBS).rev() {
            match self.v[i].cmp(&o.v[i]) {
                Ordering::Equal => {}
                c => return c,
            }
        }
        Ordering::Equal
    }

    pub fn scmp(&self, o: &Bv) -> Ordering {
        match (self.sign(), o.sign()) {
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            _ => self.ucmp(o),
        }
    }

    pub fn popcount(&self) -> u32 {
        self.v.iter().map(|x| x.count_ones()).sum()
    }

    /// Leading zeros within the `w` bits.
    pub fn leading_zeros(&self) -> u32 {
        for i in (0..self.w).rev() {
            if self.bit(i) {
                return self.w - 1 - i;
            }
        }
        self.w
    }

    pub fn hex(&self) -> String {
        let mut s = String::new();
        let limbs = self.w.div_ceil(64) as usize;
        for i in (0..limbs.max(1)).rev() {
            s.push_str(&format!("{:016x}", self.v[i]));
        }
        let digits = (self.w.div_ceil(4) as usize).max(1);
        s[s.len() - digits..].to_string()
    }
}

/// A deterministic generator (xorshift64*): the same inputs on every machine and every run.
pub struct Rng(pub u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    pub fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[self.below(xs.len() as u64) as usize]
    }
}

const G_SPECIAL: &[u64] = &[
    0,
    1,
    2,
    3,
    4,
    7,
    8,
    15,
    16,
    31,
    32,
    33,
    63,
    64,
    65,
    0x7f,
    0x80,
    0xff,
    0x100,
    0x7fff,
    0x8000,
    0xffff,
    0x1_0000,
    0x7fff_ffff,
    0x8000_0000,
    0xffff_ffff,
    0x1_0000_0000,
    0x7fff_ffff_ffff_ffff,
    0x8000_0000_0000_0000,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_fffe,
    0x5555_5555_5555_5555,
    0xaaaa_aaaa_aaaa_aaaa,
    0x8000_0000_8000_0000,
    0xffff_ffff_0000_0000,
    0x0123_4567_89ab_cdef,
];

/// Zeros, ones, halves and ties, infinities, quiet and signalling NaNs, denormals, the
/// int32/int64 conversion boundaries and the binary16 rounding boundaries.
const F32_SPECIAL: &[u32] = &[
    0,
    0x8000_0000,
    0x3f80_0000,
    0xbf80_0000,
    0x3f00_0000,
    0xbf00_0000,
    0x3fc0_0000,
    0x4020_0000,
    0xc020_0000,
    0x4060_0000,
    0x3fd9_999a,
    0xc10b_3333,
    0x7f80_0000,
    0xff80_0000,
    0x7fc0_0000,
    0x7f80_0001,
    0xffc0_0001,
    0xffa0_0000,
    1,
    0x007f_ffff,
    0x807f_ffff,
    0x0080_0000,
    0x7f7f_ffff,
    0xff7f_ffff,
    0x4b00_0000,
    0x4b00_0001,
    0x4aff_ffff,
    0x4f00_0000,
    0xcf00_0000,
    0x4eff_ffff,
    0xcf00_0001,
    0x5f00_0000,
    0xdf00_0000,
    0x5eff_ffff,
    0x4f80_0000,
    0x3eff_ffff,
    0x3f00_0001,
    0x477f_e000,
    0x477f_f000,
    0x3300_0000,
    0x3300_0001,
    0x32ff_ffff,
    0x3880_0000,
    0x387f_ffff,
    0x4120_0000,
    0xc120_0000,
];

const F64_SPECIAL: &[u64] = &[
    0,
    0x8000_0000_0000_0000,
    0x3ff0_0000_0000_0000,
    0xbff0_0000_0000_0000,
    0x3fe0_0000_0000_0000,
    0xbfe0_0000_0000_0000,
    0x3ff8_0000_0000_0000,
    0x4004_0000_0000_0000,
    0xc004_0000_0000_0000,
    0x3ffb_3333_3333_3333,
    0xc021_6666_6666_6666,
    0x7ff0_0000_0000_0000,
    0xfff0_0000_0000_0000,
    0x7ff8_0000_0000_0000,
    0x7ff0_0000_0000_0001,
    0xfff8_0000_0000_0001,
    1,
    0x000f_ffff_ffff_ffff,
    0x0010_0000_0000_0000,
    0x7fef_ffff_ffff_ffff,
    0x4330_0000_0000_0000,
    0x4330_0000_0000_0001,
    0x432f_ffff_ffff_ffff,
    0x41e0_0000_0000_0000,
    0xc1e0_0000_0000_0000,
    0x41df_ffff_ffc0_0000,
    0xc1e0_0000_0020_0000,
    0x43e0_0000_0000_0000,
    0xc3e0_0000_0000_0000,
    0x43df_ffff_ffff_ffff,
    0x3fdf_ffff_ffff_ffff,
    0x47ef_ffff_e000_0000,
    0x47ef_ffff_f000_0000,
    0x3810_0000_0000_0000,
    0x36a0_0000_0000_0000,
    0x3ff0_0000_0000_0001,
];

fn gpr_value(r: &mut Rng) -> u64 {
    match r.below(20) {
        0..=6 => r.pick(G_SPECIAL),
        7..=9 => {
            let bits = 1 + r.below(64);
            r.next() >> (64 - bits)
        }
        10..=11 => (r.next() >> (32 + r.below(32))).wrapping_neg(),
        _ => r.next(),
    }
}

fn f32_value(r: &mut Rng) -> u32 {
    match r.below(10) {
        0..=3 => r.pick(F32_SPECIAL),
        4..=6 => {
            // Small values with fractions: quarters and odd multiples of 1/16.
            let x = (r.below(4000) as f32 - 2000.0) / (1u32 << r.below(6)) as f32;
            x.to_bits()
        }
        7 => r.below(70) as u32,
        _ => r.next() as u32,
    }
}

fn f64_value(r: &mut Rng) -> u64 {
    match r.below(10) {
        0..=3 => r.pick(F64_SPECIAL),
        4..=7 => {
            let x = (r.below(2000) as f64 - 1000.0) / (1u64 << r.below(6)) as f64;
            x.to_bits()
        }
        _ => r.next(),
    }
}

/// Fill `out` (a multiple of 8 bytes) with a mix of float lanes, integer edge patterns and noise.
pub fn fill(r: &mut Rng, out: &mut [u8]) {
    let style = r.below(6);
    for chunk in out.chunks_mut(8) {
        let k = if r.below(10) < 7 { style } else { r.below(6) };
        let word: [u8; 8] = match k {
            0 => f64_value(r).to_le_bytes(),
            1 => {
                let (a, b) = (f32_value(r), f32_value(r));
                ((b as u64) << 32 | a as u64).to_le_bytes()
            }
            2 => {
                let mut w = [0u8; 8];
                for x in &mut w {
                    let noise = r.next() as u8;
                    *x = r.pick(&[0, 1, 0x7f, 0x80, 0xff, 0x81, 0xfe, 2, 0x40, noise]);
                }
                w
            }
            3 => {
                let mut w = [0u8; 8];
                for i in 0..4 {
                    let noise = r.next() as u16;
                    let x: u16 = r.pick(&[
                        0, 1, 0x7fff, 0x8000, 0xffff, 0x8001, 0x00ff, 0x0100, 0xff00, noise,
                    ]);
                    w[2 * i..2 * i + 2].copy_from_slice(&x.to_le_bytes());
                }
                w
            }
            4 => gpr_value(r).to_le_bytes(),
            _ => r.next().to_le_bytes(),
        };
        chunk.copy_from_slice(&word[..chunk.len()]);
    }
}

/// Bytes of the buffer at `[rbx, rbx + MEM_LEN)` and of the stack at `[rsp - STK_BELOW, rsp +
/// STK_ABOVE)` that an instruction may touch and that are compared afterwards.
pub const MEM_LEN: usize = 0x100;
pub const STK_BELOW: usize = 0x40;
pub const STK_ABOVE: usize = 0x40;

pub const GPR: [&str; 16] = [
    "RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI", "R8", "R9", "R10", "R11", "R12", "R13",
    "R14", "R15",
];
/// Order of [`Machine::flags`].
pub const FLAGS: [&str; 6] = ["CF", "PF", "AF", "ZF", "SF", "OF"];

/// The machine state an instruction starts from or ends in. `gpr[3]` (RBX) and `gpr[4]` (RSP)
/// are overwritten with the addresses of the runner's buffers.
#[derive(Clone)]
pub struct Machine {
    pub gpr: [u64; 16],
    pub flags: [u8; 6],
    pub zmm: [[u8; 64]; 16],
    pub mem: [u8; MEM_LEN],
    pub stk: [u8; STK_BELOW + STK_ABOVE],
}

impl Machine {
    pub fn random(r: &mut Rng) -> Machine {
        let mut m = Machine {
            gpr: [0; 16],
            flags: [0; 6],
            zmm: [[0; 64]; 16],
            mem: [0; MEM_LEN],
            stk: [0; STK_BELOW + STK_ABOVE],
        };
        for g in &mut m.gpr {
            *g = gpr_value(r);
        }
        for f in &mut m.flags {
            *f = r.below(2) as u8;
        }
        for z in &mut m.zmm {
            fill(r, z);
        }
        fill(r, &mut m.mem);
        fill(r, &mut m.stk);
        m
    }
}
