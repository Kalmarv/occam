//! `occam bin ir` checked against the CPU, form by form.
//!
//! Every legacy and VEX instruction form iced-x86 can encode (about 18,000 encodings of 700
//! mnemonics) runs natively and as lifted IR, through an interpreter written from
//! `docs/json-schemas.md`, on the same deterministic inputs. Every general-purpose register,
//! vector register, status flag and touched memory byte must agree, and every lifted function
//! must type-check against the op table. A second test does the same for short programs:
//! loops, `rep` string instructions, branches, division and common idioms.
//!
//! An instruction the IR lists in `unsupported` is not compared: saying "not modeled" is honest.
//! Everything else must match, except the gaps listed in [`KNOWN_GAPS`], [`ILL_TYPED`] and
//! [`Program::gap`]. Those lists work as a ratchet:
//!
//! - a form that differs from the CPU and is not listed fails the test (a regression);
//! - a listed form that now matches also fails, so the entry is deleted with the fix.
//!
//! The lists were recorded with the `x86-64.sla` of Ghidra's x86 language version 4.9. Most
//! entries are errors in that SLEIGH spec which the IR inherits; a different Ghidra release may
//! have fixed some of them or added others, and the failure message says which entries to
//! change. Needs AVX2 and a Ghidra install; skipped without them.
//!
//! `OCCAM_DIFF_ITERS` sets the inputs per form (default 12). `OCCAM_DIFF_FILTER` restricts the
//! sweep to forms whose disassembly contains the given text, and prints each of them.
//! `OCCAM_DIFF_NO_AVX512` compares 256 bits of each vector register on a CPU with AVX-512.
#![cfg(target_arch = "x86_64")]

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use iced_x86::code_asm::*;
use iced_x86::{Code, Encoder, Instruction, MemoryOperand, Register, RflagsBits};
use occam_decomp::ir::{IrFunction, IrOptions, Term, lift_function, validate};

mod common;
mod diff;

use common::{BASE, Raw, lifter};
use diff::forms::{self, Form};
use diff::interp::{self, Prog};
use diff::native::{Host, Native};
use diff::{Bv, FLAGS, GPR, Machine, Rng, STK_BELOW};

// ---------------------------------------------------------------------------------------------
// Known gaps

#[derive(Clone, Copy, PartialEq)]
enum When {
    Always,
    /// Only visible in ZMM bits 511:256, which the trampoline loads and stores with AVX-512.
    Avx512,
}

const SCALAR_UPPER: &str =
    "bits 127:32 (127:64) of the result are zero; the CPU copies them from the first source";
const SQRT_SWAPPED: &str = "takes the root of the first source and the upper bits of the second; the CPU does the opposite";
const NO_ZEXT: &str = "the upper 32 bits of the destination register are kept; the CPU zeroes them";
const TRUNCATES: &str = "converts with truncation (`fptosi`); the CPU rounds to nearest";
const WRONG_SOURCE: &str = "shuffles the destination's old value instead of the source (simd.rs)";
const SHR_OF: &str = "OF is wrong for a count of 1 and changes for a count of 0";
const LZCNT_CF: &str =
    "with one register as source and destination, CF is computed from the result";
const ZMM_HIGH: &str = "ZMM bits 511:256 are kept; a VEX instruction zeroes them";

/// Forms whose lifted IR differs from the CPU, by iced `Code` (at least one operand choice
/// differs), and how.
const KNOWN_GAPS: &[(Code, When, &str)] = &[
    (Code::VEX_Vaddss_xmm_xmm_xmmm32, When::Always, SCALAR_UPPER),
    (Code::VEX_Vaddsd_xmm_xmm_xmmm64, When::Always, SCALAR_UPPER),
    (Code::VEX_Vsubss_xmm_xmm_xmmm32, When::Always, SCALAR_UPPER),
    (Code::VEX_Vsubsd_xmm_xmm_xmmm64, When::Always, SCALAR_UPPER),
    (Code::VEX_Vmulss_xmm_xmm_xmmm32, When::Always, SCALAR_UPPER),
    (Code::VEX_Vmulsd_xmm_xmm_xmmm64, When::Always, SCALAR_UPPER),
    (Code::VEX_Vsqrtss_xmm_xmm_xmmm32, When::Always, SQRT_SWAPPED),
    (Code::VEX_Vsqrtsd_xmm_xmm_xmmm64, When::Always, SQRT_SWAPPED),
    (Code::VEX_Vcvttss2si_r32_xmmm32, When::Always, NO_ZEXT),
    (Code::VEX_Vcvttsd2si_r32_xmmm64, When::Always, NO_ZEXT),
    (Code::Xchg_rm32_r32, When::Always, NO_ZEXT),
    (Code::Cvtps2dq_xmm_xmmm128, When::Always, TRUNCATES),
    (Code::Cvtpd2dq_xmm_xmmm128, When::Always, TRUNCATES),
    (Code::Pshufhw_xmm_xmmm128_imm8, When::Always, WRONG_SOURCE),
    (Code::Pshuflw_xmm_xmmm128_imm8, When::Always, WRONG_SOURCE),
    (
        Code::Extractps_rm32_xmm_imm8,
        When::Always,
        "the memory form stores 8 bytes; the CPU stores 4",
    ),
    (
        Code::Extractps_r64m32_xmm_imm8,
        When::Always,
        "the memory form stores 8 bytes; the CPU stores 4",
    ),
    (
        Code::VEX_Vcvtps2ph_xmmm64_xmm_imm8,
        When::Always,
        "the memory form stores nothing",
    ),
    (
        Code::VEX_Vpinsrd_xmm_xmm_rm32_imm8,
        When::Always,
        "every lane is replaced; the CPU replaces the lane imm8 selects",
    ),
    (
        Code::VEX_Vpextrw_r32m16_xmm_imm8,
        When::Always,
        "with a register destination, writes the register named by ModRM.reg instead of ModRM.rm",
    ),
    (
        Code::VEX_Vpextrw_r64m16_xmm_imm8,
        When::Always,
        "with a register destination, writes the register named by ModRM.reg instead of ModRM.rm",
    ),
    (
        Code::Psrad_xmm_xmmm128,
        When::Always,
        "reads 32 bits of the count; the CPU reads 64",
    ),
    (Code::Shr_rm8_imm8, When::Always, SHR_OF),
    (Code::Shr_rm16_imm8, When::Always, SHR_OF),
    (Code::Shr_rm32_imm8, When::Always, SHR_OF),
    (Code::Shr_rm64_imm8, When::Always, SHR_OF),
    (Code::Shrd_rm16_r16_imm8, When::Always, SHR_OF),
    (Code::Shrd_rm32_r32_imm8, When::Always, SHR_OF),
    (Code::Shrd_rm64_r64_imm8, When::Always, SHR_OF),
    (Code::Lzcnt_r16_rm16, When::Always, LZCNT_CF),
    (Code::Lzcnt_r32_rm32, When::Always, LZCNT_CF),
    (Code::Lzcnt_r64_rm64, When::Always, LZCNT_CF),
    (Code::VEX_Vaesenc_xmm_xmm_xmmm128, When::Avx512, ZMM_HIGH),
    (
        Code::VEX_Vaesenclast_xmm_xmm_xmmm128,
        When::Avx512,
        ZMM_HIGH,
    ),
    (Code::VEX_Vaesdec_xmm_xmm_xmmm128, When::Avx512, ZMM_HIGH),
    (
        Code::VEX_Vaesdeclast_xmm_xmm_xmmm128,
        When::Avx512,
        ZMM_HIGH,
    ),
    (Code::VEX_Vaesimc_xmm_xmmm128, When::Avx512, ZMM_HIGH),
    (
        Code::VEX_Vaeskeygenassist_xmm_xmmm128_imm8,
        When::Avx512,
        ZMM_HIGH,
    ),
    (
        Code::VEX_Vpclmulqdq_xmm_xmm_xmmm128_imm8,
        When::Avx512,
        ZMM_HIGH,
    ),
    (
        Code::VEX_Vinserti128_ymm_ymm_xmmm128_imm8,
        When::Avx512,
        ZMM_HIGH,
    ),
];

/// Forms whose IR does not type-check.
const ILL_TYPED: &[(Code, &str)] = &[
    (
        Code::Extractps_rm32_xmm_imm8,
        "a bv32 result is written to a 64-bit register or an 8-byte store (simd.rs)",
    ),
    (
        Code::Extractps_r64m32_xmm_imm8,
        "a bv32 result is written to a 64-bit register or an 8-byte store (simd.rs)",
    ),
];

/// The IR never updates AF (SLEIGH: "AF not implemented"), so it is compared only where a
/// program asks for it.
const AF: u32 = RflagsBits::AF;

// ---------------------------------------------------------------------------------------------
// Lifting with observers

/// Registers the exit state does not hold are stored to the buffer after the instruction
/// under test, by instructions SLEIGH lifts as plain copies and stores.
const OBSERVED_GPR: [usize; 8] = [0, 4, 1, 2, 8, 9, 10, 11];
const OBS_GPR: i64 = 0x100;
const OBS_FLAGS: i64 = 0x140;
const OBS_VEC: i64 = 0x180;

fn observers(vectors: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut put = |ins: Instruction| {
        let mut e = Encoder::new(64);
        e.encode(&ins, 0).unwrap();
        out.extend(e.take_buffer());
    };
    let at = |off: i64| MemoryOperand::with_base_displ(Register::RBX, off);
    for (k, g) in OBSERVED_GPR.iter().enumerate() {
        let reg = Register::RAX + *g as u32;
        put(Instruction::with2(Code::Mov_rm64_r64, at(OBS_GPR + 8 * k as i64), reg).unwrap());
    }
    for v in vectors {
        let reg = Register::YMM0 + *v as u32;
        put(Instruction::with2(
            Code::VEX_Vmovdqu_ymmm256_ymm,
            at(OBS_VEC + 32 * *v as i64),
            reg,
        )
        .unwrap());
    }
    // CF PF . ZF SF OF, then AF through `lahf` (RAX was stored above).
    for (off, code) in [
        (0, Code::Setb_rm8),
        (1, Code::Setp_rm8),
        (3, Code::Sete_rm8),
        (4, Code::Sets_rm8),
        (5, Code::Seto_rm8),
    ] {
        put(Instruction::with1(code, at(OBS_FLAGS + off)).unwrap());
    }
    put(Instruction::with(Code::Lahf));
    put(Instruction::with2(Code::Mov_rm8_r8, at(OBS_FLAGS + 8), Register::AH).unwrap());
    out.push(0xc3);
    out
}

enum Lifted {
    Ready(Box<IrFunction>),
    /// The IR says it does not model the instruction.
    Flagged,
    /// The harness itself is wrong (the observers are not modeled, or the SSA is invalid).
    Broken(String),
}

/// Lift `code` followed by the observers. `insn_len` bytes are under test.
fn lift(code: &[u8], vectors: &[u8]) -> Lifted {
    let l = lifter().expect("checked by the caller");
    let mut bytes = code.to_vec();
    bytes.extend(observers(vectors));
    let size = bytes.len() as u64;
    let raw = Raw {
        code: bytes,
        funcs: HashMap::new(),
        imports: HashMap::new(),
    };
    let f = match lift_function(
        l,
        &raw,
        "form",
        BASE,
        &[(BASE, BASE + size)],
        &IrOptions::default(),
    ) {
        Ok(f) => f,
        Err(e) => return Lifted::Broken(format!("lift: {e:#}")),
    };
    if let Err(e) = validate(&f) {
        return Lifted::Broken(format!("invalid SSA: {e:#}"));
    }
    let end = BASE + code.len() as u64;
    if let Some(u) = f.unsupported.iter().find(|u| u.va >= end) {
        return Lifted::Broken(format!("observer not modeled: {} {}", u.text, u.detail));
    }
    let stops = f
        .blocks
        .iter()
        .any(|b| matches!(b.term, Term::Unsupported { .. }));
    if stops || !f.unsupported.is_empty() {
        return Lifted::Flagged;
    }
    Lifted::Ready(Box::new(f))
}

// ---------------------------------------------------------------------------------------------
// Comparing one run

struct Check<'a> {
    prog: &'a Prog,
    vectors: &'a [u8],
    /// iced `RflagsBits` not compared.
    skip_flags: u32,
    /// Extra memory the IR run sees: (address, bytes).
    extra_mem: &'a [(u64, Vec<u8>)],
}

/// Run the IR from `m` and list where it differs from what the CPU left in `cpu`.
fn differences(c: &Check, m: &Machine, cpu: &Machine, n: &Native) -> Result<Vec<String>, String> {
    let (buf, stk) = (n.buf(), n.stack());
    let mut start = m.clone();
    start.gpr[3] = buf;
    start.gpr[4] = stk;
    let mut runs = Vec::new();
    for alt in [false, true] {
        let mut mem = interp::memory_of(&start, buf, stk);
        for (addr, bytes) in c.extra_mem {
            for (i, b) in bytes.iter().enumerate() {
                mem.set(addr + i as u64, *b);
            }
        }
        runs.push(c.prog.run(&start, mem, alt)?);
    }
    let (a, b) = (&runs[0], &runs[1]);
    let mut diffs = Vec::new();
    // Bits that differ between the two runs are a NaN's sign and payload: not defined.
    let mut check = |what: &str, x: Bv, y: Bv, want: Bv| {
        let defined = x.xor(&y).not();
        if x.and(&defined) != want.and(&defined) {
            diffs.push(format!("{what}: ir {} cpu {}", x.hex(), want.hex()));
        }
    };
    let read = |e: &interp::Exit, at: u64, len: usize| -> Bv {
        let bytes: Vec<u8> = (0..len)
            .map(|i| e.mem.get(at + i as u64).unwrap_or(0))
            .collect();
        Bv::from_le_bytes(&bytes)
    };
    for (i, name) in GPR.iter().enumerate() {
        let (x, y) = match OBSERVED_GPR.iter().position(|g| *g == i) {
            Some(k) => {
                let at = buf + (OBS_GPR + 8 * k as i64) as u64;
                (read(a, at, 8), read(b, at, 8))
            }
            None => match (a.regs.get(*name), b.regs.get(*name)) {
                (Some(x), Some(y)) => (*x, *y),
                _ => return Err(format!("{name} is not in the exit state")),
            },
        };
        check(name, x, y, Bv::new(64, cpu.gpr[i]));
    }
    let vb = n.host.vector_bits();
    match (a.regs.get("ZMM0"), b.regs.get("ZMM0")) {
        (Some(x), Some(y)) => check(
            "ZMM0",
            x.resize(vb),
            y.resize(vb),
            Bv::from_le_bytes(&cpu.zmm[0]).resize(vb),
        ),
        _ => return Err("ZMM0 is not in the exit state".into()),
    }
    for v in c.vectors {
        let at = buf + (OBS_VEC + 32 * *v as i64) as u64;
        check(
            &format!("YMM{v}"),
            read(a, at, 32),
            read(b, at, 32),
            Bv::from_le_bytes(&cpu.zmm[*v as usize][..32]),
        );
    }
    let flag_bits = [
        RflagsBits::CF,
        RflagsBits::PF,
        RflagsBits::AF,
        RflagsBits::ZF,
        RflagsBits::SF,
        RflagsBits::OF,
    ];
    for (i, name) in FLAGS.iter().enumerate() {
        if c.skip_flags & flag_bits[i] != 0 {
            continue;
        }
        let at = buf + OBS_FLAGS as u64;
        let get = |e: &interp::Exit| -> u8 {
            if *name == "AF" {
                (e.mem.get(at + 8).unwrap_or(0) >> 4) & 1
            } else {
                e.mem.get(at + i as u64).unwrap_or(0)
            }
        };
        if get(a) != cpu.flags[i] {
            diffs.push(format!("{name}: ir {} cpu {}", get(a), cpu.flags[i]));
        }
    }
    let windows: [(&str, u64, &[u8]); 2] = [
        ("mem", buf, &cpu.mem),
        ("stack", stk - STK_BELOW as u64, &cpu.stk),
    ];
    for (what, base, want) in windows {
        for (i, w) in want.iter().enumerate() {
            let (x, y) = (
                a.mem.get(base + i as u64).unwrap_or(0),
                b.mem.get(base + i as u64).unwrap_or(0),
            );
            let defined = !(x ^ y);
            if x & defined != w & defined {
                let rel = if what == "mem" {
                    i as i64
                } else {
                    i as i64 - STK_BELOW as i64
                };
                diffs.push(format!("{what}[{rel:+#x}]: ir {x:02x} cpu {w:02x}"));
                break;
            }
        }
    }
    if let Some(addr) = a.unmapped.first() {
        diffs.push(format!(
            "ir loads from 0x{addr:x}, which the CPU never reads"
        ));
    }
    Ok(diffs)
}

/// Inputs per form the known-gap lists were recorded with: every listed form differs from
/// the CPU on at least one of them.
const DEFAULT_ITERS: u64 = 12;

fn iterations() -> u64 {
    std::env::var("OCCAM_DIFF_ITERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_ITERS)
}

/// A seed from the instruction bytes, so a form keeps its inputs when the list of forms grows.
fn seed_of(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ *b as u64).wrapping_mul(0x100_0000_01b3)
    }) >> 16
}

/// The machine for input `i` of case `case`, as the host can load it.
fn input(case: u64, i: u64, host: Host) -> Machine {
    let mut m = Machine::random(&mut Rng::new(case.wrapping_mul(1_000_003).wrapping_add(i)));
    if !host.avx512 {
        for z in &mut m.zmm {
            z[32..].fill(0);
        }
    }
    m
}

// ---------------------------------------------------------------------------------------------
// The sweep

enum Outcome {
    Match,
    Differs(String),
    IllTyped(String),
    Flagged,
    /// The CPU lacks a feature the form needs.
    NoCpu,
    Broken(String),
}

fn run_form(form: &Form, n: &mut Native, iters: u64) -> Outcome {
    let f = match lift(&form.bytes, &form.vectors) {
        Lifted::Ready(f) => f,
        Lifted::Flagged => return Outcome::Flagged,
        Lifted::Broken(e) => return Outcome::Broken(e),
    };
    if let Some(e) = interp::typecheck(&f).first() {
        return Outcome::IllTyped(e.clone());
    }
    if !form.features.iter().all(|x| forms::host_has(*x)) {
        return Outcome::NoCpu;
    }
    let prog = match Prog::compile(&f) {
        Ok(p) => p,
        Err(e) => return Outcome::Broken(format!("interpreter: {e}")),
    };
    let check = Check {
        prog: &prog,
        vectors: &form.vectors,
        skip_flags: form.undefined_flags | AF,
        extra_mem: &[],
    };
    n.set_code(&form.bytes);
    for i in 0..iters {
        let mut m = input(seed_of(&form.bytes), i, n.host);
        if form.nonzero_sources {
            for g in &mut m.gpr {
                *g |= 1 << (i % 16);
            }
            m.mem[0x40] |= 1;
        }
        let cpu = n.run(&m);
        match differences(&check, &m, &cpu, n) {
            Ok(d) if d.is_empty() => {}
            Ok(d) => return Outcome::Differs(format!("input {i}: {}", d.join("; "))),
            Err(e) => return Outcome::Broken(format!("interpreter: {e}")),
        }
    }
    Outcome::Match
}

#[test]
fn instruction_forms_match_the_cpu() {
    if lifter().is_none() {
        eprintln!("skipping: no Ghidra install found");
        return;
    }
    let Some(host) = Host::detect() else {
        eprintln!("skipping: needs AVX2");
        return;
    };
    interp::aes::self_test();
    let filter = std::env::var("OCCAM_DIFF_FILTER").ok();
    let all: Vec<Form> = forms::all()
        .into_iter()
        .filter(|f| filter.as_ref().is_none_or(|x| f.text.contains(x.as_str())))
        .collect();
    let iters = iterations();
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<(usize, Outcome)>> = Mutex::new(Vec::new());
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                let mut n = Native::new(host).expect("executable memory");
                let mut mine = Vec::new();
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= all.len() {
                        break;
                    }
                    mine.push((i, run_form(&all[i], &mut n, iters)));
                }
                results.lock().unwrap().extend(mine);
            });
        }
    });
    let mut results = results.into_inner().unwrap();
    results.sort_by_key(|r| r.0);

    // Per code: was any form compared, and the first form that differs or is ill-typed.
    let mut ran: BTreeMap<String, Code> = BTreeMap::new();
    let mut differs: BTreeMap<String, (Code, String)> = BTreeMap::new();
    let mut ill: BTreeMap<String, (Code, String)> = BTreeMap::new();
    let mut broken = Vec::new();
    let mut count = [0usize; 6];
    for (i, o) in &results {
        let form = &all[*i];
        let key = format!("{:?}", form.code);
        if filter.is_some() {
            let what = match o {
                Outcome::Match => "match".to_string(),
                Outcome::Differs(d) => format!("DIFFERS {d}"),
                Outcome::IllTyped(d) => format!("ILL-TYPED {d}"),
                Outcome::Flagged => "flagged unsupported".to_string(),
                Outcome::NoCpu => "not run (CPU feature)".to_string(),
                Outcome::Broken(d) => format!("BROKEN {d}"),
            };
            eprintln!("{:<44} {key:<40} {what}", form.text);
        }
        match o {
            Outcome::Match => {
                count[0] += 1;
                ran.insert(key, form.code);
            }
            Outcome::Differs(d) => {
                count[1] += 1;
                ran.insert(key.clone(), form.code);
                differs
                    .entry(key)
                    .or_insert((form.code, format!("`{}` {d}", form.text)));
            }
            Outcome::IllTyped(d) => {
                count[2] += 1;
                ill.entry(key)
                    .or_insert((form.code, format!("`{}` {d}", form.text)));
            }
            Outcome::Flagged => count[3] += 1,
            Outcome::NoCpu => count[4] += 1,
            Outcome::Broken(d) => {
                count[5] += 1;
                broken.push(format!("`{}` ({key}): {d}", form.text));
            }
        }
    }
    eprintln!(
        "{} forms, {iters} inputs each: {} match, {} differ, {} ill-typed, {} flagged unsupported, {} need a CPU feature, {} broken",
        all.len(),
        count[0],
        count[1],
        count[2],
        count[3],
        count[4],
        count[5]
    );

    let mut report = Vec::new();
    for b in &broken {
        report.push(format!("HARNESS  {b}"));
    }
    for (key, (code, example)) in &differs {
        if !KNOWN_GAPS.iter().any(|g| g.0 == *code) {
            report.push(format!("DIFFERS  {key}: {example}"));
        }
    }
    for (key, (code, example)) in &ill {
        if !ILL_TYPED.iter().any(|g| g.0 == *code) {
            report.push(format!("ILL-TYPED  {key}: {example}"));
        }
    }
    // A filtered run sees only part of each code's forms, and a shorter run only part of the
    // inputs: neither can call an entry stale.
    if filter.is_none() && iters >= DEFAULT_ITERS {
        for (code, when, why) in KNOWN_GAPS {
            let key = format!("{code:?}");
            let visible = *when == When::Always || host.avx512;
            if visible && ran.contains_key(&key) && !differs.contains_key(&key) {
                report.push(format!(
                    "FIXED  {key} now matches the CPU: remove it from KNOWN_GAPS ({why})"
                ));
            }
        }
        for (code, why) in ILL_TYPED {
            let key = format!("{code:?}");
            if !ill.contains_key(&key) {
                report.push(format!(
                    "FIXED  {key} now type-checks: remove it from ILL_TYPED ({why})"
                ));
            }
        }
    }
    assert!(
        report.is_empty(),
        "{} problems (DIFFERS / ILL-TYPED: a form not in the known lists; FIXED: a listed form that no longer fails):\n{}",
        report.len(),
        report.join("\n")
    );
}

// ---------------------------------------------------------------------------------------------
// Programs

/// How a program's inputs are constrained.
#[derive(Clone, Copy)]
enum Con {
    None,
    /// RCX in 1..=6 (loop counts).
    Count,
    /// RCX in 0..=8, RSI and RDI inside the buffer.
    Strings,
    /// A dividend whose quotient fits and a nonzero divisor (in RCX and at `[rbx + 0x40]`).
    Div {
        bits: u32,
        signed: bool,
    },
    /// A bit offset in RCX that stays inside the buffer.
    BitOffset,
}

type Build = fn(&mut CodeAssembler) -> Result<(), iced_x86::IcedError>;

struct Program {
    name: &'static str,
    build: Build,
    /// Flags not compared (iced `RflagsBits`); AF is added unless `af` is set.
    undefined: u32,
    con: Con,
    af: bool,
    /// Why the IR differs from the CPU today, if it does.
    gap: Option<&'static str>,
}

const ALL_FLAGS: u32 = RflagsBits::CF
    | RflagsBits::PF
    | RflagsBits::AF
    | RflagsBits::ZF
    | RflagsBits::SF
    | RflagsBits::OF;

fn p(name: &'static str, build: Build) -> Program {
    Program {
        name,
        build,
        undefined: 0,
        con: Con::None,
        af: false,
        gap: None,
    }
}

impl Program {
    fn undefined(mut self, flags: u32) -> Program {
        self.undefined = flags;
        self
    }
    fn con(mut self, con: Con) -> Program {
        self.con = con;
        self
    }
    fn gap(mut self, why: &'static str) -> Program {
        self.gap = Some(why);
        self
    }
}

/// `jcc over; mov r10d, imm; over:` for one condition.
macro_rules! skip_if {
    ($name:literal, $jcc:ident) => {
        p($name, |a| {
            let mut over = a.create_label();
            a.$jcc(over)?;
            a.mov(r10d, 0x1111_1111u32)?;
            a.set_label(&mut over)?;
            a.nop()
        })
    };
}

fn programs() -> Vec<Program> {
    let entry_loop = "a loop back to the function's first instruction gets no phis: the body reads the entry values on every iteration";
    let mut v = vec![
        // The loop header is the function entry.
        p("loop to the entry: add rax, rcx; dec rcx; jnz entry", |a| {
            let mut top = a.create_label();
            a.set_label(&mut top)?;
            a.add(rax, rcx)?;
            a.dec(rcx)?;
            a.jnz(top)
        })
        .con(Con::Count)
        .gap(entry_loop),
        p("the same loop after a nop", |a| {
            let mut top = a.create_label();
            a.nop()?;
            a.set_label(&mut top)?;
            a.add(rax, rcx)?;
            a.dec(rcx)?;
            a.jnz(top)
        })
        .con(Con::Count),
        p("rep stosb as the first instruction", |a| a.rep().stosb())
            .con(Con::Strings)
            .gap(entry_loop),
        p("nop; rep stosb", |a| {
            a.nop()?;
            a.rep().stosb()
        })
        .con(Con::Strings),
        p("nop; rep stosq", |a| {
            a.nop()?;
            a.rep().stosq()
        })
        .con(Con::Strings),
        p("nop; rep movsb", |a| {
            a.nop()?;
            a.rep().movsb()
        })
        .con(Con::Strings),
        p("nop; rep movsq", |a| {
            a.nop()?;
            a.rep().movsq()
        })
        .con(Con::Strings),
        p("nop; repe cmpsb", |a| {
            a.nop()?;
            a.repe().cmpsb()
        })
        .con(Con::Strings),
        p("nop; repne scasb", |a| {
            a.nop()?;
            a.repne().scasb()
        })
        .con(Con::Strings),
        p("nop; repe scasd", |a| {
            a.nop()?;
            a.repe().scasd()
        })
        .con(Con::Strings),
        p("movsb; stosd; lodsq; cmpsw; scasb", |a| {
            a.movsb()?;
            a.stosd()?;
            a.lodsq()?;
            a.cmpsw()?;
            a.scasb()
        })
        .con(Con::Strings),
        p("jrcxz", |a| {
            let mut over = a.create_label();
            a.jrcxz(over)?;
            a.mov(r10d, 0x1111_1111u32)?;
            a.set_label(&mut over)?;
            a.nop()
        })
        .con(Con::Count),
        p("loop", |a| {
            let mut over = a.create_label();
            a.loop_(over)?;
            a.mov(r10d, 0x1111_1111u32)?;
            a.set_label(&mut over)?;
            a.nop()
        })
        .con(Con::Count),
        p("loopne", |a| {
            let mut over = a.create_label();
            a.loopne(over)?;
            a.mov(r10d, 0x1111_1111u32)?;
            a.set_label(&mut over)?;
            a.nop()
        })
        .con(Con::Count),
        // Division: all flags are undefined.
        p("div cl", |a| a.div(cl))
            .undefined(ALL_FLAGS)
            .con(Con::Div {
                bits: 8,
                signed: false,
            }),
        p("div ecx", |a| a.div(ecx))
            .undefined(ALL_FLAGS)
            .con(Con::Div {
                bits: 32,
                signed: false,
            }),
        p("div rcx", |a| a.div(rcx))
            .undefined(ALL_FLAGS)
            .con(Con::Div {
                bits: 64,
                signed: false,
            }),
        p("div qword [rbx+0x40]", |a| a.div(qword_ptr(rbx + 0x40)))
            .undefined(ALL_FLAGS)
            .con(Con::Div {
                bits: 64,
                signed: false,
            }),
        p("idiv cx", |a| a.idiv(cx))
            .undefined(ALL_FLAGS)
            .con(Con::Div {
                bits: 16,
                signed: true,
            }),
        p("idiv ecx", |a| a.idiv(ecx))
            .undefined(ALL_FLAGS)
            .con(Con::Div {
                bits: 32,
                signed: true,
            }),
        p("idiv rcx", |a| a.idiv(rcx))
            .undefined(ALL_FLAGS)
            .con(Con::Div {
                bits: 64,
                signed: true,
            }),
        p("idiv dword [rbx+0x40]", |a| a.idiv(dword_ptr(rbx + 0x40)))
            .undefined(ALL_FLAGS)
            .con(Con::Div {
                bits: 32,
                signed: true,
            }),
        // Bit tests with a register offset address memory around the operand.
        p("bt [rbx+0x80], rcx", |a| a.bt(qword_ptr(rbx + 0x80), rcx))
            .undefined(ALL_FLAGS & !RflagsBits::CF)
            .con(Con::BitOffset),
        p("bts [rbx+0x80], ecx", |a| a.bts(dword_ptr(rbx + 0x80), ecx))
            .undefined(ALL_FLAGS & !RflagsBits::CF)
            .con(Con::BitOffset),
        p("btr [rbx+0x80], cx", |a| a.btr(word_ptr(rbx + 0x80), cx))
            .undefined(ALL_FLAGS & !RflagsBits::CF)
            .con(Con::BitOffset),
        p("btc [rbx+0x80], rcx", |a| a.btc(qword_ptr(rbx + 0x80), rcx))
            .undefined(ALL_FLAGS & !RflagsBits::CF)
            .con(Con::BitOffset),
        p("cmpxchg8b [rbx+0x40]", |a| {
            a.cmpxchg8b(qword_ptr(rbx + 0x40))
        }),
        p("cmpxchg16b [rbx+0x40]", |a| {
            a.cmpxchg16b(xmmword_ptr(rbx + 0x40))
        }),
        p("xlatb", |a| a.xlatb()),
        // Stack.
        p(
            "push rax; push qword [rbx+0x40]; pop rcx; pop qword [rbx+0x48]",
            |a| {
                a.push(rax)?;
                a.push(qword_ptr(rbx + 0x40))?;
                a.pop(rcx)?;
                a.pop(qword_ptr(rbx + 0x48))
            },
        ),
        p("push rsp; pop qword [rsp+8]; push -5", |a| {
            a.push(rsp)?;
            a.pop(qword_ptr(rsp + 8))?;
            a.push(-5)
        }),
        // Idioms.
        p("cmp ecx, edx; setl al; movzx eax, al", |a| {
            a.cmp(ecx, edx)?;
            a.setl(al)?;
            a.movzx(eax, al)
        }),
        p("test rcx, rcx; cmovne rax, rdx", |a| {
            a.test(rcx, rcx)?;
            a.cmovne(rax, rdx)
        }),
        p("neg ecx; sbb eax, eax", |a| {
            a.neg(ecx)?;
            a.sbb(eax, eax)
        }),
        p("add rax, rcx; adc rdx, r8; adc r9, 0", |a| {
            a.add(rax, rcx)?;
            a.adc(rdx, r8)?;
            a.adc(r9, 0)
        }),
        p("mov eax, ecx; cdq; xor eax, edx; sub eax, edx", |a| {
            a.mov(eax, ecx)?;
            a.cdq()?;
            a.xor(eax, edx)?;
            a.sub(eax, edx)
        }),
        p("mov ax, 0x1234; mov ah, cl; add ah, al", |a| {
            a.mov(ax, 0x1234)?;
            a.mov(ah, cl)?;
            a.add(ah, al)
        }),
        p("lea r8, [rbx+rcx*4+0x1234]; lea edx, [ecx+eax*2]", |a| {
            a.lea(r8, qword_ptr(rbx + rcx * 4 + 0x1234))?;
            a.lea(edx, dword_ptr(ecx + eax * 2))
        }),
        p("mul rcx; imul r8", |a| {
            a.mul(rcx)?;
            a.imul(r8)
        })
        .undefined(RflagsBits::SF | RflagsBits::ZF | RflagsBits::PF),
        p("ucomiss xmm0, xmm1; jp; jne", |a| {
            let mut over = a.create_label();
            a.ucomiss(xmm0, xmm1)?;
            a.jp(over)?;
            a.jne(over)?;
            a.mov(r10d, 0x1111_1111u32)?;
            a.set_label(&mut over)?;
            a.nop()
        }),
        p("comisd xmm1, xmm2; seta al; setb cl", |a| {
            a.comisd(xmm1, xmm2)?;
            a.seta(al)?;
            a.setb(cl)
        }),
        p("vfmadd231ss; vminss; vmaxsd", |a| {
            a.vfmadd231ss(xmm0, xmm1, xmm2)?;
            a.vminss(xmm0, xmm0, xmm3)?;
            a.vmaxsd(xmm1, xmm1, xmm2)
        }),
        p("cvttss2si eax, xmm1; cvtsi2ss xmm0, eax", |a| {
            a.cvttss2si(eax, xmm1)?;
            a.cvtsi2ss(xmm0, eax)
        }),
        p("roundss (trunc); roundsd (nearest even)", |a| {
            a.roundss(xmm0, xmm1, 3)?;
            a.roundsd(xmm2, xmm3, 0)
        }),
        p("minss xmm0, xmm1; maxss xmm2, xmm3", |a| {
            a.minss(xmm0, xmm1)?;
            a.maxss(xmm2, xmm3)
        }),
        Program {
            af: true,
            ..p("AF after add al, cl", |a| a.add(al, cl))
                .gap("AF is never computed: it keeps its previous value")
        },
    ];
    v.extend([
        skip_if!("jo", jo),
        skip_if!("jno", jno),
        skip_if!("jb", jb),
        skip_if!("jae", jae),
        skip_if!("je", je),
        skip_if!("jne", jne),
        skip_if!("jbe", jbe),
        skip_if!("ja", ja),
        skip_if!("js", js),
        skip_if!("jns", jns),
        skip_if!("jp", jp),
        skip_if!("jnp", jnp),
        skip_if!("jl", jl),
        skip_if!("jge", jge),
        skip_if!("jle", jle),
        skip_if!("jg", jg),
    ]);
    v
}

fn constrain(m: &mut Machine, con: Con, r: &mut Rng, buf: u64) {
    match con {
        Con::None => {}
        Con::Count => m.gpr[1] = 1 + r.below(6),
        Con::Strings => {
            m.gpr[1] = r.below(9);
            m.gpr[6] = buf + 0x20;
            m.gpr[7] = buf + 0x80;
        }
        Con::BitOffset => {
            m.gpr[1] = r.pick(&[
                0,
                1,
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
                127,
                200,
                0x1ff,
                u64::MAX,
                0xffff_ffff_ffff_ffc0,
                0xffff_ffff_ffff_fe05,
            ]);
        }
        Con::Div { bits, signed } => {
            let mask = if bits == 64 {
                u64::MAX
            } else {
                (1 << bits) - 1
            };
            if m.gpr[1] & mask == 0 {
                m.gpr[1] |= 1;
            }
            if m.mem[0x40..0x40 + bits as usize / 8]
                .iter()
                .all(|b| *b == 0)
            {
                m.mem[0x40] = 3;
            }
            // The upper half of the dividend is the (sign) extension of the lower half, and
            // the lower half is not the most negative value: the quotient always fits.
            let mut lo = m.gpr[0] & mask;
            let top = 1u64 << (bits - 1);
            if signed && lo == top {
                lo -= 1;
            }
            let hi = if signed && lo & top != 0 { mask } else { 0 };
            if bits == 8 {
                m.gpr[0] = (m.gpr[0] & !0xffff) | hi << 8 | lo;
            } else {
                m.gpr[0] = (m.gpr[0] & !mask) | lo;
                m.gpr[2] = (m.gpr[2] & !mask) | hi;
            }
        }
    }
}

#[test]
fn programs_match_the_cpu() {
    if lifter().is_none() {
        eprintln!("skipping: no Ghidra install found");
        return;
    }
    let Some(host) = Host::detect() else {
        eprintln!("skipping: needs AVX2");
        return;
    };
    let mut n = Native::new(host).expect("executable memory");
    let vectors = [1, 2, 3];
    let iters = iterations().max(40);
    let mut report = Vec::new();
    for (pi, prog) in programs().iter().enumerate() {
        let mut a = CodeAssembler::new(64).unwrap();
        (prog.build)(&mut a).unwrap_or_else(|e| panic!("{}: {e}", prog.name));
        // Assembled where the trampoline will run it and where it is lifted: the code is
        // position independent, so the bytes are the same.
        let code = a.assemble(BASE).unwrap();
        let f = match lift(&code, &vectors) {
            Lifted::Ready(f) => f,
            Lifted::Flagged => {
                report.push(format!("{}: not modeled by the IR", prog.name));
                continue;
            }
            Lifted::Broken(e) => {
                report.push(format!("{}: {e}", prog.name));
                continue;
            }
        };
        let mut first = interp::typecheck(&f).first().cloned();
        if first.is_none() {
            match Prog::compile(&f) {
                Err(e) => first = Some(format!("interpreter: {e}")),
                Ok(compiled) => {
                    let check = Check {
                        prog: &compiled,
                        vectors: &vectors,
                        skip_flags: prog.undefined | if prog.af { 0 } else { AF },
                        extra_mem: &[],
                    };
                    n.set_code(&code);
                    for i in 0..iters {
                        let seed = 7_000_000 + pi as u64;
                        let mut m = input(seed, i, host);
                        constrain(&mut m, prog.con, &mut Rng::new(seed * 31 + i), n.buf());
                        let cpu = n.run(&m);
                        match differences(&check, &m, &cpu, &n) {
                            Ok(d) if d.is_empty() => {}
                            Ok(d) => {
                                first = Some(format!("input {i}: {}", d.join("; ")));
                                break;
                            }
                            // A program that never returns in the IR differs from the CPU.
                            Err(e) => {
                                first = Some(e);
                                break;
                            }
                        }
                    }
                }
            }
        }
        match (&first, prog.gap) {
            (Some(d), None) => report.push(format!("DIFFERS  {}: {d}", prog.name)),
            (None, Some(why)) => report.push(format!(
                "FIXED  {} now matches the CPU: remove its `gap` ({why})",
                prog.name
            )),
            _ => {}
        }
    }
    assert!(
        report.is_empty(),
        "{} problems:\n{}",
        report.len(),
        report.join("\n")
    );
}

/// With an address-size prefix the effective address is 32 bits, zero-extended.
const ADDR32_GAP: Option<&str> =
    Some("a 32-bit effective address is sign-extended; the CPU zero-extends it");

#[test]
fn addr32_memory_operand_is_zero_extended() {
    if lifter().is_none() {
        eprintln!("skipping: no Ghidra install found");
        return;
    }
    let Some(host) = Host::detect() else {
        eprintln!("skipping: needs AVX2");
        return;
    };
    // mov eax, [ecx] with ECX = 0x9000_0000: the load is at 0x0000_0000_9000_0000. Only the IR
    // runs (the address is not mapped in this process); the expected value is the architecture's.
    let code = [0x67, 0x8b, 0x01];
    let Lifted::Ready(f) = lift(&code, &[]) else {
        panic!("mov eax, [ecx] is not modeled");
    };
    let prog = Prog::compile(&f).unwrap();
    let mut m = input(1, 0, host);
    m.gpr[1] = 0x1234_5678_9000_0000;
    let (buf, stk) = (0x7000_0000_0000u64, 0x7000_0010_0000u64);
    m.gpr[3] = buf;
    m.gpr[4] = stk;
    let mut mem = interp::memory_of(&m, buf, stk);
    for (i, b) in 0xcafe_f00du32.to_le_bytes().iter().enumerate() {
        mem.set(0x9000_0000 + i as u64, *b);
    }
    let exit = prog.run(&m, mem, false).unwrap();
    let loaded: Vec<u8> = (0..8)
        .map(|i| exit.mem.get(buf + OBS_GPR as u64 + i).unwrap())
        .collect();
    let right = u64::from_le_bytes(loaded.try_into().unwrap()) == 0xcafe_f00d;
    match (right, ADDR32_GAP) {
        (false, None) => panic!(
            "mov eax, [ecx] loads from {:x?}, not 0x90000000",
            exit.unmapped.first()
        ),
        (true, Some(why)) => panic!("FIXED: clear ADDR32_GAP ({why})"),
        _ => {}
    }
}

#[test]
fn binary16_conversions_round_as_ieee() {
    use interp::{Mode, f16_to_f32, f32_to_f16};
    // 1.0, the largest finite half, and the first value that overflows.
    assert_eq!(f32_to_f16(1.0f32.to_bits(), Mode::Rne), Some(0x3c00));
    assert_eq!(f32_to_f16(65504.0f32.to_bits(), Mode::Rne), Some(0x7bff));
    assert_eq!(f32_to_f16(65520.0f32.to_bits(), Mode::Rne), Some(0x7c00));
    assert_eq!(f32_to_f16(65520.0f32.to_bits(), Mode::Rtz), Some(0x7bff));
    assert_eq!(f32_to_f16((-65520.0f32).to_bits(), Mode::Rtp), Some(0xfbff));
    // Half of the smallest subnormal: a tie to even (zero), up toward +inf.
    assert_eq!(f32_to_f16(2f32.powi(-25).to_bits(), Mode::Rne), Some(0));
    assert_eq!(f32_to_f16(2f32.powi(-25).to_bits(), Mode::Rtp), Some(1));
    assert_eq!(
        f32_to_f16((-2f32.powi(-25)).to_bits(), Mode::Rtn),
        Some(0x8001)
    );
    assert_eq!(f32_to_f16(f32::NAN.to_bits(), Mode::Rne), None);
    // Every half converts to single and back unchanged.
    for h in 0..=u16::MAX {
        if let Some(x) = f16_to_f32(h) {
            for mode in [Mode::Rne, Mode::Rtn, Mode::Rtp, Mode::Rtz] {
                assert_eq!(f32_to_f16(x, mode), Some(h), "half {h:#06x}");
            }
        }
    }
}
