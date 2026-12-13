//! Every legacy and VEX instruction form iced-x86 knows that can run in the trampoline: user
//! mode, no control flow, and memory operands only at `[rbx + 0x40]` (or on the stack).
//!
//! Each form is encoded with several operand choices: three register assignments (the third
//! uses one register for every operand, which catches a lifter reading a source after it wrote
//! the destination), a memory operand where the form takes one, and a spread of immediates.

use std::collections::HashSet;

use iced_x86::{
    Code, CpuidFeature, Decoder, DecoderOptions, Encoder, EncodingKind, FlowControl, Formatter,
    Instruction, InstructionInfoFactory, IntelFormatter, Mnemonic, OpCodeOperandKind as K, OpKind,
    Register,
};

/// One encoded instruction.
pub struct Form {
    pub code: Code,
    pub bytes: Vec<u8>,
    pub text: String,
    /// Flags the instruction leaves undefined (iced `RflagsBits`).
    pub undefined_flags: u32,
    /// Vector registers 1-15 it reads or writes (register 0 is in every exit state).
    pub vectors: Vec<u8>,
    /// CPUID features it needs.
    pub features: Vec<CpuidFeature>,
    /// The destination is undefined when the source is zero (`bsf`, `bsr`).
    pub nonzero_sources: bool,
}

const IMM8: [u8; 12] = [
    0x00, 0x01, 0x03, 0x05, 0x08, 0x1b, 0x1f, 0x20, 0x4e, 0x93, 0xe4, 0xff,
];

/// The general-purpose register for an operand slot, in the given width (bytes).
fn gpr(pool: usize, slot: usize, size: u32) -> Register {
    const POOLS: [[u32; 4]; 3] = [
        // rdx, rcx, r8, rbp / r9, r14, rax, rsi / rdx everywhere
        [2, 1, 8, 5],
        [9, 14, 0, 6],
        [2, 2, 2, 2],
    ];
    let n = POOLS[pool][slot.min(3)];
    match size {
        8 => Register::RAX + n,
        4 => Register::EAX + n,
        2 => Register::AX + n,
        _ => match n {
            0 => Register::AL,
            1 => Register::CL,
            2 => Register::DL,
            5 => Register::BPL,
            6 => Register::SIL,
            _ => Register::R8L + (n - 8),
        },
    }
}

fn vector(pool: usize, slot: usize, base: Register) -> Register {
    const POOLS: [[u32; 5]; 3] = [[0, 1, 2, 3, 4], [9, 0, 12, 5, 1], [0, 0, 0, 0, 0]];
    base + POOLS[pool][slot.min(4)]
}

/// Features an instruction may need. Everything else (x87, MMX, AVX-512, system, vendor
/// extensions) is left out.
fn wanted(f: CpuidFeature) -> bool {
    use CpuidFeature::*;
    matches!(
        f,
        INTEL8086
            | INTEL186
            | INTEL286
            | INTEL386
            | INTEL486
            | X64
            | CMOV
            | CX8
            | CMPXCHG16B
            | MOVBE
            | POPCNT
            | LZCNT
            | BMI1
            | BMI2
            | ADX
            | SSE
            | SSE2
            | SSE3
            | SSSE3
            | SSE4_1
            | SSE4_2
            | AVX
            | AVX2
            | FMA
            | F16C
            | AES
            | PCLMULQDQ
            | SHA
            | VAES
            | VPCLMULQDQ
            | GFNI
            | AVX_VNNI
            | MULTIBYTENOP
            | PAUSE
    )
}

/// Whether this CPU has the feature.
pub fn host_has(f: CpuidFeature) -> bool {
    use CpuidFeature::*;
    use std::arch::is_x86_feature_detected as has;
    match f {
        CMPXCHG16B => has!("cmpxchg16b"),
        MOVBE => has!("movbe"),
        POPCNT => has!("popcnt"),
        LZCNT => has!("lzcnt"),
        BMI1 => has!("bmi1"),
        BMI2 => has!("bmi2"),
        ADX => has!("adx"),
        SSE3 => has!("sse3"),
        SSSE3 => has!("ssse3"),
        SSE4_1 => has!("sse4.1"),
        SSE4_2 => has!("sse4.2"),
        AVX => has!("avx"),
        AVX2 => has!("avx2"),
        FMA => has!("fma"),
        F16C => has!("f16c"),
        AES => has!("aes"),
        PCLMULQDQ => has!("pclmulqdq"),
        SHA => has!("sha"),
        VAES => has!("vaes"),
        VPCLMULQDQ => has!("vpclmulqdq"),
        GFNI => has!("gfni"),
        AVX_VNNI => has!("avxvnni"),
        // Part of every x86-64 CPU.
        _ => true,
    }
}

/// Instructions that cannot run in the trampoline or whose result is not a function of the
/// state it controls.
fn excluded(m: Mnemonic) -> bool {
    use Mnemonic::*;
    matches!(
        m,
        // Privileged, system and I/O.
        In | Out | Insb | Insw | Insd | Outsb | Outsw | Outsd | Hlt | Cli | Sti | Syscall
            | Sysret | Sysenter | Sysexit | Sgdt | Sidt | Sldt | Str | Smsw | Lar | Lsl | Verr
            | Verw | Lgdt | Lidt | Lldt | Ltr | Lmsw | Invlpg | Swapgs | Rdmsr | Wrmsr | Clts
            | Invd | Wbinvd | Lfs | Lgs | Lss | Rsm | Monitor | Mwait | Clac | Stac
            // Traps.
            | Int | Int1 | Int3 | Into | Ud0 | Ud1 | Ud2 | Iret | Iretd | Iretq | Bound
            // Results depend on the machine or the moment.
            | Cpuid | Rdtsc | Rdtscp | Rdpmc | Xgetbv | Xsetbv | Rdrand | Rdseed | Stmxcsr
            | Vstmxcsr
            // Change state the trampoline relies on, or whole register files.
            | Popf | Popfq | Pushf | Pushfq | Std | Ldmxcsr | Vldmxcsr | Fxsave | Fxrstor
            | Fxsave64 | Fxrstor64 | Xsave | Xrstor | Xsaveopt | Xsave64 | Xrstor64 | Xsaveopt64
            | Emms | Wait
            // Need constrained inputs (covered as programs in `cpu_diff.rs`).
            | Div | Idiv | Enter | Leave | Xlatb | Cmpxchg8b | Cmpxchg16b
            // Store through RDI.
            | Maskmovdqu | Vmaskmovdqu | Maskmovq
            // No architectural result.
            | Reservednop
    )
}

struct Operand {
    kind: OpKind,
    reg: Register,
    /// Immediate width in bits.
    imm: Option<u32>,
}

/// The operand for an operand kind, and whether the kind also takes memory.
fn plan(k: K, pool: usize, slot: usize, mem: bool) -> Option<(Operand, bool)> {
    let r = |reg: Register| Operand {
        kind: OpKind::Register,
        reg,
        imm: None,
    };
    let m = || Operand {
        kind: OpKind::Memory,
        reg: Register::None,
        imm: None,
    };
    let i = |kind: OpKind, bits: u32| Operand {
        kind,
        reg: Register::None,
        imm: Some(bits),
    };
    let rm = |reg: Register| (if mem { m() } else { r(reg) }, true);
    Some(match k {
        K::mem => (m(), false),
        K::r8_or_mem => rm(gpr(pool, slot, 1)),
        K::r16_or_mem => rm(gpr(pool, slot, 2)),
        K::r32_or_mem => rm(gpr(pool, slot, 4)),
        K::r64_or_mem => rm(gpr(pool, slot, 8)),
        K::xmm_or_mem => rm(vector(pool, slot, Register::XMM0)),
        K::ymm_or_mem => rm(vector(pool, slot, Register::YMM0)),
        K::r8_reg | K::r8_opcode => (r(gpr(pool, slot, 1)), false),
        K::r16_reg | K::r16_reg_mem | K::r16_rm | K::r16_opcode => (r(gpr(pool, slot, 2)), false),
        K::r32_reg | K::r32_reg_mem | K::r32_rm | K::r32_opcode | K::r32_vvvv => {
            (r(gpr(pool, slot, 4)), false)
        }
        K::r64_reg | K::r64_reg_mem | K::r64_rm | K::r64_opcode | K::r64_vvvv => {
            (r(gpr(pool, slot, 8)), false)
        }
        K::xmm_reg | K::xmm_rm | K::xmm_vvvv | K::xmm_is4 | K::xmm_is5 => {
            (r(vector(pool, slot, Register::XMM0)), false)
        }
        K::ymm_reg | K::ymm_rm | K::ymm_vvvv | K::ymm_is4 | K::ymm_is5 => {
            (r(vector(pool, slot, Register::YMM0)), false)
        }
        K::al => (r(Register::AL), false),
        K::cl => (r(Register::CL), false),
        K::ax => (r(Register::AX), false),
        K::dx => (r(Register::DX), false),
        K::eax => (r(Register::EAX), false),
        K::rax => (r(Register::RAX), false),
        K::imm8 | K::imm8_const_1 => (i(OpKind::Immediate8, 8), false),
        K::imm8sex16 => (i(OpKind::Immediate8to16, 8), false),
        K::imm8sex32 => (i(OpKind::Immediate8to32, 8), false),
        K::imm8sex64 => (i(OpKind::Immediate8to64, 8), false),
        K::imm16 => (i(OpKind::Immediate16, 16), false),
        K::imm32 => (i(OpKind::Immediate32, 32), false),
        K::imm32sex64 => (i(OpKind::Immediate32to64, 32), false),
        K::imm64 => (i(OpKind::Immediate64, 64), false),
        _ => return None,
    })
}

/// Results the architecture leaves undefined, so the CPU's answer is not a specification.
fn undefined_result(d: &Instruction) -> bool {
    use Mnemonic::*;
    match d.mnemonic() {
        // `bswap r16`.
        Bswap => d.op0_register().size() == 2,
        // 16-bit double shifts by more than 16 (any CL count may be).
        Shld | Shrd => {
            let wide = d.op1_register().size() == 2;
            wide && (d.op2_kind() == OpKind::Register || d.immediate8() & 31 > 16)
        }
        _ => false,
    }
}

/// All forms, in iced's `Code` order.
pub fn all() -> Vec<Form> {
    let mut out = Vec::new();
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut fmt = IntelFormatter::new();
    fmt.options_mut().set_hex_prefix("0x");
    fmt.options_mut().set_hex_suffix("");
    fmt.options_mut().set_space_after_operand_separator(true);
    let mut factory = InstructionInfoFactory::new();
    for code in Code::values() {
        let info = code.op_code();
        if !info.is_instruction()
            || !info.mode64()
            || !matches!(info.encoding(), EncodingKind::Legacy | EncodingKind::VEX)
            || !code.cpuid_features().iter().all(|f| wanted(*f))
            || excluded(code.mnemonic())
        {
            continue;
        }
        let kinds: Vec<K> = (0..info.op_count()).map(|i| info.op_kind(i)).collect();
        let takes_mem = kinds
            .iter()
            .any(|k| plan(*k, 0, 0, false).is_some_and(|p| p.1));
        let mut variants = vec![(0, false), (1, false), (2, false)];
        if takes_mem {
            variants.extend([(0, true), (1, true)]);
        }
        'variant: for (pool, mem) in variants {
            let mut operands = Vec::new();
            for (slot, k) in kinds.iter().enumerate() {
                match plan(*k, pool, slot, mem) {
                    Some((o, _)) => operands.push(o),
                    None => break 'variant,
                }
            }
            let by_one = kinds.contains(&K::imm8_const_1);
            let imms: Vec<u64> = match operands.iter().find_map(|o| o.imm) {
                None => vec![0],
                Some(_) if by_one => vec![1],
                Some(8) => IMM8.iter().map(|x| *x as u64).collect(),
                Some(16) => vec![0, 1, 0x7fff, 0x8000, 0xffff, 0x1234],
                Some(32) => vec![0, 1, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff, 0x1234_5678],
                Some(_) => vec![
                    0,
                    1,
                    0x7fff_ffff_ffff_ffff,
                    0x8000_0000_0000_0000,
                    u64::MAX,
                    0x1234_5678_9abc_def0,
                ],
            };
            for imm in imms {
                let mut ins = Instruction::default();
                ins.set_code(code);
                for (i, o) in operands.iter().enumerate() {
                    let i = i as u32;
                    ins.set_op_kind(i, o.kind);
                    match o.kind {
                        OpKind::Register => ins.set_op_register(i, o.reg),
                        OpKind::Memory => {
                            ins.set_memory_base(Register::RBX);
                            ins.set_memory_displ_size(1);
                            ins.set_memory_displacement64(0x40);
                        }
                        OpKind::Immediate8 => ins.set_immediate8(imm as u8),
                        OpKind::Immediate8to16 => ins.set_immediate8to16(imm as u8 as i8 as i16),
                        OpKind::Immediate8to32 => ins.set_immediate8to32(imm as u8 as i8 as i32),
                        OpKind::Immediate8to64 => ins.set_immediate8to64(imm as u8 as i8 as i64),
                        OpKind::Immediate16 => ins.set_immediate16(imm as u16),
                        OpKind::Immediate32 => ins.set_immediate32(imm as u32),
                        OpKind::Immediate32to64 => {
                            ins.set_immediate32to64(imm as u32 as i32 as i64)
                        }
                        OpKind::Immediate64 => ins.set_immediate64(imm),
                        _ => {}
                    }
                }
                let mut enc = Encoder::new(64);
                if enc.encode(&ins, crate::common::BASE).is_err() {
                    continue;
                }
                let bytes = enc.take_buffer();
                if !seen.insert(bytes.clone()) {
                    continue;
                }
                let d = Decoder::with_ip(64, &bytes, crate::common::BASE, DecoderOptions::NONE)
                    .decode();
                if d.is_invalid()
                    || d.len() != bytes.len()
                    || d.flow_control() != FlowControl::Next
                    || d.is_privileged()
                    || undefined_result(&d)
                {
                    continue;
                }
                // `bt* [mem], reg` addresses memory outside the operand.
                if matches!(
                    d.mnemonic(),
                    Mnemonic::Bt | Mnemonic::Bts | Mnemonic::Btr | Mnemonic::Btc
                ) && d.op0_kind() == OpKind::Memory
                    && d.op1_kind() == OpKind::Register
                {
                    continue;
                }
                let used = factory.info(&d);
                // Every memory access is at [rbx + d] or on the stack.
                if used.used_memory().iter().any(|m| {
                    m.index() != Register::None
                        || !matches!(m.base(), Register::RBX | Register::RSP)
                }) {
                    continue;
                }
                let mut vectors: Vec<u8> = used
                    .used_registers()
                    .iter()
                    .filter_map(|u| {
                        let r = u.register();
                        (r.is_xmm() || r.is_ymm() || r.is_zmm()).then(|| r.number() as u8)
                    })
                    .filter(|n| (1..16).contains(n))
                    .collect();
                vectors.sort();
                vectors.dedup();
                let mut text = String::new();
                fmt.format(&d, &mut text);
                out.push(Form {
                    code,
                    bytes,
                    text,
                    undefined_flags: d.rflags_undefined(),
                    vectors,
                    features: code.cpuid_features().to_vec(),
                    nonzero_sources: matches!(d.mnemonic(), Mnemonic::Bsf | Mnemonic::Bsr),
                });
            }
        }
    }
    out
}
