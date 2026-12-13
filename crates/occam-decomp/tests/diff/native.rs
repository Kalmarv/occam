//! Runs one instruction (or a short position-independent sequence) on the CPU with every
//! register chosen by the caller.
//!
//! The trampoline is assembled at run time with iced-x86, so the same code runs on Windows and
//! on Unix: it takes no arguments (the state block's address is baked in) and follows the
//! System V rules for what it preserves, which is how it is declared (`extern "sysv64"`).
//! It loads ZMM0-15 (YMM0-15 without AVX-512), the six status flags and all sixteen
//! general-purpose registers from the state block, falls into the instruction, and stores
//! everything back. RBX points at a data buffer and RSP at a private stack, so memory operands
//! of the form `[rbx + d]` and stack instructions stay inside memory the test owns.

use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::ffi::c_void;

use iced_x86::{Code, Encoder, Instruction, MemoryOperand, Register};

use super::{MEM_LEN, Machine, STK_ABOVE, STK_BELOW};

#[cfg(unix)]
unsafe extern "C" {
    fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, off: i64)
    -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> i32;
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn VirtualAlloc(addr: *mut c_void, size: usize, kind: u32, protect: u32) -> *mut c_void;
    fn VirtualFree(addr: *mut c_void, size: usize, kind: u32) -> i32;
}

/// Readable, writable and executable memory.
struct ExecMem {
    ptr: *mut u8,
    len: usize,
}

impl ExecMem {
    fn new(len: usize) -> Option<ExecMem> {
        #[cfg(unix)]
        let ptr = unsafe {
            const PROT_RWX: i32 = 1 | 2 | 4;
            const MAP_PRIVATE: i32 = 2;
            #[cfg(any(target_os = "linux", target_os = "android"))]
            const MAP_ANON: i32 = 0x20;
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            const MAP_ANON: i32 = 0x1000;
            let p = mmap(
                std::ptr::null_mut(),
                len,
                PROT_RWX,
                MAP_PRIVATE | MAP_ANON,
                -1,
                0,
            );
            if p as isize == -1 {
                std::ptr::null_mut()
            } else {
                p
            }
        };
        #[cfg(windows)]
        let ptr = unsafe {
            const MEM_COMMIT_RESERVE: u32 = 0x3000;
            const PAGE_EXECUTE_READWRITE: u32 = 0x40;
            VirtualAlloc(
                std::ptr::null_mut(),
                len,
                MEM_COMMIT_RESERVE,
                PAGE_EXECUTE_READWRITE,
            )
        };
        (!ptr.is_null()).then_some(ExecMem {
            ptr: ptr as *mut u8,
            len,
        })
    }
}

impl Drop for ExecMem {
    fn drop(&mut self) {
        unsafe {
            #[cfg(unix)]
            munmap(self.ptr as *mut c_void, self.len);
            #[cfg(windows)]
            VirtualFree(self.ptr as *mut c_void, 0, 0x8000);
        }
    }
}

// Offsets in the state block.
const GPR: i64 = 0;
/// Byte 0: OF (0 or 1). Byte 1: the `lahf` image (SF, ZF, AF, PF, CF).
const FLAGS: i64 = 0x80;
const SAVED_RSP: i64 = 0x88;
const SAVED_RAX: i64 = 0x90;
const ZMM: i64 = 0xc0;
const STATE_LEN: usize = 0xc0 + 16 * 64;

const DATA_LEN: usize = 0x20000;
const CODE_LEN: usize = 0x1000;

const GPRS: [Register; 16] = [
    Register::RAX,
    Register::RCX,
    Register::RDX,
    Register::RBX,
    Register::RSP,
    Register::RBP,
    Register::RSI,
    Register::RDI,
    Register::R8,
    Register::R9,
    Register::R10,
    Register::R11,
    Register::R12,
    Register::R13,
    Register::R14,
    Register::R15,
];

fn encode(out: &mut Vec<u8>, ins: Instruction) {
    let mut e = Encoder::new(64);
    e.encode(&ins, 0).expect("trampoline instruction encodes");
    out.extend(e.take_buffer());
}

fn at(base: Register, off: i64) -> MemoryOperand {
    MemoryOperand::with_base_displ(base, off)
}

/// What the CPU this test runs on can do.
#[derive(Clone, Copy)]
pub struct Host {
    pub avx512: bool,
}

impl Host {
    /// `None` without AVX2 (the trampoline loads and stores YMM registers).
    pub fn detect() -> Option<Host> {
        if !std::arch::is_x86_feature_detected!("avx2") {
            return None;
        }
        // `OCCAM_DIFF_NO_AVX512` runs the 256-bit path on a CPU that has AVX-512.
        Some(Host {
            avx512: std::arch::is_x86_feature_detected!("avx512f")
                && std::env::var_os("OCCAM_DIFF_NO_AVX512").is_none(),
        })
    }

    /// Bits of each vector register the trampoline loads and stores.
    pub fn vector_bits(&self) -> u32 {
        if self.avx512 { 512 } else { 256 }
    }
}

pub struct Native {
    pub host: Host,
    code: ExecMem,
    state: *mut u8,
    data: *mut u8,
    prefix: Vec<u8>,
    suffix: Vec<u8>,
}

impl Native {
    pub fn new(host: Host) -> Option<Native> {
        let code = ExecMem::new(CODE_LEN)?;
        let state = unsafe { alloc_zeroed(Layout::from_size_align(STATE_LEN, 64).unwrap()) };
        let data = unsafe { alloc_zeroed(Layout::from_size_align(DATA_LEN, 4096).unwrap()) };
        let st = state as u64;
        let w = |r, off| Instruction::with2(Code::Mov_rm64_r64, at(Register::RDI, off), r).unwrap();
        let r = |r, off| Instruction::with2(Code::Mov_r64_rm64, r, at(Register::RDI, off)).unwrap();
        let vec = |i: usize, load: bool| {
            let m = at(Register::RDI, ZMM + 64 * i as i64);
            match (host.avx512, load) {
                (true, true) => Instruction::with2(
                    Code::EVEX_Vmovdqu64_zmm_k1z_zmmm512,
                    Register::ZMM0 + i as u32,
                    m,
                ),
                (true, false) => Instruction::with2(
                    Code::EVEX_Vmovdqu64_zmmm512_k1z_zmm,
                    m,
                    Register::ZMM0 + i as u32,
                ),
                (false, true) => {
                    Instruction::with2(Code::VEX_Vmovdqu_ymm_ymmm256, Register::YMM0 + i as u32, m)
                }
                (false, false) => {
                    Instruction::with2(Code::VEX_Vmovdqu_ymmm256_ymm, m, Register::YMM0 + i as u32)
                }
            }
            .unwrap()
        };
        let saved = [
            Register::RBX,
            Register::RBP,
            Register::R12,
            Register::R13,
            Register::R14,
            Register::R15,
        ];

        // Before the instruction: save what the caller expects back, then load the state. `mov`
        // leaves the flags alone, so they are set first and RDI (the state pointer) goes last.
        let mut p = Vec::new();
        for s in saved {
            encode(&mut p, Instruction::with1(Code::Push_r64, s).unwrap());
        }
        encode(
            &mut p,
            Instruction::with2(Code::Mov_r64_imm64, Register::RDI, st).unwrap(),
        );
        encode(&mut p, w(Register::RSP, SAVED_RSP));
        for i in 0..16 {
            encode(&mut p, vec(i, true));
        }
        encode(
            &mut p,
            Instruction::with2(Code::Mov_r16_rm16, Register::AX, at(Register::RDI, FLAGS)).unwrap(),
        );
        // AL is 0 or 1: adding 0x7f sets OF exactly when it is 1; `sahf` loads the rest.
        encode(
            &mut p,
            Instruction::with2(Code::Add_AL_imm8, Register::AL, 0x7f).unwrap(),
        );
        encode(&mut p, Instruction::with(Code::Sahf));
        for (i, g) in GPRS.iter().enumerate() {
            if *g != Register::RDI {
                encode(&mut p, r(*g, GPR + 8 * i as i64));
            }
        }
        encode(&mut p, r(Register::RDI, GPR + 8 * 7));

        // After it: no register is free, so RAX goes to an absolute address first.
        let mut s = Vec::new();
        encode(
            &mut s,
            Instruction::with2(
                Code::Mov_moffs64_RAX,
                MemoryOperand::with_displ(st + SAVED_RAX as u64, 8),
                Register::RAX,
            )
            .unwrap(),
        );
        encode(
            &mut s,
            Instruction::with2(Code::Mov_r64_imm64, Register::RAX, st).unwrap(),
        );
        for (i, g) in GPRS.iter().enumerate().skip(1) {
            encode(
                &mut s,
                Instruction::with2(
                    Code::Mov_rm64_r64,
                    at(Register::RAX, GPR + 8 * i as i64),
                    *g,
                )
                .unwrap(),
            );
        }
        encode(
            &mut s,
            Instruction::with2(
                Code::Mov_r64_rm64,
                Register::RCX,
                at(Register::RAX, SAVED_RAX),
            )
            .unwrap(),
        );
        encode(
            &mut s,
            Instruction::with2(Code::Mov_rm64_r64, at(Register::RAX, GPR), Register::RCX).unwrap(),
        );
        encode(
            &mut s,
            Instruction::with2(Code::Mov_r64_rm64, Register::RDI, Register::RAX).unwrap(),
        );
        // Still the instruction's flags: nothing since it changed them.
        encode(&mut s, Instruction::with(Code::Lahf));
        encode(
            &mut s,
            Instruction::with1(Code::Seto_rm8, Register::AL).unwrap(),
        );
        encode(
            &mut s,
            Instruction::with2(Code::Mov_rm16_r16, at(Register::RDI, FLAGS), Register::AX).unwrap(),
        );
        for i in 0..16 {
            encode(&mut s, vec(i, false));
        }
        encode(&mut s, r(Register::RSP, SAVED_RSP));
        encode(&mut s, Instruction::with(Code::Cld));
        encode(&mut s, Instruction::with(Code::VEX_Vzeroupper));
        for g in saved.iter().rev() {
            encode(&mut s, Instruction::with1(Code::Pop_r64, *g).unwrap());
        }
        encode(&mut s, Instruction::with(Code::Retnq));

        Some(Native {
            host,
            code,
            state,
            data,
            prefix: p,
            suffix: s,
        })
    }

    /// Address RBX holds: the start of the compared buffer.
    pub fn buf(&self) -> u64 {
        self.data as u64 + 0x10000
    }

    /// Address RSP holds.
    pub fn stack(&self) -> u64 {
        self.data as u64 + 0x8000
    }

    /// Install the code to run between loading and storing the state.
    pub fn set_code(&mut self, insn: &[u8]) {
        let total = self.prefix.len() + insn.len() + self.suffix.len();
        assert!(total <= self.code.len, "code too long");
        unsafe {
            let mut p = self.code.ptr;
            for part in [&self.prefix[..], insn, &self.suffix[..]] {
                std::ptr::copy_nonoverlapping(part.as_ptr(), p, part.len());
                p = p.add(part.len());
            }
        }
    }

    /// Run the installed code from `m` and return the state it leaves.
    pub fn run(&mut self, m: &Machine) -> Machine {
        let mut out = m.clone();
        let vb = self.host.vector_bits() as usize / 8;
        unsafe {
            let st = self.state;
            let mut gpr = m.gpr;
            gpr[3] = self.buf();
            gpr[4] = self.stack();
            std::ptr::copy_nonoverlapping(gpr.as_ptr() as *const u8, st.add(GPR as usize), 128);
            // FLAGS order: CF PF AF ZF SF OF.
            let f = &m.flags;
            let ah = f[4] << 7 | f[3] << 6 | f[2] << 4 | f[1] << 2 | 2 | f[0];
            *st.add(FLAGS as usize) = f[5];
            *st.add(FLAGS as usize + 1) = ah;
            for (i, z) in m.zmm.iter().enumerate() {
                std::ptr::copy_nonoverlapping(z.as_ptr(), st.add(ZMM as usize + 64 * i), 64);
            }
            let buf = self.buf() as *mut u8;
            let stk = (self.stack() as *mut u8).sub(STK_BELOW);
            std::ptr::copy_nonoverlapping(m.mem.as_ptr(), buf, MEM_LEN);
            std::ptr::copy_nonoverlapping(m.stk.as_ptr(), stk, STK_BELOW + STK_ABOVE);

            let entry: unsafe extern "sysv64" fn() = std::mem::transmute(self.code.ptr);
            entry();

            std::ptr::copy_nonoverlapping(
                st.add(GPR as usize),
                out.gpr.as_mut_ptr() as *mut u8,
                128,
            );
            let (of, ah) = (*st.add(FLAGS as usize), *st.add(FLAGS as usize + 1));
            out.flags = [
                ah & 1,
                (ah >> 2) & 1,
                (ah >> 4) & 1,
                (ah >> 6) & 1,
                (ah >> 7) & 1,
                of & 1,
            ];
            for (i, z) in out.zmm.iter_mut().enumerate() {
                *z = [0; 64];
                std::ptr::copy_nonoverlapping(st.add(ZMM as usize + 64 * i), z.as_mut_ptr(), vb);
            }
            std::ptr::copy_nonoverlapping(buf, out.mem.as_mut_ptr(), MEM_LEN);
            std::ptr::copy_nonoverlapping(stk, out.stk.as_mut_ptr(), STK_BELOW + STK_ABOVE);
        }
        out
    }
}

impl Drop for Native {
    fn drop(&mut self) {
        unsafe {
            dealloc(self.state, Layout::from_size_align(STATE_LEN, 64).unwrap());
            dealloc(self.data, Layout::from_size_align(DATA_LEN, 4096).unwrap());
        }
    }
}
