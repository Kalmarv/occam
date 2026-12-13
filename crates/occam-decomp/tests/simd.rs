//! Vector userop lowering checked against the CPU: each instruction runs natively and as lifted
//! IR (through a small interpreter) on the same random inputs, and every register, flag-free
//! result and touched memory byte must match. Needs AVX2, F16C, AES and a Ghidra install.

use std::arch::global_asm;
use std::collections::HashMap;

use occam_decomp::ir::{IrFunction, IrOptions, Term, Ty, lift_function, validate};

mod common;
use common::{BASE, Raw, lifter};

/// What the stub loads and stores: zmm0-zmm5 (low halves in `ymm`, high halves in `zhi`), rax,
/// rdx, and memory at `[r8 + 224]` (r8 is the state pointer).
#[repr(C, align(32))]
#[derive(Clone, Copy)]
struct State {
    ymm: [[u8; 32]; 6],
    rax: u64,
    rdx: u64,
    pad: [u64; 2],
    mem: [u8; 64],
    zhi: [[u8; 32]; 6],
}

const MEM_OFF: u64 = 224;
/// R8 in the IR run.
const R8: u64 = 0x10000;

macro_rules! cases {
    ($($name:ident: $asm:literal, $nan:literal;)*) => {
        global_asm!(concat!(
            ".data\n.p2align 6\n.globl occam_simd_rip\noccam_simd_rip:\n.zero 64\n",
            ".p2align 3\n.globl occam_simd_table\noccam_simd_table:\n",
            $(".quad occam_simd_", stringify!($name), ", occam_simd_", stringify!($name),
              "_insn, occam_simd_", stringify!($name), "_end\n",)*
            ".text\n",
            $(".p2align 4\noccam_simd_", stringify!($name), ":\n",
              "mov r8, rcx\n",
              "vmovdqu ymm0, ymmword ptr [rcx]\n",
              "vmovdqu ymm1, ymmword ptr [rcx + 32]\n",
              "vmovdqu ymm2, ymmword ptr [rcx + 64]\n",
              "vmovdqu ymm3, ymmword ptr [rcx + 96]\n",
              "vmovdqu ymm4, ymmword ptr [rcx + 128]\n",
              "vmovdqu ymm5, ymmword ptr [rcx + 160]\n",
              "vinserti64x4 zmm0, zmm0, ymmword ptr [rcx + 288], 1\n",
              "vinserti64x4 zmm1, zmm1, ymmword ptr [rcx + 320], 1\n",
              "vinserti64x4 zmm2, zmm2, ymmword ptr [rcx + 352], 1\n",
              "vinserti64x4 zmm3, zmm3, ymmword ptr [rcx + 384], 1\n",
              "vinserti64x4 zmm4, zmm4, ymmword ptr [rcx + 416], 1\n",
              "vinserti64x4 zmm5, zmm5, ymmword ptr [rcx + 448], 1\n",
              "mov rax, qword ptr [rcx + 192]\n",
              "mov rdx, qword ptr [rcx + 200]\n",
              "occam_simd_", stringify!($name), "_insn:\n",
              $asm, "\n",
              "occam_simd_", stringify!($name), "_end:\n",
              "vmovdqu ymmword ptr [rcx], ymm0\n",
              "vmovdqu ymmword ptr [rcx + 32], ymm1\n",
              "vmovdqu ymmword ptr [rcx + 64], ymm2\n",
              "vmovdqu ymmword ptr [rcx + 96], ymm3\n",
              "vmovdqu ymmword ptr [rcx + 128], ymm4\n",
              "vmovdqu ymmword ptr [rcx + 160], ymm5\n",
              "vextracti64x4 ymmword ptr [rcx + 288], zmm0, 1\n",
              "vextracti64x4 ymmword ptr [rcx + 320], zmm1, 1\n",
              "vextracti64x4 ymmword ptr [rcx + 352], zmm2, 1\n",
              "vextracti64x4 ymmword ptr [rcx + 384], zmm3, 1\n",
              "vextracti64x4 ymmword ptr [rcx + 416], zmm4, 1\n",
              "vextracti64x4 ymmword ptr [rcx + 448], zmm5, 1\n",
              "mov qword ptr [rcx + 192], rax\n",
              "mov qword ptr [rcx + 200], rdx\n",
              "vzeroupper\n",
              "ret\n",)*
        ));
        /// (name, instruction, float lane width whose NaNs compare equal, 0 for exact).
        const CASES: &[(&str, &str, u32)] = &[$((stringify!($name), $asm, $nan),)*];
    };
}

cases! {
    // Float arithmetic.
    subps_y: "vsubps ymm0, ymm1, ymm2", 32;
    subps_x: "vsubps xmm0, xmm1, xmmword ptr [r8 + 224]", 32;
    subpd_y: "vsubpd ymm0, ymm1, ymm2", 64;
    divps_y: "vdivps ymm0, ymm1, ymm2", 32;
    divpd_x: "vdivpd xmm0, xmm1, xmm2", 64;
    sqrtps_y: "vsqrtps ymm0, ymm1", 32;
    sqrtpd_y: "vsqrtpd ymm0, ymm1", 64;
    rsqrtps_y: "vrsqrtps ymm0, ymm1", 32;
    rcpps_x: "vrcpps xmm0, xmm1", 32;
    rsqrtss: "vrsqrtss xmm0, xmm1, xmm2", 32;
    rcpss: "vrcpss xmm0, xmm1, xmm2", 32;
    minps_y: "vminps ymm0, ymm1, ymm2", 0;
    maxpd_y: "vmaxpd ymm0, ymm1, ymm2", 0;
    minss: "vminss xmm0, xmm1, xmm2", 0;
    minss_m: "vminss xmm0, xmm1, dword ptr [r8 + 224]", 0;
    maxsd: "vmaxsd xmm0, xmm1, xmm2", 0;
    haddps_y: "vhaddps ymm0, ymm1, ymm2", 32;
    haddps_x: "vhaddps xmm0, xmm1, xmm2", 32;
    hsubps_y: "vhsubps ymm0, ymm1, ymm2", 32;
    haddpd_y: "vhaddpd ymm0, ymm1, ymm2", 64;
    hsubpd_x: "vhsubpd xmm0, xmm1, xmm2", 64;
    addsubps_y: "vaddsubps ymm0, ymm1, ymm2", 32;
    addsubpd_y: "vaddsubpd ymm0, ymm1, ymm2", 64;
    // Compares: every predicate, plus the signalling half and SSE imm8 >= 8.
    cmpps0: "vcmpps ymm0, ymm1, ymm2, 0", 0;
    cmpps1: "vcmpps ymm0, ymm1, ymm2, 1", 0;
    cmpps2: "vcmpps ymm0, ymm1, ymm2, 2", 0;
    cmpps3: "vcmpps ymm0, ymm1, ymm2, 3", 0;
    cmpps4: "vcmpps ymm0, ymm1, ymm2, 4", 0;
    cmpps5: "vcmpps ymm0, ymm1, ymm2, 5", 0;
    cmpps6: "vcmpps ymm0, ymm1, ymm2, 6", 0;
    cmpps7: "vcmpps ymm0, ymm1, ymm2, 7", 0;
    cmpps8: "vcmpps ymm0, ymm1, ymm2, 8", 0;
    cmpps9: "vcmpps ymm0, ymm1, ymm2, 9", 0;
    cmpps10: "vcmpps ymm0, ymm1, ymm2, 10", 0;
    cmpps11: "vcmpps ymm0, ymm1, ymm2, 11", 0;
    cmpps12: "vcmpps ymm0, ymm1, ymm2, 12", 0;
    cmpps13: "vcmpps ymm0, ymm1, ymm2, 13", 0;
    cmpps14: "vcmpps ymm0, ymm1, ymm2, 14", 0;
    cmpps15: "vcmpps ymm0, ymm1, ymm2, 15", 0;
    cmpps17: "vcmpps ymm0, ymm1, ymm2, 17", 0;
    cmpps30: "vcmpps ymm0, ymm1, ymm2, 30", 0;
    cmpss13: "vcmpss xmm0, xmm1, xmm2, 13", 0;
    cmpsd8: "vcmpsd xmm0, xmm1, xmm2, 8", 0;
    cmppd12: "vcmppd ymm0, ymm1, ymm2, 12", 0;
    sse_cmpss8: "cmpss xmm0, xmm1, 8", 0;
    sse_cmpps12: "cmpps xmm0, xmm1, 12", 0;
    sse_cmpsd13: "cmpsd xmm0, xmm1, 13", 0;
    sse_cmpps255: "cmpps xmm0, xmm1, 255", 0;
    // Rounding.
    roundps0: "vroundps ymm0, ymm1, 0", 32;
    roundps1: "vroundps ymm0, ymm1, 1", 32;
    roundps2: "vroundps ymm0, ymm1, 2", 32;
    roundps3: "vroundps ymm0, ymm1, 3", 32;
    roundps4: "vroundps ymm0, ymm1, 4", 32;
    roundps11: "vroundps ymm0, ymm1, 11", 32;
    roundss: "vroundss xmm0, xmm1, xmm2, 1", 32;
    roundsd: "vroundsd xmm0, xmm1, xmm2, 10", 64;
    roundpd: "vroundpd ymm0, ymm1, 4", 64;
    sse_roundps: "roundps xmm0, xmm1, 3", 32;
    // Blends.
    blendps_y: "vblendps ymm0, ymm1, ymm2, 0xa5", 0;
    blendpd_y: "vblendpd ymm0, ymm1, ymm2, 6", 0;
    pblendd_y: "vpblendd ymm0, ymm1, ymm2, 0x93", 0;
    pblendw_y: "vpblendw ymm0, ymm1, ymm2, 0x5a", 0;
    blendvps_y: "vblendvps ymm0, ymm1, ymm2, ymm3", 0;
    blendvpd_x: "vblendvpd xmm0, xmm1, xmm2, xmm3", 0;
    pblendvb_y: "vpblendvb ymm0, ymm1, ymm2, ymm3", 0;
    sse_blendvps: "blendvps xmm0, xmm2, xmm0", 0;
    // Shuffles and permutes.
    shufps_y: "vshufps ymm0, ymm1, ymm2, 0x1b", 0;
    shufps_x: "vshufps xmm0, xmm1, xmm2, 0xe4", 0;
    shufpd_y: "vshufpd ymm0, ymm1, ymm2, 11", 0;
    pshufd_y: "vpshufd ymm0, ymm1, 0x4e", 0;
    pshufhw_y: "vpshufhw ymm0, ymm1, 0x1b", 0;
    pshuflw_x: "vpshuflw xmm0, xmm1, 0xb1", 0;
    permilps_i: "vpermilps ymm0, ymm1, 0x93", 0;
    permilps_v: "vpermilps ymm0, ymm1, ymm2", 0;
    permilpd_i: "vpermilpd ymm0, ymm1, 5", 0;
    permilpd_v: "vpermilpd ymm0, ymm1, ymm2", 0;
    movshdup_y: "vmovshdup ymm0, ymm1", 0;
    movsldup_x: "vmovsldup xmm0, xmm1", 0;
    unpcklps_y: "vunpcklps ymm0, ymm1, ymm2", 0;
    unpckhps_y: "vunpckhps ymm0, ymm1, ymm2", 0;
    unpcklpd_y: "vunpcklpd ymm0, ymm1, ymm2", 0;
    unpckhpd_x: "vunpckhpd xmm0, xmm1, xmm2", 0;
    punpcklbw_y: "vpunpcklbw ymm0, ymm1, ymm2", 0;
    punpckhbw_x: "vpunpckhbw xmm0, xmm1, xmm2", 0;
    punpcklwd_x: "vpunpcklwd xmm0, xmm1, xmm2", 0;
    punpckhwd_y: "vpunpckhwd ymm0, ymm1, ymm2", 0;
    punpckldq_x: "vpunpckldq xmm0, xmm1, xmm2", 0;
    punpckhdq_y: "vpunpckhdq ymm0, ymm1, ymm2", 0;
    punpcklqdq_y: "vpunpcklqdq ymm0, ymm1, ymm2", 0;
    punpckhqdq_x: "vpunpckhqdq xmm0, xmm1, xmm2", 0;
    movlhps: "vmovlhps xmm0, xmm1, xmm2", 0;
    movhlps: "vmovhlps xmm0, xmm1, xmm2", 0;
    movlps_ld: "vmovlps xmm0, xmm1, qword ptr [r8 + 224]", 0;
    movhps_ld: "vmovhps xmm0, xmm1, qword ptr [r8 + 224]", 0;
    movlpd_ld: "vmovlpd xmm0, xmm1, qword ptr [r8 + 232]", 0;
    movhpd_ld: "vmovhpd xmm0, xmm1, qword ptr [r8 + 232]", 0;
    movlps_st: "vmovlps qword ptr [r8 + 232], xmm1", 0;
    movhps_st: "vmovhps qword ptr [r8 + 232], xmm1", 0;
    movntps: "vmovntps ymmword ptr [r8 + 224], ymm1", 0;
    insertps_r: "vinsertps xmm0, xmm1, xmm2, 0x9c", 0;
    insertps_m: "vinsertps xmm0, xmm1, dword ptr [r8 + 228], 0x5a", 0;
    extractps_r: "vextractps eax, xmm1, 2", 0;
    extractps_m: "vextractps dword ptr [r8 + 224], xmm1, 3", 0;
    pinsrb_r: "vpinsrb xmm0, xmm1, eax, 9", 0;
    pinsrb_m: "vpinsrb xmm0, xmm1, byte ptr [r8 + 225], 3", 0;
    pinsrw: "vpinsrw xmm0, xmm1, edx, 5", 0;
    pinsrd0: "vpinsrd xmm0, xmm0, eax, 0", 0;
    pinsrd2: "vpinsrd xmm0, xmm1, eax, 2", 0;
    pinsrd_m: "vpinsrd xmm0, xmm1, dword ptr [r8 + 224], 3", 0;
    pinsrq1: "vpinsrq xmm0, xmm1, rax, 1", 0;
    pinsrq0: "vpinsrq xmm0, xmm0, rdx, 0", 0;
    sse_pinsrb: "pinsrb xmm0, eax, 7", 0;
    sse_pinsrw: "pinsrw xmm0, edx, 3", 0;
    sse_pinsrd: "pinsrd xmm0, eax, 1", 0;
    sse_pinsrq: "pinsrq xmm0, rdx, 1", 0;
    sse_pinsrd_m: "pinsrd xmm0, dword ptr [r8 + 224], 2", 0;
    pextrb: "vpextrb eax, xmm1, 9", 0;
    pextrw: "vpextrw eax, xmm1, 6", 0;
    pextrd: "vpextrd eax, xmm1, 3", 0;
    pextrq: "vpextrq rax, xmm1, 1", 0;
    sse_pextrd: "pextrd eax, xmm1, 2", 0;
    pextrd_m: "vpextrd dword ptr [r8 + 224], xmm1, 1", 0;
    insertf128: "vinsertf128 ymm0, ymm1, xmm2, 1", 0;
    inserti128: "vinserti128 ymm0, ymm1, xmm2, 0", 0;
    insertf128_m: "vinsertf128 ymm0, ymm1, xmmword ptr [r8 + 224], 1", 0;
    extractf128: "vextractf128 xmm0, ymm1, 1", 0;
    extracti128_m: "vextracti128 xmmword ptr [r8 + 224], ymm1, 1", 0;
    broadcastss: "vbroadcastss ymm0, xmm1", 0;
    pbroadcastd: "vpbroadcastd xmm0, xmm1", 0;
    movd: "vmovd xmm0, eax", 0;
    movq: "vmovq xmm0, rax", 0;
    movss_rr: "vmovss xmm0, xmm1, xmm2", 0;
    sse_movss_rr: "movss xmm0, xmm1", 0;
    sse_movsd_m: "movsd xmm0, qword ptr [r8 + 224]", 0;
    movmskps: "vmovmskps eax, ymm1", 0;
    movmskpd: "vmovmskpd eax, xmm1", 0;
    maskmovps_ld: "vmaskmovps ymm0, ymm1, ymmword ptr [r8 + 224]", 0;
    maskmovps_st: "vmaskmovps ymmword ptr [r8 + 224], ymm1, ymm2", 0;
    maskmovpd_st: "vmaskmovpd xmmword ptr [r8 + 240], xmm1, xmm2", 0;
    pmaskmovq_ld: "vpmaskmovq xmm0, xmm1, xmmword ptr [r8 + 224]", 0;
    pmaskmovd_st: "vpmaskmovd ymmword ptr [r8 + 224], ymm1, ymm2", 0;
    permq: "vpermq ymm0, ymm1, 0x1b", 0;
    permpd: "vpermpd ymm0, ymm1, 0x72", 0;
    permd: "vpermd ymm0, ymm1, ymm2", 0;
    permps: "vpermps ymm0, ymm1, ymm2", 0;
    perm2f128: "vperm2f128 ymm0, ymm1, ymm2, 0x21", 0;
    perm2i128: "vperm2i128 ymm0, ymm1, ymm2, 0x83", 0;
    pshufb_y: "vpshufb ymm0, ymm1, ymm2", 0;
    sse_pshufb: "pshufb xmm0, xmm1", 0;
    palignr_y: "vpalignr ymm0, ymm1, ymm2, 5", 0;
    palignr_x: "vpalignr xmm0, xmm1, xmm2, 20", 0;
    pslldq_y: "vpslldq ymm0, ymm1, 3", 0;
    psrldq_x: "vpsrldq xmm0, xmm1, 17", 0;
    // Integer.
    pand: "vpand ymm0, ymm1, ymm2", 0;
    por: "vpor xmm0, xmm1, xmm2", 0;
    pandn: "vpandn ymm0, ymm1, ymm2", 0;
    pmulld: "vpmulld ymm0, ymm1, ymm2", 0;
    pmullw: "vpmullw xmm0, xmm1, xmm2", 0;
    pmulhuw: "vpmulhuw xmm0, xmm1, xmm2", 0;
    pmulhw: "vpmulhw ymm0, ymm1, ymm2", 0;
    pmuludq: "vpmuludq ymm0, ymm1, ymm2", 0;
    pmuldq: "vpmuldq ymm0, ymm1, ymm2", 0;
    pmaddwd: "vpmaddwd ymm0, ymm1, ymm2", 0;
    psadbw: "vpsadbw ymm0, ymm1, ymm2", 0;
    packsswb: "vpacksswb ymm0, ymm1, ymm2", 0;
    packssdw: "vpackssdw xmm0, xmm1, xmm2", 0;
    packuswb: "vpackuswb ymm0, ymm1, ymm2", 0;
    packusdw: "vpackusdw ymm0, ymm1, ymm2", 0;
    phminposuw: "vphminposuw xmm0, xmm1", 0;
    phaddw: "vphaddw ymm0, ymm1, ymm2", 0;
    phaddd: "vphaddd xmm0, xmm1, xmm2", 0;
    phsubw: "vphsubw xmm0, xmm1, xmm2", 0;
    phsubd: "vphsubd ymm0, ymm1, ymm2", 0;
    paddb: "vpaddb ymm0, ymm1, ymm2", 0;
    paddq: "vpaddq xmm0, xmm1, xmm2", 0;
    psubw: "vpsubw ymm0, ymm1, ymm2", 0;
    psubd: "vpsubd xmm0, xmm1, xmm2", 0;
    paddusb: "vpaddusb ymm0, ymm1, ymm2", 0;
    paddsw: "vpaddsw ymm0, ymm1, ymm2", 0;
    psubusw: "vpsubusw ymm0, ymm1, ymm2", 0;
    psubsb: "vpsubsb xmm0, xmm1, xmm2", 0;
    pminub: "vpminub ymm0, ymm1, ymm2", 0;
    pminsw: "vpminsw xmm0, xmm1, xmm2", 0;
    pminud: "vpminud ymm0, ymm1, ymm2", 0;
    pmaxsd: "vpmaxsd ymm0, ymm1, ymm2", 0;
    pmaxuw: "vpmaxuw xmm0, xmm1, xmm2", 0;
    pabsb: "vpabsb ymm0, ymm1", 0;
    pabsw: "vpabsw xmm0, xmm1", 0;
    pabsd: "vpabsd ymm0, ymm1", 0;
    psignb: "vpsignb ymm0, ymm1, ymm2", 0;
    psignw: "vpsignw xmm0, xmm1, xmm2", 0;
    psignd: "vpsignd xmm0, xmm1, xmm2", 0;
    pcmpeqb: "vpcmpeqb ymm0, ymm1, ymm2", 0;
    pcmpeqd: "vpcmpeqd xmm0, xmm1, xmm1", 0;
    pcmpgtw: "vpcmpgtw ymm0, ymm1, ymm2", 0;
    pcmpgtq: "vpcmpgtq ymm0, ymm1, ymm2", 0;
    psllw_i: "vpsllw ymm0, ymm1, 3", 0;
    psllw_big: "vpsllw ymm0, ymm1, 17", 0;
    pslld_c: "vpslld xmm0, xmm1, xmm2", 0;
    psrlq_c: "vpsrlq ymm0, ymm1, xmm2", 0;
    psraw_i: "vpsraw xmm0, xmm1, 20", 0;
    psrad_c: "vpsrad ymm0, ymm1, xmm2", 0;
    psrld_i: "vpsrld ymm0, ymm1, 7", 0;
    psllvd: "vpsllvd ymm0, ymm1, ymm2", 0;
    psllvq: "vpsllvq xmm0, xmm1, xmm2", 0;
    psrlvd: "vpsrlvd xmm0, xmm1, xmm2", 0;
    psrlvq: "vpsrlvq ymm0, ymm1, ymm2", 0;
    psravd: "vpsravd ymm0, ymm1, ymm2", 0;
    pmovsxbw: "vpmovsxbw ymm0, xmm1", 0;
    pmovsxbd: "vpmovsxbd ymm0, xmm1", 0;
    pmovsxbq: "vpmovsxbq ymm0, xmm1", 0;
    pmovsxwd: "vpmovsxwd xmm0, xmm1", 0;
    pmovsxwq: "vpmovsxwq ymm0, xmm1", 0;
    pmovsxdq: "vpmovsxdq ymm0, xmm1", 0;
    pmovzxbw: "vpmovzxbw xmm0, xmm1", 0;
    pmovzxbd: "vpmovzxbd ymm0, xmm1", 0;
    pmovzxbq: "vpmovzxbq ymm0, xmm1", 0;
    pmovzxwd_m: "vpmovzxwd ymm0, xmmword ptr [r8 + 224]", 0;
    pmovzxwq: "vpmovzxwq xmm0, xmm1", 0;
    pmovzxdq: "vpmovzxdq ymm0, xmm1", 0;
    // Conversions.
    cvtdq2ps: "vcvtdq2ps ymm0, ymm1", 32;
    cvtdq2pd: "vcvtdq2pd ymm0, xmm1", 64;
    cvtps2pd: "vcvtps2pd ymm0, xmm1", 64;
    cvtpd2ps_y: "vcvtpd2ps xmm0, ymm1", 32;
    cvtpd2ps_x: "vcvtpd2ps xmm0, xmm1", 32;
    cvtps2dq: "vcvtps2dq ymm0, ymm1", 0;
    cvttps2dq: "vcvttps2dq xmm0, xmm1", 0;
    cvtpd2dq_y: "vcvtpd2dq xmm0, ymm1", 0;
    cvtpd2dq_x: "vcvtpd2dq xmm0, xmm1", 0;
    cvttpd2dq_y: "vcvttpd2dq xmm0, ymm1", 0;
    sse_cvtps2dq: "cvtps2dq xmm0, xmm1", 0;
    sse_cvtpd2dq: "cvtpd2dq xmm0, xmm1", 0;
    sse_cvttpd2dq: "cvttpd2dq xmm0, xmm1", 0;
    cvtss2si_32: "cvtss2si eax, xmm1", 0;
    cvtss2si_64: "cvtss2si rax, xmm1", 0;
    cvtss2si_m: "cvtss2si eax, dword ptr [r8 + 224]", 0;
    cvtsd2si_32: "cvtsd2si eax, xmm1", 0;
    cvtsd2si_64: "cvtsd2si rax, xmm1", 0;
    vcvtss2si_64: "vcvtss2si rax, xmm1", 0;
    vcvtsd2si_32: "vcvtsd2si eax, xmm1", 0;
    cvttss2si_32: "cvttss2si eax, xmm1", 0;
    cvttsd2si_64: "cvttsd2si rax, xmm1", 0;
    vcvttss2si_64: "vcvttss2si rax, xmm1", 0;
    cvtph2ps_y: "vcvtph2ps ymm0, xmm1", 32;
    cvtph2ps_x: "vcvtph2ps xmm0, xmm1", 32;
    cvtps2ph0: "vcvtps2ph xmm0, ymm1, 0", 16;
    cvtps2ph1: "vcvtps2ph xmm0, ymm1, 1", 16;
    cvtps2ph2: "vcvtps2ph xmm0, ymm1, 2", 16;
    cvtps2ph3: "vcvtps2ph xmm0, xmm1, 3", 16;
    cvtps2ph4: "vcvtps2ph xmm0, ymm1, 4", 16;
    // Instructions SLEIGH lifts inline (its own p-code, not userops).
    i_movaps: "vmovaps ymm0, ymm1", 0;
    i_movups_ld: "vmovups xmm0, xmmword ptr [r8 + 228]", 0;
    i_movups_st: "vmovups ymmword ptr [r8 + 224], ymm1", 0;
    i_movss_ld: "vmovss xmm0, dword ptr [r8 + 224]", 0;
    i_movss_st: "vmovss dword ptr [r8 + 236], xmm1", 0;
    i_movsd_rr: "vmovsd xmm0, xmm1, xmm2", 0;
    i_movdqu: "vmovdqu ymm0, ymmword ptr [r8 + 224]", 0;
    i_movd_out: "vmovd eax, xmm1", 0;
    i_movq_out: "vmovq rax, xmm1", 0;
    i_movddup: "vmovddup ymm0, ymm1", 0;
    i_broadcastsd: "vbroadcastsd ymm0, xmm1", 0;
    i_pbroadcastb: "vpbroadcastb ymm0, xmm1", 0;
    i_pbroadcastw: "vpbroadcastw xmm0, xmm1", 0;
    i_pbroadcastq: "vpbroadcastq ymm0, xmm1", 0;
    i_broadcastss_m: "vbroadcastss ymm0, dword ptr [r8 + 232]", 0;
    i_pmovmskb: "vpmovmskb eax, ymm1", 0;
    sse_movhlps: "movhlps xmm0, xmm1", 0;
    sse_movlhps: "movlhps xmm0, xmm1", 0;
    sse_movddup: "movddup xmm0, xmm1", 0;
    sse_movshdup: "movshdup xmm0, xmm1", 0;
    sse_pmovmskb: "pmovmskb eax, xmm1", 0;
    sse_movmskps: "movmskps eax, xmm1", 0;
    sse_movd: "movd xmm0, eax", 0;
    i_andps: "vandps ymm0, ymm1, ymm2", 0;
    i_andnps: "vandnps ymm0, ymm1, ymm2", 0;
    i_orps: "vorps xmm0, xmm1, xmm2", 0;
    i_xorps: "vxorps ymm0, ymm1, ymm2", 0;
    i_andpd: "vandpd xmm0, xmm1, xmm2", 0;
    i_pxor: "vpxor ymm0, ymm1, ymm2", 0;
    sse_andps: "andps xmm0, xmm1", 0;
    sse_xorpd: "xorpd xmm0, xmm1", 0;
    sse_pandn: "pandn xmm0, xmm1", 0;
    i_addps: "vaddps ymm0, ymm1, ymm2", 32;
    i_addpd: "vaddpd ymm0, ymm1, ymm2", 64;
    i_mulps: "vmulps ymm0, ymm1, ymm2", 32;
    i_mulpd: "vmulpd xmm0, xmm1, xmm2", 64;
    i_addss: "vaddss xmm0, xmm1, xmm2", 32;
    i_subss: "vsubss xmm0, xmm1, dword ptr [r8 + 224]", 32;
    i_mulss: "vmulss xmm0, xmm1, xmm2", 32;
    i_divss: "vdivss xmm0, xmm1, xmm2", 32;
    i_sqrtss: "vsqrtss xmm0, xmm1, xmm2", 32;
    i_addsd: "vaddsd xmm0, xmm1, xmm2", 64;
    i_mulsd: "vmulsd xmm0, xmm1, xmm2", 64;
    i_divsd: "vdivsd xmm0, xmm1, xmm2", 64;
    i_sqrtsd: "vsqrtsd xmm0, xmm1, xmm2", 64;
    i_dpps: "vdpps ymm0, ymm1, ymm2, 0xf1", 32;
    i_dpps_x: "vdpps xmm0, xmm1, xmm2, 0x7e", 32;
    sse_addps: "addps xmm0, xmm1", 32;
    sse_mulss: "mulss xmm0, xmm1", 32;
    sse_divsd: "divsd xmm0, xmm1", 64;
    sse_sqrtps: "sqrtps xmm0, xmm1", 32;
    sse_minss: "minss xmm0, xmm1", 0;
    sse_maxpd: "maxpd xmm0, xmm1", 0;
    sse_haddps: "haddps xmm0, xmm1", 32;
    sse_dpps: "dpps xmm0, xmm1, 0xff", 32;
    sse_dppd: "dppd xmm0, xmm1, 0x31", 64;
    sse_rcpps: "rcpps xmm0, xmm1", 32;
    fma231ps: "vfmadd231ps ymm0, ymm1, ymm2", 32;
    fma213ss: "vfmadd213ss xmm0, xmm1, xmm2", 32;
    fma132sd: "vfmadd132sd xmm0, xmm1, xmm2", 64;
    fmsub231pd: "vfmsub231pd ymm0, ymm1, ymm2", 64;
    fnmadd213ps: "vfnmadd213ps xmm0, xmm1, xmm2", 32;
    fnmsub132sd: "vfnmsub132sd xmm0, xmm1, xmm2", 64;
    fmaddsub231ps: "vfmaddsub231ps ymm0, ymm1, ymm2", 32;
    fmsubadd213pd: "vfmsubadd213pd ymm0, ymm1, ymm2", 64;
    fma231ss_m: "vfmadd231ss xmm0, xmm1, dword ptr [r8 + 224]", 32;
    i_cvtsi2ss: "vcvtsi2ss xmm0, xmm1, eax", 32;
    i_cvtsi2sd: "vcvtsi2sd xmm0, xmm1, rax", 64;
    i_cvtsi2ss_q: "vcvtsi2ss xmm0, xmm1, rax", 32;
    i_cvtss2sd: "vcvtss2sd xmm0, xmm1, xmm2", 64;
    i_cvtsd2ss: "vcvtsd2ss xmm0, xmm1, xmm2", 32;
    sse_cvtsi2ss: "cvtsi2ss xmm0, eax", 32;
    sse_cvtss2sd: "cvtss2sd xmm0, xmm1", 64;
    sse_cvtsd2ss: "cvtsd2ss xmm0, xmm1", 32;
    sse_cvtdq2ps: "cvtdq2ps xmm0, xmm1", 32;
    sse_cvttps2dq: "cvttps2dq xmm0, xmm1", 0;
    sse_cvtps2pd: "cvtps2pd xmm0, xmm1", 64;
    sse_cvtpd2ps: "cvtpd2ps xmm0, xmm1", 32;
    sse_unpcklps: "unpcklps xmm0, xmm1", 0;
    sse_unpckhpd: "unpckhpd xmm0, xmm1", 0;
    sse_shufps: "shufps xmm0, xmm1, 0x1b", 0;
    sse_shufpd: "shufpd xmm0, xmm1, 2", 0;
    sse_pshufd: "pshufd xmm0, xmm1, 0x1b", 0;
    sse_pshuflw: "pshuflw xmm0, xmm1, 0x93", 0;
    sse_palignr: "palignr xmm0, xmm1, 3", 0;
    sse_blendps: "blendps xmm0, xmm1, 5", 0;
    sse_pblendw: "pblendw xmm0, xmm1, 0xa3", 0;
    sse_insertps: "insertps xmm0, xmm1, 0x5c", 0;
    sse_extractps: "extractps eax, xmm1, 2", 0;
    sse_punpcklbw: "punpcklbw xmm0, xmm1", 0;
    sse_punpckhqdq: "punpckhqdq xmm0, xmm1", 0;
    sse_pslldq: "pslldq xmm0, 5", 0;
    sse_psrldq: "psrldq xmm0, 11", 0;
    i_paddd: "vpaddd ymm0, ymm1, ymm2", 0;
    i_paddw: "vpaddw xmm0, xmm1, xmm2", 0;
    i_psubb: "vpsubb ymm0, ymm1, ymm2", 0;
    i_pcmpeqq: "vpcmpeqq ymm0, ymm1, ymm2", 0;
    sse_paddd: "paddd xmm0, xmm1", 0;
    sse_psubq: "psubq xmm0, xmm1", 0;
    sse_pmulld: "pmulld xmm0, xmm1", 0;
    sse_pmullw: "pmullw xmm0, xmm1", 0;
    sse_pmuludq: "pmuludq xmm0, xmm1", 0;
    sse_pmaddwd: "pmaddwd xmm0, xmm1", 0;
    sse_pcmpeqd: "pcmpeqd xmm0, xmm1", 0;
    sse_pcmpgtd: "pcmpgtd xmm0, xmm1", 0;
    sse_pcmpgtq: "pcmpgtq xmm0, xmm1", 0;
    sse_psllw: "psllw xmm0, 3", 0;
    sse_psrad: "psrad xmm0, xmm1", 0;
    sse_psrlq: "psrlq xmm0, 33", 0;
    sse_packssdw: "packssdw xmm0, xmm1", 0;
    sse_packuswb: "packuswb xmm0, xmm1", 0;
    sse_packusdw: "packusdw xmm0, xmm1", 0;
    sse_pminsd: "pminsd xmm0, xmm1", 0;
    sse_pmaxub: "pmaxub xmm0, xmm1", 0;
    sse_pabsd: "pabsd xmm0, xmm1", 0;
    sse_psignw: "psignw xmm0, xmm1", 0;
    sse_paddusb: "paddusb xmm0, xmm1", 0;
    sse_psubsw: "psubsw xmm0, xmm1", 0;
    sse_pavgb: "pavgb xmm0, xmm1", 0;
    sse_psadbw: "psadbw xmm0, xmm1", 0;
    sse_pmovsxbd: "pmovsxbd xmm0, xmm1", 0;
    sse_pmovzxwq: "pmovzxwq xmm0, xmm1", 0;
    sse_pextrw: "pextrw eax, xmm1, 5", 0;
    sse_pextrb: "pextrb eax, xmm1, 13", 0;
    sse_pmulhuw: "pmulhuw xmm0, xmm1", 0;
    sse_pmulhrsw: "pmulhrsw xmm0, xmm1", 0;
    sse_pmaddubsw: "pmaddubsw xmm0, xmm1", 0;
    i_pavgw: "vpavgw ymm0, ymm1, ymm2", 0;
    i_pmaddubsw: "vpmaddubsw ymm0, ymm1, ymm2", 0;
    i_pmulhrsw: "vpmulhrsw xmm0, xmm1, xmm2", 0;
    i_subsd: "vsubsd xmm0, xmm1, xmm2", 64;
    i_subss_r: "vsubss xmm0, xmm1, xmm2", 32;
    i_divsd_m: "vdivsd xmm0, xmm1, qword ptr [r8 + 224]", 64;
    i_addss_m: "vaddss xmm0, xmm1, dword ptr [r8 + 228]", 32;
    i_sqrtss_m: "vsqrtss xmm0, xmm1, dword ptr [r8 + 224]", 32;
    i_mulsd_m: "vmulsd xmm0, xmm1, qword ptr [r8 + 232]", 64;
    // Plain p-code SLEIGH gets wrong (the IR corrects it in `fix_pcode`).
    sse_extractps_r: "extractps eax, xmm1, 2", 0;
    sse_extractps_m: "extractps dword ptr [r8 + 228], xmm1, 1", 0;
    cvtps2ph_mx: "vcvtps2ph qword ptr [r8 + 232], xmm1, 0", 0;
    cvtps2ph_my: "vcvtps2ph xmmword ptr [r8 + 224], ymm1, 4", 0;
    cvttss2si_r32: "vcvttss2si eax, xmm1", 0;
    cvttsd2si_r32: "vcvttsd2si eax, xmm1", 0;
    cvtss2si_r32: "vcvtss2si eax, xmm1", 0;
    xchg_r32_m: "xchg eax, dword ptr [r8 + 228]", 0;
    pextrw_0f3a15: ".byte 0xc4, 0xe3, 0x79, 0x15, 0xc8, 0x03", 0;
    sse_pextrw_0f3a15: ".byte 0x66, 0x0f, 0x3a, 0x15, 0xc8, 0x05", 0;
    lzcnt_same: "lzcnt eax, eax\nsetc dl\nmov ah, dl", 0;
    lzcnt_mem: "lzcnt eax, dword ptr [r8 + 224]\nsetc dl\nmov ah, dl", 0;
    tzcnt_same: "tzcnt eax, eax\nsetc dl\nmov ah, dl", 0;
    shr_imm1: "xor r9d, r9d\n.byte 0xc1, 0xea, 0x01\nseto al\nsetc ah", 0;
    shr_imm0: "xor r9d, r9d\n.byte 0xc1, 0xea, 0x00\nseto al\nsetc ah", 0;
    shr_d1: "xor r9d, r9d\nshr edx, 1\nseto al\nsetc ah", 0;
    shrd_imm1: "xor r9d, r9d\nshrd edx, eax, 1\nseto al\nsetc ah", 0;
    shrd_imm0: "xor r9d, r9d\nshrd edx, eax, 0\nseto al\nsetc ah", 0;
    vaesenc_zmm: "vaesenc xmm0, xmm1, xmm2", 0;
    vaesdeclast_zmm: "vaesdeclast xmm0, xmm1, xmmword ptr [r8 + 224]", 0;
    vinserti128_zmm: "vinserti128 ymm0, ymm1, xmm2, 1", 0;
    sse_addps_keeps_zmm: "addps xmm0, xmm1", 32;
    vaddps_x_zmm: "vaddps xmm0, xmm1, xmm2", 32;
    // Constant-address memory operands are `ram` varnodes in SLEIGH's p-code, not loads.
    rip_addss: "vaddss xmm0, xmm1, dword ptr [rip + occam_simd_rip + 4]", 32;
    rip_subss: "vsubss xmm0, xmm1, dword ptr [rip + occam_simd_rip + 8]", 32;
    rip_mulss: "vmulss xmm0, xmm1, dword ptr [rip + occam_simd_rip]", 32;
    rip_sqrtss: "vsqrtss xmm0, xmm1, dword ptr [rip + occam_simd_rip + 12]", 32;
    rip_addsd: "vaddsd xmm0, xmm1, qword ptr [rip + occam_simd_rip + 8]", 64;
    rip_subsd: "vsubsd xmm0, xmm1, qword ptr [rip + occam_simd_rip + 16]", 64;
    rip_mulsd: "vmulsd xmm0, xmm1, qword ptr [rip + occam_simd_rip]", 64;
    rip_sqrtsd: "vsqrtsd xmm0, xmm1, qword ptr [rip + occam_simd_rip + 24]", 64;
    rip_divss: "vdivss xmm0, xmm1, dword ptr [rip + occam_simd_rip + 4]", 32;
    rip_pinsrd: "vpinsrd xmm0, xmm1, dword ptr [rip + occam_simd_rip + 4], 2", 0;
    rip_psrad: "psrad xmm0, xmmword ptr [rip + occam_simd_rip]", 0;
    rip_movss_st: "vmovss dword ptr [rip + occam_simd_rip + 20], xmm1", 0;
    vex_subsd_m: "vsubsd xmm0, xmm1, qword ptr [r8 + 240]", 64;
    vex_sqrtsd_m: "vsqrtsd xmm0, xmm1, qword ptr [r8 + 224]", 64;
    vex_mulss_m: "vmulss xmm0, xmm1, dword ptr [r8 + 236]", 32;
    vex_subss_m: "vsubss xmm0, xmm1, dword ptr [r8 + 228]", 32;
    vex_addsd_m: "vaddsd xmm0, xmm1, qword ptr [r8 + 224]", 64;
    i_addss_same: "vaddss xmm0, xmm0, xmm1", 32;
    sse_psllw_x: "psllw xmm0, xmm1", 0;
    sse_pslld_x: "pslld xmm0, xmm1", 0;
    sse_psllq_x: "psllq xmm0, xmm1", 0;
    sse_psrlw_x: "psrlw xmm0, xmm1", 0;
    sse_psrld_x: "psrld xmm0, xmm1", 0;
    sse_psrlq_x: "psrlq xmm0, xmm1", 0;
    sse_psraw_x: "psraw xmm0, xmm1", 0;
    sse_psrad_m: "psrad xmm0, xmmword ptr [r8 + 224]", 0;
    sse_psrad_same: "psrad xmm0, xmm0", 0;
    sse_pshufhw: "pshufhw xmm0, xmm1, 0x4e", 0;
    sse_movsldup: "movsldup xmm0, xmm1", 0;
    sse_pmovsxwd: "pmovsxwd xmm0, xmm1", 0;
    sse_pmovzxbw: "pmovzxbw xmm0, xmm1", 0;
    sse_pabsw: "pabsw xmm0, xmm1", 0;
    sse_roundss: "roundss xmm0, xmm1, 2", 32;
    sse_sqrtss: "sqrtss xmm0, xmm1", 32;
    sse_addss: "addss xmm0, xmm1", 32;
    sse_cmpltps: "cmpltps xmm0, xmm1", 0;
    sse_cmpless: "cmpless xmm0, xmm1", 0;
    // AES.
    aesenc_v: "vaesenc xmm0, xmm1, xmm2", 0;
    aesenc: "aesenc xmm0, xmm1", 0;
    aesenclast: "vaesenclast xmm0, xmm1, xmm2", 0;
    aesdec: "vaesdec xmm0, xmm1, xmm2", 0;
    aesdeclast: "aesdeclast xmm0, xmm1", 0;
    aesimc: "vaesimc xmm0, xmm1", 0;
    aeskeygenassist: "vaeskeygenassist xmm0, xmm1, 0x1b", 0;
}

unsafe extern "C" {
    static occam_simd_table: [[usize; 3]; CASES.len()];
    /// `[rip + occam_simd_rip + d]` operands' memory; holds the same bytes as `State::mem`.
    static mut occam_simd_rip: [u8; 64];
}

// ---- A bit-vector value up to 512 bits.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct B {
    w: u32,
    v: [u64; 8],
}

impl B {
    fn new(w: u32, x: u64) -> B {
        let mut v = [0; 8];
        v[0] = x;
        B { w, v }.trim()
    }
    fn trim(mut self) -> B {
        for i in 0..8 {
            let lo = i as u32 * 64;
            if lo >= self.w {
                self.v[i] = 0;
            } else if self.w - lo < 64 {
                self.v[i] &= (1u64 << (self.w - lo)) - 1;
            }
        }
        self
    }
    fn u(&self) -> u64 {
        assert!(self.w <= 64, "{} bits", self.w);
        self.v[0]
    }
    fn s(&self) -> i64 {
        let sh = 64 - self.w;
        ((self.u() << sh) as i64) >> sh
    }
    fn top(&self) -> bool {
        let i = self.w - 1;
        (self.v[(i / 64) as usize] >> (i % 64)) & 1 != 0
    }
    /// A shift amount, saturated.
    fn amount(&self) -> u64 {
        if self.v[1..].iter().any(|&x| x != 0) {
            u64::MAX
        } else {
            self.v[0]
        }
    }
    #[allow(clippy::needless_range_loop)]
    fn shl(&self, n: u64) -> B {
        if n >= self.w as u64 {
            return B::new(self.w, 0);
        }
        let (ws, bs) = ((n / 64) as usize, (n % 64) as u32);
        let mut r = [0u64; 8];
        for i in ws..8 {
            let mut x = self.v[i - ws] << bs;
            if bs > 0 && i > ws {
                x |= self.v[i - ws - 1] >> (64 - bs);
            }
            r[i] = x;
        }
        B { w: self.w, v: r }.trim()
    }
    #[allow(clippy::needless_range_loop)]
    fn lshr(&self, n: u64) -> B {
        if n >= self.w as u64 {
            return B::new(self.w, 0);
        }
        let (ws, bs) = ((n / 64) as usize, (n % 64) as u32);
        let mut r = [0u64; 8];
        for i in 0..8 - ws {
            let mut x = self.v[i + ws] >> bs;
            if bs > 0 && i + ws + 1 < 8 {
                x |= self.v[i + ws + 1] << (64 - bs);
            }
            r[i] = x;
        }
        B { w: self.w, v: r }.trim()
    }
    fn not(&self) -> B {
        let mut r = *self;
        for x in &mut r.v {
            *x = !*x;
        }
        r.trim()
    }
    fn bits(&self, other: &B, f: impl Fn(u64, u64) -> u64) -> B {
        let mut r = *self;
        for i in 0..8 {
            r.v[i] = f(self.v[i], other.v[i]);
        }
        r.trim()
    }
    fn ashr(&self, n: u64) -> B {
        let r = self.lshr(n.min(self.w as u64));
        if !self.top() {
            return r;
        }
        let fill = B::new(self.w, 0)
            .not()
            .shl(self.w as u64 - n.min(self.w as u64));
        r.bits(&fill, |a, b| a | b)
    }
    fn resize(&self, w: u32) -> B {
        B { w, v: self.v }.trim()
    }
    fn sext(&self, w: u32) -> B {
        let r = self.resize(w);
        if !self.top() {
            return r;
        }
        let fill = B::new(w, 0).not().shl(self.w as u64);
        r.bits(&fill, |a, b| a | b)
    }
    fn extract(&self, lo: u32, w: u32) -> B {
        self.lshr(lo as u64).resize(w)
    }
    fn concat(hi: &B, lo: &B) -> B {
        let w = hi.w + lo.w;
        lo.resize(w)
            .bits(&hi.resize(w).shl(lo.w as u64), |a, b| a | b)
    }
    fn insert(&self, part: &B, lo: u32) -> B {
        let m = B::new(part.w, 0).not().resize(self.w).shl(lo as u64).not();
        self.bits(&m, |a, b| a & b)
            .bits(&part.resize(self.w).shl(lo as u64), |a, b| a | b)
    }
    fn add(&self, o: &B) -> B {
        let (mut r, mut carry) = (*self, 0u128);
        for i in 0..8 {
            let t = self.v[i] as u128 + o.v[i] as u128 + carry;
            r.v[i] = t as u64;
            carry = t >> 64;
        }
        r.trim()
    }
    fn sub(&self, o: &B) -> B {
        self.add(&o.not().add(&B::new(self.w, 1)))
    }
    fn mul(&self, o: &B) -> B {
        let mut r = [0u64; 8];
        for i in 0..8 {
            let mut carry = 0u128;
            for j in 0..8 - i {
                let t = r[i + j] as u128 + self.v[i] as u128 * o.v[j] as u128 + carry;
                r[i + j] = t as u64;
                carry = t >> 64;
            }
        }
        B { w: self.w, v: r }.trim()
    }
    fn cmp_u(&self, o: &B) -> std::cmp::Ordering {
        self.v.iter().rev().cmp(o.v.iter().rev())
    }
    fn cmp_s(&self, o: &B) -> std::cmp::Ordering {
        match (self.top(), o.top()) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            _ => self.cmp_u(o),
        }
    }
    fn f32(&self) -> f32 {
        f32::from_bits(self.u() as u32)
    }
    fn f64(&self) -> f64 {
        f64::from_bits(self.u())
    }
    fn of_f32(x: f32) -> B {
        B::new(32, x.to_bits() as u64)
    }
    fn of_f64(x: f64) -> B {
        B::new(64, x.to_bits())
    }
    fn of_bytes(bytes: &[u8]) -> B {
        let mut v = [0u64; 8];
        for (i, &b) in bytes.iter().enumerate() {
            v[i / 8] |= (b as u64) << (8 * (i % 8));
        }
        B {
            w: bytes.len() as u32 * 8,
            v,
        }
    }
    fn byte(&self, i: usize) -> u8 {
        (self.v[i / 8] >> (8 * (i % 8))) as u8
    }
}

fn width(t: Ty) -> u32 {
    match t {
        Ty::Bv(w) => w,
        Ty::F16 => 16,
        Ty::F32 => 32,
        Ty::F64 => 64,
        _ => 8,
    }
}

/// x86's float-to-int truncation: NaN or out of range gives the integer indefinite.
fn fptosi(x: f64, w: u32) -> u64 {
    let lim = 2f64.powi(w as i32 - 1);
    let t = x.trunc();
    if x.is_nan() || t >= lim || t < -lim {
        1u64 << (w - 1)
    } else {
        (t as i64) as u64
    }
}

fn f16_to_f32(h: u16) -> f32 {
    let (s, e, m) = (
        (h >> 15) as u32,
        ((h >> 10) & 31) as u32,
        (h & 0x3ff) as u32,
    );
    let bits = match (e, m) {
        (0, 0) => s << 31,
        (0, _) => return (if s == 1 { -1.0 } else { 1.0 }) * m as f32 * 2f32.powi(-24),
        (31, 0) => (s << 31) | 0x7f80_0000,
        (31, _) => (s << 31) | 0x7fc0_0000 | (m << 13),
        _ => (s << 31) | ((e + 112) << 23) | (m << 13),
    };
    f32::from_bits(bits)
}

#[target_feature(enable = "f16c")]
fn f32_to_f16(x: f32, mode: &str) -> u16 {
    use std::arch::x86_64::*;
    let v = _mm_set_ss(x);
    let r = match mode {
        "rne" => _mm_cvtps_ph::<0>(v),
        "rtn" => _mm_cvtps_ph::<1>(v),
        "rtp" => _mm_cvtps_ph::<2>(v),
        _ => _mm_cvtps_ph::<3>(v),
    };
    _mm_extract_epi16::<0>(r) as u16
}

fn m128(b: &B) -> std::arch::x86_64::__m128i {
    unsafe { std::mem::transmute::<[u64; 2], _>([b.v[0], b.v[1]]) }
}

fn of_m128(x: std::arch::x86_64::__m128i) -> B {
    let v: [u64; 2] = unsafe { std::mem::transmute(x) };
    let mut r = B::new(128, 0);
    r.v[0] = v[0];
    r.v[1] = v[1];
    r
}

#[target_feature(enable = "aes,sse2")]
fn aes(op: &str, a: &B, k: Option<&B>, imm: u64) -> B {
    use std::arch::x86_64::*;
    let x = m128(a);
    of_m128(match op {
        "aesenc" => _mm_aesenc_si128(x, m128(k.unwrap())),
        "aesenclast" => _mm_aesenclast_si128(x, m128(k.unwrap())),
        "aesdec" => _mm_aesdec_si128(x, m128(k.unwrap())),
        "aesdeclast" => _mm_aesdeclast_si128(x, m128(k.unwrap())),
        "aesimc" => _mm_aesimc_si128(x),
        _ => match imm {
            0x1b => _mm_aeskeygenassist_si128::<0x1b>(x),
            _ => panic!("aeskeygenassist imm {imm}"),
        },
    })
}

#[target_feature(enable = "sse")]
fn approx(op: &str, x: f32) -> f32 {
    use std::arch::x86_64::*;
    let v = _mm_set_ss(x);
    _mm_cvtss_f32(if op == "frsqrte" {
        _mm_rsqrt_ss(v)
    } else {
        _mm_rcp_ss(v)
    })
}

/// Run straight-line or branching IR from the entry block to its return.
fn eval(
    f: &IrFunction,
    regs: &HashMap<&str, B>,
    mem: &mut HashMap<u64, u8>,
) -> Result<HashMap<String, B>, String> {
    let mut val: HashMap<u32, B> = HashMap::new();
    for i in &f.inputs {
        let w = width(i.ty);
        val.insert(
            i.id,
            regs.get(i.loc.as_str())
                .map_or(B::new(w, 0), |b| b.resize(w)),
        );
    }
    for c in &f.consts {
        let hex = c.value.trim_start_matches("0x");
        let mut v = [0u64; 8];
        for (i, chunk) in hex.as_bytes().rchunks(16).enumerate() {
            v[i] = u64::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap();
        }
        val.insert(c.id, B { w: width(c.ty), v });
    }
    let (mut block, mut prev) = (f.blocks[0].id, None);
    for _ in 0..1000 {
        let b = f.blocks.iter().find(|b| b.id == block).unwrap();
        for p in &b.phis {
            let inc = p.incoming.iter().find(|i| Some(i.block) == prev).unwrap();
            val.insert(p.id, val[&inc.value]);
        }
        for o in &b.ops {
            let a = |i: usize| val[&o.args[i]];
            let w = width(o.ty);
            let fl = |x: f64| -> B {
                match o.ty {
                    Ty::F32 => B::of_f32(x as f32),
                    _ => B::of_f64(x),
                }
            };
            let fa = |i: usize| -> f64 {
                let x = a(i);
                if x.w == 32 { x.f32() as f64 } else { x.f64() }
            };
            let bool8 = |c: bool| B::new(8, c as u64);
            let r = match o.op {
                "extract" => a(0).extract(o.lo.unwrap(), w),
                "concat" => B::concat(&a(0), &a(1)),
                "zext" => a(0).resize(w),
                "sext" => a(0).sext(w),
                "insert" => a(0).insert(&a(1), o.lo.unwrap()),
                "and" => a(0).bits(&a(1), |x, y| x & y),
                "or" => a(0).bits(&a(1), |x, y| x | y),
                "xor" => a(0).bits(&a(1), |x, y| x ^ y),
                "not" => a(0).not(),
                "neg" => B::new(w, 0).sub(&a(0)),
                "add" => a(0).add(&a(1)),
                "sub" => a(0).sub(&a(1)),
                "mul" => a(0).mul(&a(1)),
                "shl" => a(0).shl(a(1).amount()),
                "lshr" => a(0).lshr(a(1).amount()),
                "ashr" => a(0).ashr(a(1).amount()),
                "eq" => bool8(a(0) == a(1)),
                "ne" => bool8(a(0) != a(1)),
                "ult" => bool8(a(0).cmp_u(&a(1)).is_lt()),
                "ule" => bool8(a(0).cmp_u(&a(1)).is_le()),
                "slt" => bool8(a(0).cmp_s(&a(1)).is_lt()),
                "sle" => bool8(a(0).cmp_s(&a(1)).is_le()),
                "bool_not" => bool8(a(0).u() == 0),
                "bool_and" => bool8(a(0).u() != 0 && a(1).u() != 0),
                "bool_or" => bool8(a(0).u() != 0 || a(1).u() != 0),
                "bool_xor" => bool8((a(0).u() != 0) != (a(1).u() != 0)),
                "select" => {
                    if a(0).v.iter().any(|&x| x != 0) {
                        a(1)
                    } else {
                        a(2)
                    }
                }
                "bitcast" => a(0).resize(w),
                "popcount" => {
                    let x = a(0);
                    let n: u32 = (0..x.w).map(|i| x.extract(i, 1).u() as u32).sum();
                    B::new(w, n as u64)
                }
                "lzcount" => {
                    let x = a(0);
                    let n = (0..x.w)
                        .rev()
                        .take_while(|&i| x.extract(i, 1).u() == 0)
                        .count();
                    B::new(w, n as u64)
                }
                // `lock` markers have no semantics.
                "marker" => continue,
                "fadd" => match o.ty {
                    Ty::F32 => B::of_f32(a(0).f32() + a(1).f32()),
                    _ => B::of_f64(a(0).f64() + a(1).f64()),
                },
                "fsub" => match o.ty {
                    Ty::F32 => B::of_f32(a(0).f32() - a(1).f32()),
                    _ => B::of_f64(a(0).f64() - a(1).f64()),
                },
                "fmul" => match o.ty {
                    Ty::F32 => B::of_f32(a(0).f32() * a(1).f32()),
                    _ => B::of_f64(a(0).f64() * a(1).f64()),
                },
                "fdiv" => match o.ty {
                    Ty::F32 => B::of_f32(a(0).f32() / a(1).f32()),
                    _ => B::of_f64(a(0).f64() / a(1).f64()),
                },
                "fsqrt" => match o.ty {
                    Ty::F32 => B::of_f32(a(0).f32().sqrt()),
                    _ => B::of_f64(a(0).f64().sqrt()),
                },
                "fma" => match o.ty {
                    Ty::F32 => B::of_f32(a(0).f32().mul_add(a(1).f32(), a(2).f32())),
                    _ => B::of_f64(a(0).f64().mul_add(a(1).f64(), a(2).f64())),
                },
                "fneg" => a(0).bits(&B::new(w, 1 << (w - 1)), |x, y| x ^ y),
                "fabs" => a(0).bits(&B::new(w, !(1 << (w - 1))), |x, y| x & y),
                "froundeven" => match o.ty {
                    Ty::F32 => B::of_f32(a(0).f32().round_ties_even()),
                    _ => B::of_f64(a(0).f64().round_ties_even()),
                },
                "ffloor" => fl(fa(0).floor()),
                "fceil" => fl(fa(0).ceil()),
                "ftrunc" => fl(fa(0).trunc()),
                "frsqrte" | "frcpe" => B::of_f32(unsafe { approx(o.op, a(0).f32()) }),
                "fcmp" => {
                    let (x, y) = (fa(0), fa(1));
                    let uno = x.is_nan() || y.is_nan();
                    bool8(match o.pred.unwrap() {
                        "oeq" => !uno && x == y,
                        "une" => uno || x != y,
                        "olt" => !uno && x < y,
                        "ole" => !uno && x <= y,
                        _ => uno,
                    })
                }
                "sitofp" => {
                    let x = a(0).s();
                    match o.ty {
                        Ty::F32 => B::of_f32(x as f32),
                        _ => B::of_f64(x as f64),
                    }
                }
                "fptosi" => B::new(w, fptosi(fa(0), w)),
                "fpext" => match a(0).w {
                    16 => B::of_f32(f16_to_f32(a(0).u() as u16)),
                    _ => B::of_f64(a(0).f32() as f64),
                },
                "fptrunc" => match o.ty {
                    Ty::F16 => B::new(
                        16,
                        unsafe { f32_to_f16(a(0).f32(), o.pred.unwrap_or("rne")) } as u64,
                    ),
                    _ => {
                        assert!(o.pred.is_none_or(|p| p == "rne"));
                        B::of_f32(a(0).f64() as f32)
                    }
                },
                "aesenc" | "aesenclast" | "aesdec" | "aesdeclast" => unsafe {
                    aes(o.op, &a(0), Some(&a(1)), 0)
                },
                "aesimc" => unsafe { aes(o.op, &a(0), None, 0) },
                "aeskeygenassist" => unsafe { aes(o.op, &a(0), None, a(1).u()) },
                "load" => {
                    let at = a(1).u();
                    let n = o.bytes.unwrap() as u64;
                    let bytes: Vec<u8> = (0..n)
                        .map(|i| mem.get(&(at + i)).copied().unwrap_or(0))
                        .collect();
                    B::of_bytes(&bytes)
                }
                "store" => {
                    let (at, v) = (a(1).u(), a(2));
                    for i in 0..o.bytes.unwrap() as usize {
                        mem.insert(at + i as u64, v.byte(i));
                    }
                    B::new(8, 0)
                }
                other => return Err(format!("no interpreter for `{other}`")),
            };
            val.insert(o.id, r);
        }
        match &b.term {
            Term::Return { state, .. } => {
                return Ok(state.iter().map(|(k, v)| (k.clone(), val[v])).collect());
            }
            Term::Jump { target } => {
                prev = Some(block);
                block = *target;
            }
            Term::Branch {
                cond, then, els, ..
            } => {
                prev = Some(block);
                block = if val[cond].u() != 0 { *then } else { *els };
            }
            t => return Err(format!("unexpected term {t:?}")),
        }
    }
    Err("no return".into())
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

const F32_SPECIAL: &[u32] = &[
    0,
    0x8000_0000,
    0x3f80_0000,
    0xbf80_0000,
    0x3f00_0000,
    0x3fc0_0000,
    0x4020_0000,
    0xc020_0000,
    0x7f80_0000,
    0xff80_0000,
    0x7fc0_0000,
    0x7f80_0001,
    0xffc0_0001,
    1,
    0x807f_ffff,
    0x7f7f_ffff,
    0x4b00_0000,
    0x501502f9,
    0xcf32_d05e,
    0x4f00_0000,
    0x7fff_ffff,
    0x8000_0001,
    0x7fff,
    0x8000,
    0xff,
    0x80,
    0x3eff_ffff,
    0x477f_e000,
    0x3880_0000,
];
const F64_SPECIAL: &[u64] = &[
    0,
    0x8000_0000_0000_0000,
    0x3ff0_0000_0000_0000,
    0xbfe0_0000_0000_0000,
    0x7ff0_0000_0000_0000,
    0xfff0_0000_0000_0000,
    0x7ff8_0000_0000_0000,
    0x7ff0_0000_0000_0001,
    1,
    0x7fef_ffff_ffff_ffff,
    0x4330_0000_0000_0000,
    0x41e0_0000_0000_0000,
    0xc1e0_0000_0020_0000,
    0x3810_0000_0000_0000,
    0x36a0_0000_0000_0000,
];

fn fill(r: &mut Rng, out: &mut [u8]) {
    for chunk in out.chunks_mut(8) {
        let pick = r.below(9);
        let mut word = [0u8; 8];
        if pick == 0 {
            word = F64_SPECIAL[r.below(F64_SPECIAL.len() as u64) as usize].to_le_bytes();
        } else if pick == 1 {
            let x = (r.below(2000) as f64 - 1000.0) / (1u64 << r.below(12)) as f64;
            word = x.to_le_bytes();
        } else {
            for h in 0..2 {
                let x: u32 = match r.below(5) {
                    0 | 1 => F32_SPECIAL[r.below(F32_SPECIAL.len() as u64) as usize],
                    2 => {
                        let x = (r.below(4000) as f32 - 2000.0) / (1u32 << r.below(10)) as f32;
                        x.to_bits()
                    }
                    3 => r.below(70) as u32,
                    _ => r.next() as u32,
                };
                word[h * 4..h * 4 + 4].copy_from_slice(&x.to_le_bytes());
            }
        }
        chunk.copy_from_slice(&word[..chunk.len()]);
    }
}

#[test]
fn vector_userops_match_the_cpu() {
    let Some(l) = lifter() else {
        eprintln!("skipping: no Ghidra install found");
        return;
    };
    if !(std::arch::is_x86_feature_detected!("avx2")
        && std::arch::is_x86_feature_detected!("f16c")
        && std::arch::is_x86_feature_detected!("aes")
        && std::arch::is_x86_feature_detected!("avx512f"))
    {
        eprintln!("skipping: needs AVX2, F16C, AES and AVX-512F (for the whole ZMM registers)");
        return;
    }
    let table = unsafe { &occam_simd_table };
    let mut failures = Vec::new();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for (case, &(name, asm, nan)) in CASES.iter().enumerate() {
        let [run, start, end] = table[case];
        let insn = unsafe { std::slice::from_raw_parts(start as *const u8, end - start) };
        let code = [insn, &[0xc3]].concat();
        let raw = Raw {
            code,
            funcs: HashMap::new(),
            imports: HashMap::new(),
        };
        let size = raw.code.len() as u64;
        let f = match lift_function(
            l,
            &raw,
            "case",
            BASE,
            &[(BASE, BASE + size)],
            &IrOptions::default(),
        ) {
            Ok(f) => f,
            Err(e) => {
                failures.push(format!("{name} ({asm}): lift: {e}"));
                continue;
            }
        };
        if let Err(e) = validate(&f) {
            failures.push(format!("{name} ({asm}): invalid IR: {e:#}"));
            continue;
        }
        let opaque: Vec<_> = f
            .unsupported
            .iter()
            .filter(|u| u.kind != "fp_approx")
            .map(|u| format!("{}: {}", u.kind, u.detail))
            .collect();
        if !opaque.is_empty() {
            failures.push(format!("{name} ({asm}): unsupported {opaque:?}"));
            continue;
        }
        // The stubs take the state in RCX and leave RSI, RDI and XMM6-15 alone: the Windows
        // convention, named here so the test also runs on other systems.
        let run: unsafe extern "win64" fn(*mut State) = unsafe { std::mem::transmute(run) };
        let rip = &raw mut occam_simd_rip;
        // Where `occam_simd_rip` lands relative to the lifted copy at `BASE`.
        let rip_ir = BASE.wrapping_add((rip as u64).wrapping_sub(start as u64));
        for iter in 0..300 {
            let mut st = State {
                ymm: [[0; 32]; 6],
                zhi: [[0; 32]; 6],
                rax: 0,
                rdx: 0,
                pad: [0; 2],
                mem: [0; 64],
            };
            for y in st.ymm.iter_mut().chain(st.zhi.iter_mut()) {
                fill(&mut rng, y);
            }
            let mut gp = [0u8; 16];
            fill(&mut rng, &mut gp);
            st.rax = u64::from_le_bytes(gp[..8].try_into().unwrap());
            st.rdx = u64::from_le_bytes(gp[8..].try_into().unwrap());
            fill(&mut rng, &mut st.mem);
            let before = st;
            unsafe {
                *rip = st.mem;
                run(&mut st);
            }
            let rip_after = unsafe { *rip };

            let zmm: Vec<String> = (0..6).map(|i| format!("ZMM{i}")).collect();
            let mut regs: HashMap<&str, B> = HashMap::new();
            for ((z, y), hi) in zmm.iter().zip(&before.ymm).zip(&before.zhi) {
                regs.insert(z, B::of_bytes(&[&y[..], &hi[..]].concat()));
            }
            regs.insert("RAX", B::new(64, before.rax));
            regs.insert("RDX", B::new(64, before.rdx));
            regs.insert("R8", B::new(64, R8));
            regs.insert("RCX", B::new(64, R8));
            let mut mem: HashMap<u64, u8> = (0..64)
                .flat_map(|i| {
                    [
                        (R8 + MEM_OFF + i as u64, before.mem[i]),
                        (rip_ir + i as u64, before.mem[i]),
                    ]
                })
                .collect();
            let state = match eval(&f, &regs, &mut mem) {
                Ok(s) => s,
                Err(e) => {
                    failures.push(format!("{name} ({asm}): {e}"));
                    break;
                }
            };
            let mut diffs = Vec::new();
            // The return state holds ZMM0 and RAX (the ABI's results); every case writes
            // there or to memory.
            let got = state["ZMM0"].resize(512);
            let want = B::of_bytes(&[&st.ymm[0][..], &st.zhi[0][..]].concat());
            let lanes_ok = got == want
                || nan > 0
                    && (0..512 / nan).all(|j| {
                        let (g, w) = (got.extract(j * nan, nan), want.extract(j * nan, nan));
                        let is_nan = |x: &B| match nan {
                            16 => (x.u() & 0x7c00) == 0x7c00 && (x.u() & 0x3ff) != 0,
                            32 => x.f32().is_nan(),
                            _ => x.f64().is_nan(),
                        };
                        g == w || (is_nan(&g) && is_nan(&w))
                    });
            if !lanes_ok {
                diffs.push(format!("zmm0: ir {:016x?} cpu {:016x?}", got.v, want.v));
            }
            let rax = state["RAX"].u();
            if rax != st.rax {
                diffs.push(format!("RAX: ir {rax:x} cpu {:x}", st.rax));
            }
            for (at, want, what) in [(R8 + MEM_OFF, &st.mem, "mem"), (rip_ir, &rip_after, "rip")] {
                for i in 0..64 {
                    let got = mem[&(at + i as u64)];
                    if got != want[i] {
                        diffs.push(format!("{what}[{i}]: ir {got:02x} cpu {:02x}", want[i]));
                        break;
                    }
                }
            }
            if !diffs.is_empty() {
                let ins: Vec<String> = (0..4)
                    .map(|i| format!("ymm{i}={:016x?}", &B::of_bytes(&before.ymm[i]).v[..4]))
                    .collect();
                failures.push(format!(
                    "{name} ({asm}) iter {iter}: {} | inputs {}",
                    diffs.join("; "),
                    ins.join(" ")
                ));
                break;
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} cases differ:\n{}",
        failures.len(),
        CASES.len(),
        failures.join("\n")
    );
}
