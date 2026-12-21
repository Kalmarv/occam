//! Index facts for control and data flow on this test binary's hand-assembled fixtures: switch
//! tables, stripped vtables with their installs, indirect call sites by slot, typed constants
//! in `disasm` (and float constants that are no strings), the `deps` footprint, and paths
//! through vtable installs and taken function addresses.

use std::hint::black_box;
use std::path::PathBuf;
use std::sync::Once;

use occam_bin::{
    AccessFilter, BinDb, DepsOptions, EdgeOptions, FieldScanOptions, ImpactOptions, OpenOptions,
    SourceOptions,
};

std::arch::global_asm!(
    // A table-relative switch (clang's shape) with a bounds check: 3 cases.
    ".globl occam_flow_switch",
    ".p2align 4",
    "occam_flow_switch:",
    "cmp ecx, 2",
    "ja .Lfs_def",
    "mov eax, ecx",
    "lea rdx, [rip + .Lfs_table]",
    "movsxd rax, dword ptr [rdx + 4*rax]",
    "add rax, rdx",
    "jmp rax",
    ".Lfs_c0:",
    "mov eax, 10",
    "ret",
    ".Lfs_c1:",
    "mov eax, 11",
    "ret",
    ".Lfs_c2:",
    "mov eax, 12",
    "ret",
    ".Lfs_def:",
    "xor eax, eax",
    "ret",
    ".p2align 2",
    ".Lfs_table:",
    ".long .Lfs_c0 - .Lfs_table",
    ".long .Lfs_c1 - .Lfs_table",
    ".long .Lfs_c2 - .Lfs_table",
    // MSVC's image-relative switch: a byte index table maps the 5 case values onto 2 entries
    // of a table of RVAs in .rdata.
    ".globl occam_flow_msvc_switch",
    ".p2align 4",
    "occam_flow_msvc_switch:",
    "cmp ecx, 4",
    "ja .Lms_def",
    "movsxd rax, ecx",
    "lea rdx, [rip + __ImageBase]",
    "movzx eax, byte ptr [rdx + rax + .Lms_idx@IMGREL]",
    "mov eax, dword ptr [rdx + 4*rax + .Lms_table@IMGREL]",
    "add rax, rdx",
    ".globl occam_flow_msvc_jmp",
    "occam_flow_msvc_jmp:",
    "jmp rax",
    ".globl occam_flow_msvc_c0",
    "occam_flow_msvc_c0:",
    "mov eax, 20",
    "ret",
    ".globl occam_flow_msvc_c1",
    "occam_flow_msvc_c1:",
    "mov eax, 21",
    "ret",
    ".Lms_def:",
    "xor eax, eax",
    "ret",
    ".section .rdata,\"dr\"",
    ".p2align 2",
    ".Lms_table:",
    ".rva occam_flow_msvc_c0",
    ".rva occam_flow_msvc_c1",
    ".Lms_idx:",
    ".byte 0, 1, 0, 1, 1",
    ".text",
    // MSVC's default layout (no /jumptablerdata): the table sits in .text after the function,
    // case 1 is handled before the jump so its entry is 0, and the load and the add use two
    // registers that both hold the image base.
    ".globl occam_flow_msvc_text_switch",
    ".p2align 4",
    "occam_flow_msvc_text_switch:",
    "cmp ecx, 1",
    "je .Lmt_one",
    "cmp ecx, 2",
    "ja .Lmt_def",
    "mov eax, ecx",
    "lea r8, [rip + __ImageBase]",
    "mov eax, dword ptr [r8 + 4*rax + occam_flow_msvc_text_table@IMGREL]",
    "lea rdx, [rip + __ImageBase]",
    "add rax, rdx",
    ".globl occam_flow_msvc_text_jmp",
    "occam_flow_msvc_text_jmp:",
    "jmp rax",
    ".globl occam_flow_msvc_text_c0",
    "occam_flow_msvc_text_c0:",
    "mov eax, 30",
    "ret",
    ".globl occam_flow_msvc_text_c2",
    "occam_flow_msvc_text_c2:",
    "mov eax, 32",
    "ret",
    ".Lmt_one:",
    "mov eax, 31",
    "ret",
    ".Lmt_def:",
    "xor eax, eax",
    "ret",
    ".p2align 2",
    ".globl occam_flow_msvc_text_table",
    "occam_flow_msvc_text_table:",
    ".rva occam_flow_msvc_text_c0",
    ".long 0",
    ".rva occam_flow_msvc_text_c2",
    // Two virtual methods, a constructor that installs their table (no RTTI), and a virtual
    // call through slot 1.
    ".globl occam_flow_vf0",
    ".p2align 4",
    "occam_flow_vf0:",
    "mov eax, 1",
    "ret",
    ".globl occam_flow_vf1",
    ".p2align 4",
    "occam_flow_vf1:",
    "mov eax, 2",
    "ret",
    ".globl occam_flow_ctor",
    ".p2align 4",
    "occam_flow_ctor:",
    "lea rax, [rip + occam_flow_vtbl]",
    "mov qword ptr [rcx], rax",
    "mov rax, rcx",
    "ret",
    ".globl occam_flow_vcall",
    ".p2align 4",
    "occam_flow_vcall:",
    "mov rax, qword ptr [rcx]",
    "jmp qword ptr [rax + 8]",
    // A float constant whose bytes read as text ("fff?" then NUL).
    ".globl occam_flow_float",
    ".p2align 4",
    "occam_flow_float:",
    "movss xmm0, dword ptr [rip + occam_flow_f09]",
    "mulss xmm0, dword ptr [rip + occam_flow_recip]",
    "ret",
    // An RTTI vtable of two slots followed by a table of callbacks whose address code takes,
    // and code that loads the vtable's second slot.
    ".globl occam_flow_rtti_m0",
    ".p2align 4",
    "occam_flow_rtti_m0:",
    "mov eax, 3",
    "ret",
    ".globl occam_flow_rtti_m1",
    ".p2align 4",
    "occam_flow_rtti_m1:",
    "mov eax, 4",
    "ret",
    ".globl occam_flow_rtti_use",
    ".p2align 4",
    "occam_flow_rtti_use:",
    "lea rax, [rip + occam_flow_rtti_callbacks]",
    "mov rcx, qword ptr [rip + occam_flow_rtti_vtbl + 8]",
    "ret",
    ".section .rdata,\"dr\"",
    ".p2align 3",
    "occam_flow_rtti_td:",
    ".quad 0",
    ".quad 0",
    ".asciz \".?AVOccamFlowRtti@@\"",
    ".p2align 2",
    "occam_flow_rtti_col:",
    ".long 1, 0, 0",
    ".rva occam_flow_rtti_td",
    ".rva occam_flow_rtti_chd",
    ".rva occam_flow_rtti_col",
    "occam_flow_rtti_chd:",
    ".long 0, 0, 0, 0",
    ".p2align 3",
    ".quad occam_flow_rtti_col",
    ".globl occam_flow_rtti_vtbl",
    "occam_flow_rtti_vtbl:",
    ".quad occam_flow_rtti_m0",
    ".quad occam_flow_rtti_m1",
    ".globl occam_flow_rtti_callbacks",
    "occam_flow_rtti_callbacks:",
    ".quad occam_flow_rtti_m1",
    ".quad occam_flow_rtti_m0",
    ".text",
    // A one-operand read and a read-modify-write of one global.
    ".globl occam_flow_rw",
    ".p2align 4",
    "occam_flow_rw:",
    "xor edx, edx",
    ".globl occam_flow_rw_div",
    "occam_flow_rw_div:",
    "div dword ptr [rip + OCCAM_FLOW_STATE]",
    ".globl occam_flow_rw_inc",
    "occam_flow_rw_inc:",
    "inc dword ptr [rip + OCCAM_FLOW_STATE]",
    "ret",
    // deps: a root calling a leaf that reads the TLS array, writes a global, takes the
    // address of a C string, a GUID, a Rust `format_args!` piece, a 3-character C string and
    // a UTF-8 one, and calls through a register.
    ".globl occam_flow_deps_leaf",
    ".p2align 4",
    "occam_flow_deps_leaf:",
    "mov rax, qword ptr gs:[0x58]",
    "mov dword ptr [rip + OCCAM_FLOW_STATE], 1",
    "lea rcx, [rip + occam_flow_label]",
    "lea r8, [rip + occam_flow_guid]",
    "lea r9, [rip + occam_flow_piece]",
    "lea r10, [rip + occam_flow_short]",
    "lea r11, [rip + occam_flow_utf8]",
    "jmp rdx",
    ".globl occam_flow_deps_root",
    ".p2align 4",
    "occam_flow_deps_root:",
    "sub rsp, 0x28",
    "call occam_flow_deps_leaf",
    "call qword ptr [rip + __imp_GetTickCount]",
    "add rsp, 0x28",
    "ret",
    // impact: a cut init that sets a flag to 1, a pointer, a shared global and (through a
    // helper only it calls) a fourth global; outside, a waiter sleeps until the flag is 1 and
    // then dereferences the pointer, and a reset writes the flag, the pointer and the shared
    // global 0.
    ".globl occam_flow_cut_init",
    ".p2align 4",
    "occam_flow_cut_init:",
    "sub rsp, 0x28",
    "mov byte ptr [rip + OCCAM_FLOW_READY], 1",
    "mov qword ptr [rip + OCCAM_FLOW_PTR], rcx",
    "mov dword ptr [rip + OCCAM_FLOW_SHARED], 2",
    "call occam_flow_cut_helper",
    "add rsp, 0x28",
    "ret",
    ".globl occam_flow_cut_helper",
    ".p2align 4",
    "occam_flow_cut_helper:",
    "mov dword ptr [rip + OCCAM_FLOW_HELPER], 7",
    "ret",
    ".globl occam_flow_cut_waiter",
    ".p2align 4",
    "occam_flow_cut_waiter:",
    "sub rsp, 0x28",
    ".Lcw_loop:",
    "cmp byte ptr [rip + OCCAM_FLOW_READY], 1",
    "je .Lcw_done",
    "mov ecx, 1",
    "call qword ptr [rip + __imp_Sleep]",
    "jmp .Lcw_loop",
    ".Lcw_done:",
    "mov rax, qword ptr [rip + OCCAM_FLOW_PTR]",
    "mov eax, dword ptr [rax + 8]",
    "add eax, dword ptr [rip + OCCAM_FLOW_HELPER]",
    "add eax, dword ptr [rip + OCCAM_FLOW_SHARED]",
    "add rsp, 0x28",
    "ret",
    ".globl occam_flow_cut_reset",
    ".p2align 4",
    "occam_flow_cut_reset:",
    "mov byte ptr [rip + OCCAM_FLOW_READY], 0",
    "mov dword ptr [rip + OCCAM_FLOW_SHARED], 0",
    "mov qword ptr [rip + OCCAM_FLOW_PTR], 0",
    "ret",
    ".globl occam_flow_get_ptr",
    ".p2align 4",
    "occam_flow_get_ptr:",
    "mov rax, qword ptr [rip + OCCAM_FLOW_PTR]",
    "ret",
    ".globl occam_flow_use_ptr",
    ".p2align 4",
    "occam_flow_use_ptr:",
    "sub rsp, 0x28",
    "call occam_flow_get_ptr",
    "mov rcx, rax",
    "mov eax, dword ptr [rcx]",
    "call occam_flow_get_ptr",
    "test rax, rax",
    "je .Lget_out",
    "mov eax, dword ptr [rax]",
    ".Lget_out:",
    "add rsp, 0x28",
    "ret",
    // Two readers of the pointer that check it for null: through a copy, and before the load.
    ".globl occam_flow_ptr_copy_checked",
    ".p2align 4",
    "occam_flow_ptr_copy_checked:",
    "mov rax, qword ptr [rip + OCCAM_FLOW_PTR]",
    "mov rcx, rax",
    "test rcx, rcx",
    "je .Lpc_out",
    "mov eax, dword ptr [rcx]",
    ".Lpc_out:",
    "ret",
    ".globl occam_flow_ptr_pre_checked",
    ".p2align 4",
    "occam_flow_ptr_pre_checked:",
    "cmp qword ptr [rip + OCCAM_FLOW_PTR], 0",
    "je .Lpp_out",
    "mov rax, qword ptr [rip + OCCAM_FLOW_PTR]",
    "mov eax, dword ptr [rax]",
    ".Lpp_out:",
    "ret",
    // impact on globals the rest also writes: the init sets each (TABLE by index, ZERO only to
    // 0). The shutdown clears them in every way compilers do, but sets BOTH, and stores by
    // index from INDEXED and TABLE.
    ".globl occam_flow_nz_init",
    ".p2align 4",
    "occam_flow_nz_init:",
    "mov qword ptr [rip + OCCAM_FLOW_NZ_PTR], rcx",
    "mov qword ptr [rip + OCCAM_FLOW_NZ_AND], rcx",
    "mov qword ptr [rip + OCCAM_FLOW_NZ_XMM], rcx",
    "mov qword ptr [rip + OCCAM_FLOW_NZ_XCHG], rcx",
    "mov qword ptr [rip + OCCAM_FLOW_NZ_BOTH], rcx",
    "mov qword ptr [rip + OCCAM_FLOW_NZ_INDEXED], rcx",
    "lea rax, [rip + OCCAM_FLOW_NZ_TABLE]",
    "mov qword ptr [rax + 8*rdx], rcx",
    "mov qword ptr [rip + OCCAM_FLOW_NZ_ZERO], 0",
    "ret",
    ".globl occam_flow_nz_shutdown",
    ".p2align 4",
    "occam_flow_nz_shutdown:",
    "xor eax, eax",
    "mov qword ptr [rip + OCCAM_FLOW_NZ_PTR], rax",
    "and qword ptr [rip + OCCAM_FLOW_NZ_AND], 0",
    "xorps xmm0, xmm0",
    "movups xmmword ptr [rip + OCCAM_FLOW_NZ_XMM], xmm0",
    "xchg qword ptr [rip + OCCAM_FLOW_NZ_XCHG], rax",
    "mov qword ptr [rip + OCCAM_FLOW_NZ_BOTH], r8",
    "lea rax, [rip + OCCAM_FLOW_NZ_INDEXED]",
    "mov qword ptr [rax + 8*rdx], r8",
    "lea rax, [rip + OCCAM_FLOW_NZ_TABLE]",
    "mov qword ptr [rax + 8*rdx], r8",
    "mov qword ptr [rip + OCCAM_FLOW_NZ_ZERO], 0",
    // The register is reloaded: this store isn't zero.
    "movups xmm0, xmmword ptr [rcx]",
    "movups xmmword ptr [rip + OCCAM_FLOW_NZ_BOTH + 8], xmm0",
    "ret",
    ".globl occam_flow_nz_use",
    ".p2align 4",
    "occam_flow_nz_use:",
    "mov rax, qword ptr [rip + OCCAM_FLOW_NZ_PTR]",
    "add rcx, rax",
    "mov rax, qword ptr [rip + OCCAM_FLOW_NZ_AND]",
    "add rcx, rax",
    "mov rax, qword ptr [rip + OCCAM_FLOW_NZ_XMM]",
    "add rcx, rax",
    "mov rax, qword ptr [rip + OCCAM_FLOW_NZ_XCHG]",
    "add rcx, rax",
    "mov rax, qword ptr [rip + OCCAM_FLOW_NZ_BOTH]",
    "add rcx, rax",
    "mov rax, qword ptr [rip + OCCAM_FLOW_NZ_INDEXED]",
    "add rcx, rax",
    "mov rax, qword ptr [rip + OCCAM_FLOW_NZ_TABLE]",
    "add rcx, rax",
    "mov rax, qword ptr [rip + OCCAM_FLOW_NZ_ZERO]",
    "add rcx, rax",
    "ret",
    // impact on an object: the cut writes field +8 through a pointer it computes, +16 through
    // a pointer it passes to a setter, and +24 directly; outside, a reader compares a byte of
    // +8 and dereferences +16 through a pointer, and a reset writes +24 through a getter's
    // return.
    ".globl occam_flow_cut_obj",
    ".p2align 4",
    "occam_flow_cut_obj:",
    "lea rax, [rip + OCCAM_FLOW_OBJ]",
    "mov dword ptr [rax + 8], 3",
    "mov qword ptr [rip + OCCAM_FLOW_OBJ + 24], 5",
    "lea rcx, [rip + OCCAM_FLOW_OBJ]",
    "jmp occam_flow_obj_set",
    ".globl occam_flow_obj_set",
    ".p2align 4",
    "occam_flow_obj_set:",
    "mov qword ptr [rcx + 16], rdx",
    "ret",
    ".globl occam_flow_obj_use",
    ".p2align 4",
    "occam_flow_obj_use:",
    "cmp byte ptr [rip + OCCAM_FLOW_OBJ + 8], 3",
    "jne .Lou_out",
    "lea rcx, [rip + OCCAM_FLOW_OBJ]",
    "mov rax, qword ptr [rcx + 16]",
    "mov eax, dword ptr [rax]",
    "add rax, qword ptr [rip + OCCAM_FLOW_OBJ + 24]",
    ".Lou_out:",
    "ret",
    ".globl occam_flow_obj_get",
    ".p2align 4",
    "occam_flow_obj_get:",
    "lea rax, [rip + OCCAM_FLOW_OBJ]",
    "ret",
    // reachable through globals: a call through a pointer one function stores a function's
    // address into, and a call through a pointer a setter stores its argument into.
    ".globl occam_flow_gcb_target",
    ".p2align 4",
    "occam_flow_gcb_target:",
    "xor eax, eax",
    "ret",
    ".globl occam_flow_gcb_target2",
    ".p2align 4",
    "occam_flow_gcb_target2:",
    "mov eax, 2",
    "ret",
    ".globl occam_flow_gcb_install",
    ".p2align 4",
    "occam_flow_gcb_install:",
    "sub rsp, 0x28",
    "lea rax, [rip + occam_flow_gcb_target]",
    "mov qword ptr [rip + OCCAM_FLOW_GCB], rax",
    "lea rcx, [rip + occam_flow_gcb_target2]",
    "call occam_flow_gcb_set",
    "add rsp, 0x28",
    "ret",
    ".globl occam_flow_gcb_set",
    ".p2align 4",
    "occam_flow_gcb_set:",
    "mov qword ptr [rip + OCCAM_FLOW_GCB2], rcx",
    "ret",
    ".globl occam_flow_gcb_call",
    ".p2align 4",
    "occam_flow_gcb_call:",
    "sub rsp, 0x28",
    "mov rax, qword ptr [rip + OCCAM_FLOW_GCB]",
    "test rax, rax",
    "je .Lgc_skip",
    "call rax",
    ".Lgc_skip:",
    "call qword ptr [rip + OCCAM_FLOW_GCB2]",
    "add rsp, 0x28",
    "ret",
    // field-scan: a qword at +0x18 dereferenced, then across a branch (the base rewritten
    // only on the path that leaves) a word at +0xc masked with 0xfff. The +0x18 after the
    // join is on a base one path into it rewrote.
    ".globl occam_flow_fields",
    ".p2align 4",
    "occam_flow_fields:",
    "mov rdx, qword ptr [rcx + 0x18]",
    "mov r8, qword ptr [rdx]",
    "test r8, r8",
    "jne .Lff_word",
    "mov rcx, r8",
    "xor eax, eax",
    "ret",
    ".Lff_word:",
    "movzx eax, word ptr [rcx + 0xc]",
    "and eax, 0xfff",
    "test eax, eax",
    "je .Lff_join",
    "mov rcx, r8",
    ".Lff_join:",
    "add eax, dword ptr [rcx + 0x18]",
    "ret",
    // field-scan: an element of an array in the object, indexed both ways round, and scaled.
    ".globl occam_flow_fields_indexed",
    ".p2align 4",
    "occam_flow_fields_indexed:",
    "mov eax, edx",
    "mov r8d, dword ptr [rcx + rax + 0xb0]",
    "add r8d, dword ptr [rax + rcx + 0xb4]",
    "add r8d, dword ptr [rcx + rax*4 + 0xc0]",
    "add r8d, dword ptr [rcx + 0x8]",
    "mov eax, r8d",
    "ret",
    // field-scan --reads/--writes: every kind of access to +0x194.
    ".globl occam_flow_fields_rw",
    ".p2align 4",
    "occam_flow_fields_rw:",
    "mov eax, dword ptr [rcx + 0x194]",
    "cmp dword ptr [rcx + 0x194], 3",
    "mov dword ptr [rdx + 0x194], eax",
    "add dword ptr [rcx + 0x194], 1",
    "lea r8, [rcx + 0x194]",
    "prefetcht0 byte ptr [rcx + 0x194]",
    "mov qword ptr [rcx + 0x8], r8",
    "ret",
    // vcall-sources: calls on the object in a global, directly, on a field of it a getter
    // returns, and on a field of it passed to a callee.
    ".globl occam_flow_vs_use",
    ".p2align 4",
    "occam_flow_vs_use:",
    "sub rsp, 0x28",
    "mov rcx, qword ptr [rip + OCCAM_FLOW_IFACE]",
    "mov rax, qword ptr [rcx]",
    "call qword ptr [rax + 0x18]",
    "mov rcx, qword ptr [rip + OCCAM_FLOW_IFACE]",
    "call occam_flow_vs_callee",
    "add rsp, 0x28",
    "ret",
    ".globl occam_flow_vs_callee",
    ".p2align 4",
    "occam_flow_vs_callee:",
    "mov rcx, qword ptr [rcx + 8]",
    "mov rax, qword ptr [rcx]",
    "jmp qword ptr [rax + 0x28]",
    ".globl occam_flow_vs_get",
    ".p2align 4",
    "occam_flow_vs_get:",
    "mov rax, qword ptr [rip + OCCAM_FLOW_IFACE]",
    "mov rax, qword ptr [rax + 0x40]",
    "ret",
    ".globl occam_flow_vs_caller",
    ".p2align 4",
    "occam_flow_vs_caller:",
    "sub rsp, 0x28",
    "call occam_flow_vs_get",
    "mov rcx, rax",
    "mov rax, qword ptr [rcx]",
    "call qword ptr [rax + 0x20]",
    "add rsp, 0x28",
    "ret",
    // deps: a call to a function declared an allocator.
    ".globl occam_flow_alloc_root",
    ".p2align 4",
    "occam_flow_alloc_root:",
    "sub rsp, 0x28",
    "call occam_flow_alloc_fn",
    "add rsp, 0x28",
    "ret",
    ".globl occam_flow_alloc_fn",
    ".p2align 4",
    "occam_flow_alloc_fn:",
    "xor eax, eax",
    "ret",
    ".globl occam_flow_obj_reset",
    ".p2align 4",
    "occam_flow_obj_reset:",
    "sub rsp, 0x28",
    "call occam_flow_obj_get",
    "mov qword ptr [rax + 24], 0",
    "add rsp, 0x28",
    "ret",
    // Paths: a root that registers a callback (takes its address), builds an object (installs
    // the vtable of vf0/vf1) and calls its slot 1 virtually, never calling any of them directly.
    ".globl occam_flow_cb",
    ".p2align 4",
    "occam_flow_cb:",
    "mov eax, 3",
    "ret",
    ".globl occam_flow_register",
    ".p2align 4",
    "occam_flow_register:",
    "lea rax, [rip + occam_flow_cb]",
    "mov qword ptr [rcx], rax",
    "ret",
    ".globl occam_flow_reach",
    ".p2align 4",
    "occam_flow_reach:",
    "push rbx",
    "mov rbx, rcx",
    "call occam_flow_register",
    "mov rcx, rbx",
    "call occam_flow_ctor",
    "mov rcx, rbx",
    "call occam_flow_vcall",
    "pop rbx",
    "ret",
    // A lazily initialized singleton: the getter constructs the object (installing the vtable of
    // lazy_m0/lazy_m1) behind a guard flag. One per-frame caller only takes the instance; the
    // other calls its slot 1 virtually.
    ".globl occam_flow_lazy_m0",
    ".p2align 4",
    "occam_flow_lazy_m0:",
    "mov eax, 40",
    "ret",
    ".globl occam_flow_lazy_m1",
    ".p2align 4",
    "occam_flow_lazy_m1:",
    "mov eax, 41",
    "ret",
    ".globl occam_flow_lazy_ctor",
    ".p2align 4",
    "occam_flow_lazy_ctor:",
    "lea rax, [rip + occam_flow_lazy_vtbl]",
    "mov qword ptr [rcx], rax",
    "mov rax, rcx",
    "ret",
    ".globl occam_flow_lazy_get",
    ".p2align 4",
    "occam_flow_lazy_get:",
    "sub rsp, 0x28",
    "cmp byte ptr [rip + OCCAM_FLOW_LAZY_READY], 0",
    "jne 2f",
    "lea rcx, [rip + OCCAM_FLOW_LAZY_OBJ]",
    "call occam_flow_lazy_ctor",
    "mov byte ptr [rip + OCCAM_FLOW_LAZY_READY], 1",
    "2:",
    "lea rax, [rip + OCCAM_FLOW_LAZY_OBJ]",
    "add rsp, 0x28",
    "ret",
    ".globl occam_flow_lazy_frame",
    ".p2align 4",
    "occam_flow_lazy_frame:",
    "sub rsp, 0x28",
    "call occam_flow_lazy_get",
    "add rsp, 0x28",
    "ret",
    ".globl occam_flow_lazy_frame_vcall",
    ".p2align 4",
    "occam_flow_lazy_frame_vcall:",
    "sub rsp, 0x28",
    "call occam_flow_lazy_get",
    "mov rcx, rax",
    "mov rax, qword ptr [rcx]",
    "call qword ptr [rax + 8]",
    "add rsp, 0x28",
    "ret",
    ".section .rdata,\"dr\"",
    ".p2align 3",
    ".globl occam_flow_lazy_vtbl",
    "occam_flow_lazy_vtbl:",
    ".quad occam_flow_lazy_m0",
    ".quad occam_flow_lazy_m1",
    ".quad 0",
    ".p2align 3",
    ".globl occam_flow_vtbl",
    "occam_flow_vtbl:",
    ".quad occam_flow_vf0",
    ".quad occam_flow_vf1",
    ".quad 0",
    ".p2align 2",
    ".globl occam_flow_f09",
    "occam_flow_f09:",
    ".long 0x3f666666",
    ".long 0",
    ".globl occam_flow_recip",
    "occam_flow_recip:",
    ".long 0x3a23d70a",
    ".long 0",
    ".globl occam_flow_label",
    "occam_flow_label:",
    ".asciz \"occam-flow-deps-label\"",
    ".p2align 3",
    // Five printable bytes, then a byte that is neither text nor a terminator.
    ".globl occam_flow_guid",
    "occam_flow_guid:",
    ".byte 0x58, 0x3f, 0x4c, 0x70, 0x29, 0x9a, 0x11, 0xd3, 0x88, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07",
    ".globl occam_flow_piece",
    "occam_flow_piece:",
    ".byte 5",
    ".ascii \"Hello\"",
    ".byte 3",
    ".ascii \"abc\"",
    ".byte 0x9a",
    ".globl occam_flow_short",
    "occam_flow_short:",
    ".asciz \"abc\"",
    // `%s%s` NBSP `$`: ASCII up to a UTF-8 sequence.
    ".globl occam_flow_utf8",
    "occam_flow_utf8:",
    ".ascii \"%s%s\"",
    ".byte 0xc2, 0xa0",
    ".asciz \"$\"",
    ".text",
);

#[unsafe(no_mangle)]
pub static mut OCCAM_FLOW_STATE: u32 = 0;
#[unsafe(no_mangle)]
pub static mut OCCAM_FLOW_READY: u8 = 0;
#[unsafe(no_mangle)]
pub static mut OCCAM_FLOW_PTR: usize = 0;
#[unsafe(no_mangle)]
pub static mut OCCAM_FLOW_HELPER: u32 = 0;
#[unsafe(no_mangle)]
pub static mut OCCAM_FLOW_SHARED: u32 = 0;
#[unsafe(no_mangle)]
pub static mut OCCAM_FLOW_NZ_PTR: [u64; 4] = [0; 4];
#[unsafe(no_mangle)]
pub static mut OCCAM_FLOW_NZ_AND: [u64; 4] = [0; 4];
#[unsafe(no_mangle)]
pub static mut OCCAM_FLOW_NZ_XMM: [u64; 4] = [0; 4];
#[unsafe(no_mangle)]
pub static mut OCCAM_FLOW_NZ_XCHG: [u64; 4] = [0; 4];
#[unsafe(no_mangle)]
pub static mut OCCAM_FLOW_NZ_BOTH: [u64; 4] = [0; 4];
#[unsafe(no_mangle)]
pub static mut OCCAM_FLOW_NZ_INDEXED: [u64; 4] = [0; 4];
#[unsafe(no_mangle)]
pub static mut OCCAM_FLOW_NZ_TABLE: [u64; 4] = [0; 4];
#[unsafe(no_mangle)]
pub static mut OCCAM_FLOW_NZ_ZERO: [u64; 4] = [0; 4];
#[unsafe(no_mangle)]
pub static mut OCCAM_FLOW_OBJ: [u64; 4] = [0; 4];
#[unsafe(no_mangle)]
pub static mut OCCAM_FLOW_GCB: usize = 0;
#[unsafe(no_mangle)]
pub static mut OCCAM_FLOW_GCB2: usize = 0;
#[unsafe(no_mangle)]
pub static mut OCCAM_FLOW_IFACE: usize = 0;
#[unsafe(no_mangle)]
pub static mut OCCAM_FLOW_LAZY_READY: u8 = 0;
#[unsafe(no_mangle)]
pub static mut OCCAM_FLOW_LAZY_OBJ: usize = 0;

unsafe extern "C" {
    fn occam_flow_switch(n: u32) -> u32;
    fn occam_flow_msvc_switch(n: u32) -> u32;
    fn occam_flow_msvc_text_switch(n: u32) -> u32;
    fn occam_flow_ctor(p: *mut usize) -> *mut usize;
    fn occam_flow_vcall(p: *mut usize) -> u32;
    fn occam_flow_float() -> f32;
    fn occam_flow_rw(n: u32) -> u32;
    fn occam_flow_rtti_use();
    fn occam_flow_deps_root(a: usize, f: usize);
    fn occam_flow_reach(p: *mut usize);
    fn occam_flow_cut_init(p: usize);
    fn occam_flow_nz_init();
    fn occam_flow_nz_shutdown();
    fn occam_flow_nz_use();
    fn occam_flow_cut_waiter() -> u32;
    fn occam_flow_cut_reset();
    fn occam_flow_use_ptr() -> u32;
    fn occam_flow_ptr_copy_checked() -> u32;
    fn occam_flow_ptr_pre_checked() -> u32;
    fn occam_flow_cut_obj(v: u64);
    fn occam_flow_obj_set(p: *mut u64, v: u64);
    fn occam_flow_obj_use() -> u64;
    fn occam_flow_obj_reset();
    fn occam_flow_gcb_install();
    fn occam_flow_gcb_call();
    fn occam_flow_fields(p: usize) -> u32;
    fn occam_flow_fields_indexed(p: usize, i: u32) -> u32;
    fn occam_flow_fields_rw(p: usize, q: usize) -> u32;
    fn occam_flow_vs_use();
    fn occam_flow_vs_caller();
    fn occam_flow_alloc_root();
    fn occam_flow_lazy_frame();
    fn occam_flow_lazy_frame_vcall() -> u32;
}

// Links kernel32's import library for the `__imp_GetTickCount` and `__imp_Sleep` slots the
// fixtures call through.
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetTickCount() -> u32;
    fn Sleep(ms: u32);
}

fn tmp() -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("occam-bin-flow")
}

static BUILD: Once = Once::new();

fn db() -> BinDb {
    black_box(occam_flow_switch as unsafe extern "C" fn(u32) -> u32);
    black_box(occam_flow_msvc_switch as unsafe extern "C" fn(u32) -> u32);
    black_box(occam_flow_msvc_text_switch as unsafe extern "C" fn(u32) -> u32);
    black_box(occam_flow_ctor as unsafe extern "C" fn(*mut usize) -> *mut usize);
    black_box(occam_flow_vcall as unsafe extern "C" fn(*mut usize) -> u32);
    black_box(occam_flow_float as unsafe extern "C" fn() -> f32);
    black_box(occam_flow_rw as unsafe extern "C" fn(u32) -> u32);
    black_box(occam_flow_rtti_use as unsafe extern "C" fn());
    black_box(occam_flow_deps_root as unsafe extern "C" fn(usize, usize));
    black_box(occam_flow_reach as unsafe extern "C" fn(*mut usize));
    black_box(occam_flow_cut_init as unsafe extern "C" fn(usize));
    black_box(occam_flow_nz_init as unsafe extern "C" fn());
    black_box(occam_flow_nz_shutdown as unsafe extern "C" fn());
    black_box(occam_flow_nz_use as unsafe extern "C" fn());
    black_box(occam_flow_cut_waiter as unsafe extern "C" fn() -> u32);
    black_box(occam_flow_cut_reset as unsafe extern "C" fn());
    black_box(occam_flow_use_ptr as unsafe extern "C" fn() -> u32);
    black_box(occam_flow_ptr_copy_checked as unsafe extern "C" fn() -> u32);
    black_box(occam_flow_ptr_pre_checked as unsafe extern "C" fn() -> u32);
    black_box(occam_flow_cut_obj as unsafe extern "C" fn(u64));
    black_box(occam_flow_obj_set as unsafe extern "C" fn(*mut u64, u64));
    black_box(occam_flow_obj_use as unsafe extern "C" fn() -> u64);
    black_box(occam_flow_obj_reset as unsafe extern "C" fn());
    black_box(occam_flow_gcb_install as unsafe extern "C" fn());
    black_box(occam_flow_gcb_call as unsafe extern "C" fn());
    black_box(occam_flow_fields as unsafe extern "C" fn(usize) -> u32);
    black_box(occam_flow_fields_indexed as unsafe extern "C" fn(usize, u32) -> u32);
    black_box(occam_flow_fields_rw as unsafe extern "C" fn(usize, usize) -> u32);
    black_box(occam_flow_vs_use as unsafe extern "C" fn());
    black_box(occam_flow_vs_caller as unsafe extern "C" fn());
    black_box(occam_flow_alloc_root as unsafe extern "C" fn());
    black_box(occam_flow_lazy_frame as unsafe extern "C" fn());
    black_box(occam_flow_lazy_frame_vcall as unsafe extern "C" fn() -> u32);
    black_box(GetTickCount as unsafe extern "system" fn() -> u32);
    black_box(Sleep as unsafe extern "system" fn(u32));
    let opts = OpenOptions {
        db: Some(tmp()),
        ..Default::default()
    };
    BUILD.call_once(|| {
        let _ = std::fs::remove_dir_all(tmp());
        BinDb::open(std::env::current_exe().unwrap(), &opts).unwrap();
    });
    BinDb::open(std::env::current_exe().unwrap(), &opts).unwrap()
}

#[test]
fn fixtures_behave() {
    unsafe {
        assert_eq!(occam_flow_switch(1), 11);
        assert_eq!(occam_flow_switch(7), 0);
        let got: Vec<u32> = (0..6).map(|n| occam_flow_msvc_switch(n)).collect();
        assert_eq!(got, [20, 21, 20, 21, 21, 0]);
        let got: Vec<u32> = (0..4).map(|n| occam_flow_msvc_text_switch(n)).collect();
        assert_eq!(got, [30, 31, 32, 0]);
        let mut obj = 0usize;
        occam_flow_ctor(&mut obj);
        assert_eq!(occam_flow_vcall(&mut obj), 2);
        assert!((occam_flow_float() - 0.9 / 1600.0).abs() < 1e-7);
        occam_flow_lazy_frame();
        assert_eq!(occam_flow_lazy_frame_vcall(), 41);
    }
}

#[test]
fn switch_tables_are_decoded_with_their_bound() {
    let db = db();
    let f = db.resolve("occam_flow_switch").unwrap();
    let (entries, bounded, base): (u32, bool, String) = db
        .conn
        .query_row(
            "SELECT entries, bounded, base FROM jump_tables WHERE func_rva=?1",
            [f],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!((entries, bounded, base.as_str()), (3, true, "table"));
    let cases: Vec<u32> = db
        .conn
        .prepare("SELECT to_rva FROM xrefs WHERE kind='case' AND from_func=?1 ORDER BY to_rva")
        .unwrap()
        .query_map([f], |r| r.get(0))
        .unwrap()
        .flatten()
        .collect();
    assert_eq!(cases.len(), 3);
    let d = occam_bin::disassemble(&db, f, &Default::default()).unwrap();
    let notes: Vec<&str> = d
        .instructions
        .iter()
        .filter_map(|i| i.annotation.as_deref())
        .collect();
    assert!(
        notes.iter().any(|n| n.contains("switch: 3 entries")),
        "{notes:?}"
    );
    assert!(
        notes.iter().any(|n| n.starts_with("case 1 of switch")),
        "{notes:?}"
    );
}

#[test]
fn msvc_image_relative_tables_are_decoded_through_their_index_table() {
    let db = db();
    let f = db.resolve("occam_flow_msvc_switch").unwrap();
    let jmp = db.resolve("occam_flow_msvc_jmp").unwrap();
    let (j, entries, bounded, base, idx): (u32, u32, bool, String, Option<u32>) = db
        .conn
        .query_row(
            "SELECT jmp_rva, entries, bounded, base, index_table_rva FROM jump_tables WHERE func_rva=?1",
            [f],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    assert_eq!(
        (j, entries, bounded, base.as_str()),
        (jmp, 2, true, "image")
    );
    assert!(idx.is_some(), "the byte index table is recorded");
    let c0 = db.resolve("occam_flow_msvc_c0").unwrap();
    let c1 = db.resolve("occam_flow_msvc_c1").unwrap();
    // What the IR lifter is handed: the cases in table order.
    assert_eq!(db.switch_targets(jmp), Some(vec![c0, c1]));
    let cases: Vec<u32> = db
        .conn
        .prepare("SELECT to_rva FROM xrefs WHERE kind='case' AND from_rva=?1 ORDER BY to_rva")
        .unwrap()
        .query_map([jmp], |r| r.get(0))
        .unwrap()
        .flatten()
        .collect();
    assert_eq!(cases, [c0, c1]);
}

#[test]
fn msvc_tables_in_text_keep_their_zero_entries() {
    let db = db();
    let jmp = db.resolve("occam_flow_msvc_text_jmp").unwrap();
    let table = db.resolve("occam_flow_msvc_text_table").unwrap();
    assert!(db.pe.is_exec_rva(table), "the fixture's table is in .text");
    let (t, entries, bounded, base): (u32, u32, bool, String) = db
        .conn
        .query_row(
            "SELECT table_rva, entries, bounded, base FROM jump_tables WHERE jmp_rva=?1",
            [jmp],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(
        (t, entries, bounded, base.as_str()),
        (table, 3, true, "image")
    );
    let c0 = db.resolve("occam_flow_msvc_text_c0").unwrap();
    let c2 = db.resolve("occam_flow_msvc_text_c2").unwrap();
    assert_eq!(db.switch_targets(jmp), Some(vec![c0, c2]));
    // Case numbers stay table positions across the zero entry.
    let f = db.resolve("occam_flow_msvc_text_switch").unwrap();
    let d = occam_bin::disassemble(&db, f, &Default::default()).unwrap();
    let notes: Vec<&str> = d
        .instructions
        .iter()
        .filter_map(|i| i.annotation.as_deref())
        .collect();
    assert!(
        notes.iter().any(|n| n.starts_with("case 2 of switch")),
        "{notes:?}"
    );
}

#[test]
fn stripped_vtables_come_from_their_installs() {
    let db = db();
    let vt = db.resolve("occam_flow_vtbl").unwrap();
    let (slots, source): (u32, String) = db
        .conn
        .query_row(
            "SELECT slots, source FROM vtables WHERE rva=?1",
            [vt],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((slots, source.as_str()), (2, "stripped"));
    let ctor = db.resolve("occam_flow_ctor").unwrap();
    let installs = db.vtable_installs(vt).unwrap();
    assert_eq!(installs.len(), 1, "{installs:?}");
    assert_eq!(
        (installs[0].func_rva, installs[0].object.as_str()),
        (ctor, "[rcx]")
    );
    let vf1 = db.resolve("occam_flow_vf1").unwrap();
    let t = db.slot_of(vt, 1).unwrap().unwrap();
    assert_eq!(t.func_rva, vf1);
    assert!(
        db.slot_targets(1)
            .unwrap()
            .iter()
            .any(|s| s.vtable_rva == vt)
    );
    let vcall = db.resolve("occam_flow_vcall").unwrap();
    let (sites, _) = db.icall_sites(8, 10_000).unwrap();
    let site = sites
        .iter()
        .find(|s| s.func_rva == vcall)
        .expect("the vcall is indexed by its slot offset");
    assert_eq!((site.kind.as_str(), site.base.as_str()), ("jmp", "rax"));
}

#[test]
fn float_constants_are_typed_and_not_strings() {
    let db = db();
    let c = db.resolve("occam_flow_f09").unwrap();
    let n: i64 = db
        .conn
        .query_row("SELECT count(*) FROM strings WHERE rva=?1", [c], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(n, 0, "0.9f indexed as the string \"fff?\"");
    let f = db.resolve("occam_flow_float").unwrap();
    let d = occam_bin::disassemble(&db, f, &Default::default()).unwrap();
    let notes: Vec<&str> = d
        .instructions
        .iter()
        .filter_map(|i| i.annotation.as_deref())
        .collect();
    assert!(notes.iter().any(|n| n.starts_with("f32 0.9")), "{notes:?}");
    assert!(
        notes.iter().any(|n| n.contains("(1/1600)")),
        "reciprocal shown: {notes:?}"
    );
}

#[test]
fn around_aligns_to_the_instruction_holding_the_site() {
    let db = db();
    let f = db.resolve("occam_flow_switch").unwrap();
    // `cmp ecx, 2` is 3 bytes: f+1 is inside it.
    let r = occam_bin::disassemble_around(&db, f + 1, 2).unwrap();
    assert_eq!(r.site_insn_rva, Some(f));
    assert_eq!(r.instructions[0].rva, f);
    assert!(r.instructions.len() >= 3);
    let mid = f + 5; // `ja` at f+3 (2 bytes), `mov eax, ecx` at f+5
    let r = occam_bin::disassemble_around(&db, mid, 1).unwrap();
    assert_eq!(r.site_insn_rva, Some(mid));
    assert_eq!(r.instructions[0].rva, f + 3);
}

#[test]
fn deps_report_tls_globals_and_indirect_calls_with_their_path() {
    let db = db();
    let root = db.resolve("occam_flow_deps_root").unwrap();
    let r = db.deps(root, &DepsOptions::default()).unwrap();
    assert_eq!(r.functions.len(), 2);
    assert!(!r.self_contained);
    assert_eq!(r.tls.len(), 1);
    assert!(r.tls[0].detail.contains("TLS array"));
    assert!(
        r.tls[0]
            .path
            .last()
            .unwrap()
            .ends_with("occam_flow_deps_leaf")
    );
    assert_eq!(r.indirect.len(), 1);
    assert_eq!(r.imports.len(), 1, "{:?}", r.imports);
    assert_eq!(
        (r.imports[0].dll.as_deref(), r.imports[0].name.as_deref()),
        (Some("KERNEL32.dll"), Some("GetTickCount"))
    );
    let g = db.resolve("OCCAM_FLOW_STATE").unwrap();
    assert!(r.globals.iter().any(|x| x.rva == g && x.writes == 1));
    let leaf = db.resolve("occam_flow_deps_leaf").unwrap();
    let r = db
        .deps(
            root,
            &DepsOptions {
                stop: vec![leaf],
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!((r.functions.len(), r.stopped.len()), (1, 1));
}

#[test]
fn deps_list_the_strings_the_closure_references() {
    let db = db();
    let root = db.resolve("occam_flow_deps_root").unwrap();
    let r = db.deps(root, &DepsOptions::default()).unwrap();
    let texts: Vec<(&str, u32)> = r
        .strings
        .iter()
        .map(|s| (s.text.as_str(), s.depth))
        .collect();
    assert!(
        texts.contains(&("\"occam-flow-deps-label\"", 1)),
        "{texts:?}"
    );
    assert!(texts.contains(&("\"Hello\"", 1)), "{texts:?}");
    assert!(texts.contains(&("\"abc\"", 1)), "{texts:?}");
    assert!(texts.contains(&("\"%s%s\"", 1)), "{texts:?}");
    assert_eq!(texts.len(), 4, "the GUID is no string: {texts:?}");
}

#[test]
fn short_unterminated_runs_are_strings_only_as_format_pieces() {
    let db = db();
    let count = |rva: u32| -> i64 {
        db.conn
            .query_row("SELECT count(*) FROM strings WHERE rva=?1", [rva], |r| {
                r.get(0)
            })
            .unwrap()
    };
    let guid = db.resolve("occam_flow_guid").unwrap();
    assert_eq!(count(guid), 0, "a referenced GUID indexed as text");
    let piece = db.resolve("occam_flow_piece").unwrap();
    assert_eq!(
        count(piece + 1),
        1,
        "the format_args! piece after its length byte"
    );
    assert_eq!(count(db.resolve("occam_flow_short").unwrap()), 1);
    assert_eq!(
        count(db.resolve("occam_flow_utf8").unwrap()),
        1,
        "text up to UTF-8"
    );
}

#[test]
fn rtti_vtables_end_where_code_takes_a_later_address() {
    let db = db();
    let vt = db.resolve("occam_flow_rtti_vtbl").unwrap();
    let (class, slots, source): (String, u32, String) = db
        .conn
        .query_row(
            "SELECT class, slots, source FROM vtables WHERE rva=?1",
            [vt],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        (class.as_str(), slots, source.as_str()),
        ("OccamFlowRtti", 2, "rtti")
    );
}

#[test]
fn xrefs_tell_one_operand_reads_from_writes() {
    let db = db();
    let g = db.resolve("OCCAM_FLOW_STATE").unwrap();
    let kind = |at: &str| -> String {
        let from = db.resolve(at).unwrap();
        db.conn
            .query_row(
                "SELECT kind FROM xrefs WHERE from_rva=?1 AND to_rva=?2",
                [from, g],
                |r| r.get(0),
            )
            .unwrap()
    };
    assert_eq!(kind("occam_flow_rw_div"), "read");
    assert_eq!(kind("occam_flow_rw_inc"), "write");
}

#[test]
fn deps_tell_global_reads_from_writes_by_operand_access() {
    let db = db();
    let f = db.resolve("occam_flow_rw").unwrap();
    let g = db.resolve("OCCAM_FLOW_STATE").unwrap();
    let r = db.deps(f, &DepsOptions::default()).unwrap();
    let u = r.globals.iter().find(|x| x.rva == g).expect("the global");
    assert_eq!((u.reads, u.writes), (1, 1), "div reads, inc writes: {u:?}");
}

#[test]
fn deps_filters_imports_by_dll() {
    let db = db();
    let root = db.resolve("occam_flow_deps_root").unwrap();
    let r = db.deps(root, &DepsOptions::default()).unwrap();
    let kept = |dll: &[&str], exclude: &[&str]| {
        let mut r = r.clone();
        let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        r.filter_dlls(&v(dll), &v(exclude));
        assert!(
            !r.self_contained,
            "filters leave the closure's verdict alone"
        );
        r.imports.len()
    };
    assert_eq!(kept(&[], &[]), 1);
    assert_eq!(kept(&["kernel"], &[]), 1);
    assert_eq!(kept(&["user32", "xmem"], &[]), 0);
    assert_eq!(kept(&[], &["KERNEL32"]), 0);
}

#[test]
fn paths_cross_vtable_installs_and_taken_addresses_when_asked() {
    let db = db();
    let reach = db.resolve("occam_flow_reach").unwrap();
    let vf1 = db.resolve("occam_flow_vf1").unwrap();
    let cb = db.resolve("occam_flow_cb").unwrap();
    let ctor = db.resolve("occam_flow_ctor").unwrap();
    let calls = EdgeOptions::default();
    assert!(db.path(reach, vf1, 8, 10_000, &calls).unwrap().is_none());
    assert!(db.path(reach, cb, 8, 10_000, &calls).unwrap().is_none());

    let vt = EdgeOptions {
        vtables: true,
        ..Default::default()
    };
    let vcall = db.resolve("occam_flow_vcall").unwrap();
    let p = db
        .path(reach, vf1, 8, 10_000, &vt)
        .unwrap()
        .expect("through the virtual call into the installed vtable");
    let hops: Vec<(u32, Option<&str>)> = p.iter().map(|n| (n.rva, n.via.as_deref())).collect();
    assert_eq!(hops[..2], [(reach, None), (vcall, Some("call"))]);
    assert_eq!(hops[2].0, vf1);
    let via = hops[2].1.unwrap();
    assert!(
        via.starts_with("vtable occam_flow_vtbl+0x8 at occam_flow_vcall+0x")
            && via.ends_with(", installed by occam_flow_ctor"),
        "{hops:?}"
    );
    // The constructor alone dispatches nothing, and slot 0 is never called.
    assert!(db.path(ctor, vf1, 8, 10_000, &vt).unwrap().is_none());
    let vf0 = db.resolve("occam_flow_vf0").unwrap();
    assert!(db.path(reach, vf0, 8, 10_000, &vt).unwrap().is_none());
    // Nor does the call site alone, with no vtable installed on the way.
    assert!(db.path(vcall, vf1, 8, 10_000, &vt).unwrap().is_none());
    assert!(db.path(reach, cb, 8, 10_000, &vt).unwrap().is_none());

    let refs = EdgeOptions {
        data_refs: true,
        ..Default::default()
    };
    let p = db
        .path(reach, cb, 8, 10_000, &refs)
        .unwrap()
        .expect("through the lea");
    assert_eq!(p.last().unwrap().via.as_deref(), Some("lea"));

    // A stopped function is never expanded: its installs make nothing live.
    let stopped = EdgeOptions {
        vtables: true,
        stop: [ctor].into(),
        ..Default::default()
    };
    assert!(db.path(reach, vf1, 8, 10_000, &stopped).unwrap().is_none());

    // The same edges in the graph, both ways.
    let g = db
        .graph(reach, 2, occam_bin::Direction::Callees, true, 100, &vt)
        .unwrap();
    assert!(
        g.edges
            .iter()
            .any(|e| e.from == ctor && e.to == vf1 && e.kind == "vtable")
    );
    let up = db
        .graph(cb, 1, occam_bin::Direction::Callers, true, 100, &refs)
        .unwrap();
    let reg = db.resolve("occam_flow_register").unwrap();
    assert!(
        up.edges
            .iter()
            .any(|e| e.from == reg && e.to == cb && e.kind == "lea")
    );
}

#[test]
fn impact_lists_what_only_the_cut_sets() {
    let db = db();
    let init = db.resolve("occam_flow_cut_init").unwrap();
    let helper = db.resolve("occam_flow_cut_helper").unwrap();
    let r = db.impact(&[init], &ImpactOptions::default()).unwrap();
    assert!(
        r.cut.iter().any(|f| f.rva == helper && !f.given),
        "the helper only the init calls is cut too: {:?}",
        r.cut
    );
    let global = |r: &occam_bin::ImpactReport, name: &str| {
        let rva = db.resolve(name).unwrap();
        r.globals.iter().find(|g| g.rva == rva).cloned()
    };
    let has = |flags: &[String], f: &str| flags.iter().any(|x| x == f);

    // Reset writes the flag 0 too, but only the cut writes the 1 the waiter sleeps for.
    let ready = global(&r, "OCCAM_FLOW_READY").expect("the flag only the cut sets to 1");
    assert!(!ready.exclusive);
    assert_eq!(ready.only_cut_values, [1]);
    let wait = &ready.reads[0];
    assert!(has(&wait.flags, "wait_loop"), "{wait:?}");
    assert!(has(&wait.flags, "needs_cut_value"), "{wait:?}");
    assert_eq!(
        (wait.compared, wait.waits.as_slice()),
        (Some(1), &["Sleep".to_string()][..])
    );

    // Reset zeroes the pointer, which leaves it as null as before.
    let ptr = global(&r, "OCCAM_FLOW_PTR").expect("the pointer only the cut sets nonzero");
    assert!(!ptr.exclusive && ptr.zeroed_outside, "{ptr:?}");
    assert!(has(&ptr.reads[0].flags, "null_pointer"), "{:?}", ptr.reads);
    // The readers that check it for null, through a copy or before the load, are not flagged.
    for f in ["occam_flow_ptr_copy_checked", "occam_flow_ptr_pre_checked"] {
        let f = db.resolve(f).unwrap();
        let loads: Vec<_> = ptr
            .reads
            .iter()
            .filter(|x| x.func_rva == f && x.insn.starts_with("mov"))
            .collect();
        assert!(
            loads.len() == 1
                && has(&loads[0].flags, "null_checked")
                && !has(&loads[0].flags, "null_pointer"),
            "{:?}",
            ptr.reads
        );
    }

    assert!(
        global(&r, "OCCAM_FLOW_HELPER").is_some(),
        "set by the helper"
    );
    let shared = global(&r, "OCCAM_FLOW_SHARED").expect("reset only clears it");
    assert!(
        shared.non_zero_exclusive && shared.zeroed_outside,
        "{shared:?}"
    );

    let exact = db
        .impact(
            &[init],
            &ImpactOptions {
                exact: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(exact.cut.len(), 1);
    assert!(global(&exact, "OCCAM_FLOW_HELPER").is_none());

    // Where the cut's writers sit: init itself, and the helper one call below it.
    let g = global(&r, "OCCAM_FLOW_READY").unwrap();
    assert_eq!((g.depth, g.paths), (0, 1), "{g:?}");
    let g = global(&r, "OCCAM_FLOW_HELPER").unwrap();
    assert_eq!((g.depth, g.paths, g.references), (1, 1, 1), "{g:?}");

    // A `--stop` helper is neither cut nor reported as unset.
    for reach in [None, Some(3)] {
        let r = db
            .impact(
                &[init],
                &ImpactOptions {
                    reach,
                    stop: vec![helper],
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(r.cut.iter().all(|f| f.rva != helper), "{:?}", r.cut);
        assert!(global(&r, "OCCAM_FLOW_HELPER").is_none());
        let s = &r.skipped[0];
        assert_eq!((s.rva, s.references), (helper, 1));
    }
}

#[test]
fn impact_lists_globals_the_rest_only_clears() {
    let db = db();
    let init = db.resolve("occam_flow_nz_init").unwrap();
    let r = db.impact(&[init], &ImpactOptions::default()).unwrap();
    let global = |name: &str| {
        let rva = db.resolve(&format!("OCCAM_FLOW_NZ_{name}")).unwrap();
        r.globals.iter().find(|g| g.rva == rva)
    };
    // Cleared outside, and only read there without a dereference.
    for name in ["PTR", "AND", "XMM", "XCHG"] {
        let g = global(name).unwrap_or_else(|| panic!("{name}: {:?}", r.globals));
        assert!(
            !g.exclusive && g.non_zero_exclusive && g.zeroed_outside && !g.indexed_outside,
            "{g:?}"
        );
        assert_eq!(g.total_reads, 1, "{g:?}");
    }
    // An indexed store outside starting at a global the cut sets directly may miss it.
    let g = global("INDEXED").expect("only aliased by an indexed write");
    assert!(
        !g.exclusive && g.non_zero_exclusive && !g.zeroed_outside && g.indexed_outside,
        "{g:?}"
    );
    // Set outside too, a table both fill by index, and one the cut never sets nonzero.
    for name in ["BOTH", "TABLE", "ZERO"] {
        assert!(global(name).is_none(), "{name}: {:?}", global(name));
    }
    assert_eq!(r.shared, 3);
}

#[test]
fn impact_follows_pointers_into_an_objects_fields() {
    let db = db();
    let cut = db.resolve("occam_flow_cut_obj").unwrap();
    let obj = db.resolve("OCCAM_FLOW_OBJ").unwrap();
    let r = db.impact(&[cut], &ImpactOptions::default()).unwrap();
    let at = |off: u32| r.globals.iter().find(|g| g.rva == obj + off);
    let has = |flags: &[String], f: &str| flags.iter().any(|x| x == f);

    // +8, written through the `lea` pointer, read as one byte and compared with 3.
    let f8 = at(8).expect("+8, written through a pointer the cut computes");
    assert_eq!((f8.size, f8.only_cut_values.as_slice()), (4, &[3][..]));
    assert!(f8.writes[0].contains("(pointer from"), "{:?}", f8.writes);
    assert!(has(&f8.reads[0].flags, "needs_cut_value"), "{:?}", f8.reads);

    // +16, written by the setter the cut passes the pointer to, read through a pointer.
    let f16 = at(16).expect("+16, written through the pointer passed to the setter");
    let read = &f16.reads[0];
    assert!(read.via.is_some(), "{read:?}");
    assert!(has(&read.flags, "null_pointer"), "{read:?}");

    // +24: the reset's clear through the getter's return is seen as a write of 0.
    let f24 = at(24).expect("+24, which the rest only clears");
    assert!(f24.non_zero_exclusive && f24.zeroed_outside, "{f24:?}");
}

#[test]
fn reachable_follows_function_pointers_stored_in_globals() {
    let db = db();
    let name = |n: &str| db.resolve(n).unwrap();
    let r = db
        .reachable(
            name("occam_flow_gcb_call"),
            &[
                name("occam_flow_gcb_target"),
                name("occam_flow_gcb_target2"),
            ],
            4,
            10_000,
            &Default::default(),
        )
        .unwrap();
    for t in &r {
        assert_eq!(t.how, "global", "{t:?}");
        assert_eq!(t.path.as_ref().unwrap().len(), 2, "{t:?}");
    }
}

#[test]
fn field_scan_finds_one_base_with_every_displacement() {
    let db = db();
    let f = db.resolve("occam_flow_fields").unwrap();
    let scan = |disps, limit| {
        db.field_scan(&FieldScanOptions {
            disps,
            base: None,
            funcs: vec![f],
            access: None,
            limit,
        })
        .unwrap()
    };
    let r = scan(vec![(0xc, Some(2)), (0x18, Some(8))], 10);
    assert_eq!((r.total, r.truncated), (1, false), "{r:?}");
    let m = &r.matches[0];
    assert_eq!(m.base, "rcx");
    assert_eq!(m.accesses.len(), 2, "{m:?}");
    let word = m.accesses.iter().find(|a| a.disp == 0xc).unwrap();
    assert_eq!((word.width, word.mask, word.deref), (2, Some(0xfff), false));
    let ptr = m.accesses.iter().find(|a| a.disp == 0x18).unwrap();
    assert_eq!(
        (ptr.width, ptr.access.as_str(), ptr.deref),
        (8, "read", true)
    );
    // A width that doesn't match finds nothing.
    assert_eq!(scan(vec![(0xc, Some(4)), (0x18, None)], 10).total, 0);
    // A limit below the total says so.
    let r = scan(vec![(0xc, Some(2)), (0x18, Some(8))], 0);
    assert_eq!((r.total, r.truncated, r.matches.len()), (1, true, 0));
}

#[test]
fn field_scan_counts_indexed_accesses() {
    let db = db();
    let f = db.resolve("occam_flow_fields_indexed").unwrap();
    let scan = |disps| {
        db.field_scan(&FieldScanOptions {
            disps,
            base: None,
            funcs: vec![f],
            access: None,
            limit: 10,
        })
        .unwrap()
    };
    let r = scan(vec![(0xb0, None), (0xb4, None), (0xc0, None), (0x8, None)]);
    let m = r
        .matches
        .iter()
        .find(|m| m.base == "rcx")
        .unwrap_or_else(|| panic!("{r:?}"));
    let index = |d: i64| {
        m.accesses
            .iter()
            .find(|a| a.disp == d)
            .unwrap()
            .index
            .clone()
    };
    assert_eq!(index(0xb0).as_deref(), Some("rax"));
    assert_eq!(index(0xb4).as_deref(), Some("rax"));
    assert_eq!(index(0xc0).as_deref(), Some("rax*4"));
    assert_eq!(index(0x8), None);
    // A scaled index register is no object.
    assert!(
        scan(vec![(0xc0, None)])
            .matches
            .iter()
            .all(|m| m.base == "rcx")
    );
}

#[test]
fn references_count_uses_through_stored_function_pointers() {
    let db = db();
    // Each is taken by the installer and called through a global by the caller: one stored
    // directly, one through a setter.
    for name in ["occam_flow_gcb_target", "occam_flow_gcb_target2"] {
        let f = db.resolve(name).unwrap();
        assert_eq!(db.references(f).unwrap(), 2, "{name}");
    }
}

#[test]
fn vcall_sources_follow_objects_through_fields_returns_and_arguments() {
    let db = db();
    let g = db.resolve("OCCAM_FLOW_IFACE").unwrap();
    let run = |slot| {
        db.vcall_sources(&SourceOptions {
            globals: vec![g],
            slot,
            depth: 3,
            limit: 50,
            ..Default::default()
        })
        .unwrap()
    };
    let r = run(None);
    let found = |object: &str, slot: i64| {
        r.calls
            .iter()
            .any(|c| c.object == object && c.slot == slot && c.vptr == 0)
    };
    assert!(found("[OCCAM_FLOW_IFACE]", 0x18), "{:#?}", r.calls);
    assert!(found("[[OCCAM_FLOW_IFACE]+0x8]", 0x28), "{:#?}", r.calls);
    assert!(found("[[OCCAM_FLOW_IFACE]+0x40]", 0x20), "{:#?}", r.calls);
    assert_eq!(run(Some(0x18)).total, 1);
}

#[test]
fn deps_count_declared_allocators() {
    let db = db();
    let root = db.resolve("occam_flow_alloc_root").unwrap();
    let alloc = db.resolve("occam_flow_alloc_fn").unwrap();
    let allocators = || db.deps(root, &DepsOptions::default()).unwrap().allocators;
    assert!(allocators().is_empty());
    db.set_role(alloc, "allocator", true).unwrap();
    let declared = allocators();
    db.set_role(alloc, "allocator", false).unwrap();
    assert_eq!(declared.len(), 1, "{declared:?}");
    assert!(db.with_role("allocator").unwrap().is_empty());
}

#[test]
fn reachable_tells_direct_calls_from_vtables_and_callbacks() {
    let db = db();
    let name = |n: &str| db.resolve(n).unwrap();
    let (reach, ctor, vf1, cb) = (
        name("occam_flow_reach"),
        name("occam_flow_ctor"),
        name("occam_flow_vf1"),
        name("occam_flow_cb"),
    );
    let none = name("occam_flow_switch");
    let r = db
        .reachable(
            reach,
            &[ctor, vf1, cb, none],
            8,
            10_000,
            &Default::default(),
        )
        .unwrap();
    let how: Vec<(u32, &str)> = r.iter().map(|t| (t.to, t.how.as_str())).collect();
    assert_eq!(
        how,
        [
            (ctor, "direct"),
            (vf1, "vtable"),
            (cb, "callback"),
            (none, "none")
        ]
    );
    assert_eq!(
        r[2].path.as_ref().unwrap().last().unwrap().via.as_deref(),
        Some("lea")
    );
}

#[test]
fn reachable_does_not_call_the_methods_a_lazy_constructor_installs() {
    let db = db();
    let name = |n: &str| db.resolve(n).unwrap();
    let (m0, m1) = (name("occam_flow_lazy_m0"), name("occam_flow_lazy_m1"));
    let how = |from: &str| -> Vec<(u32, String)> {
        db.reachable(name(from), &[m0, m1], 10, 10_000, &Default::default())
            .unwrap()
            .into_iter()
            .map(|t| (t.to, t.how))
            .collect()
    };
    // Taking the instance constructs it once but calls none of its methods.
    assert_eq!(
        how("occam_flow_lazy_frame"),
        [(m0, "none".into()), (m1, "none".into())]
    );
    // A virtual call through slot 1 reaches that slot only, though it is expanded before the
    // constructor two calls below makes the vtable live.
    assert_eq!(
        how("occam_flow_lazy_frame_vcall"),
        [(m0, "none".into()), (m1, "vtable".into())]
    );
    let r = db
        .reachable(
            name("occam_flow_lazy_frame_vcall"),
            &[m1],
            10,
            10_000,
            &Default::default(),
        )
        .unwrap();
    let p = r[0].path.as_ref().unwrap();
    assert_eq!(p.len(), 2, "{p:?}");
    let via = p[1].via.as_deref().unwrap();
    assert!(
        via.starts_with("vtable occam_flow_lazy_vtbl+0x8 at occam_flow_lazy_frame_vcall+0x")
            && via.ends_with(", installed by occam_flow_lazy_ctor"),
        "{via}"
    );
    // The graph still shows what the constructor installs.
    let g = db
        .graph(
            name("occam_flow_lazy_ctor"),
            1,
            occam_bin::Direction::Callees,
            true,
            100,
            &EdgeOptions {
                vtables: true,
                ..Default::default()
            },
        )
        .unwrap();
    for m in [m0, m1] {
        assert!(
            g.edges.iter().any(|e| e.to == m && e.kind == "vtable"),
            "{g:?}"
        );
    }
}

#[test]
fn xrefs_via_base_find_field_accesses_through_a_register() {
    let db = db();
    let obj = db.resolve("OCCAM_FLOW_OBJ").unwrap();
    let cut = db.resolve("occam_flow_cut_obj").unwrap();
    let (plain, _) = db.xrefs_to(obj + 8, 100).unwrap();
    assert!(plain.iter().all(|h| h.func_rva != Some(cut)), "{plain:?}");
    let hits = db.xrefs_via_base(obj + 8, 0x100, None).unwrap();
    let h = hits
        .iter()
        .find(|h| h.func_rva == Some(cut))
        .unwrap_or_else(|| panic!("{hits:?}"));
    assert_eq!(h.kind, "write");
    assert_eq!(h.base.as_deref(), Some("&OCCAM_FLOW_OBJ+0x8"));
    // The direct write of +24 is an indexed reference, not repeated.
    let hits = db.xrefs_via_base(obj + 24, 0x100, None).unwrap();
    assert!(hits.iter().all(|h| h.func_rva != Some(cut)), "{hits:?}");
}

#[test]
fn reads_judge_every_reader_of_one_global() {
    let db = db();
    let ptr = db.resolve("OCCAM_FLOW_PTR").unwrap();
    let f = |n: &str| db.resolve(n).unwrap();
    let r = db.reads(ptr, 8, 50, None).unwrap();
    let writers: Vec<(u32, Option<u64>)> = r.writes.iter().map(|w| (w.func_rva, w.value)).collect();
    assert!(
        writers.contains(&(f("occam_flow_cut_init"), None)),
        "{writers:?}"
    );
    assert!(
        writers.contains(&(f("occam_flow_cut_reset"), Some(0))),
        "{writers:?}"
    );
    let flags = |func: u32| -> Vec<String> {
        r.reads
            .iter()
            .filter(|x| x.func_rva == func)
            .flat_map(|x| x.flags.clone())
            .collect()
    };
    let calls: Vec<_> = r
        .reads
        .iter()
        .filter(|x| x.func_rva == f("occam_flow_use_ptr"))
        .collect();
    assert_eq!(calls.len(), 2);
    assert!(calls.iter().all(|x| x.via.is_some()));
    assert!(calls[0].flags.contains(&"null_pointer".into()));
    assert!(calls[1].flags.contains(&"null_checked".into()));
    assert!(!calls[1].flags.contains(&"null_pointer".into()));
    let waiter = flags(f("occam_flow_cut_waiter"));
    assert!(
        waiter.contains(&"pointer".into()) && waiter.contains(&"null_pointer".into()),
        "{waiter:?}"
    );
    for checked in ["occam_flow_ptr_copy_checked", "occam_flow_ptr_pre_checked"] {
        let fl = flags(f(checked));
        assert!(
            fl.contains(&"null_checked".into()) && !fl.contains(&"null_pointer".into()),
            "{checked}: {fl:?}"
        );
    }
    assert_eq!(r.total_reads, r.reads.len());
    // The riskiest read comes first.
    assert!(r.reads[0].flags.contains(&"null_pointer".into()));
}

#[test]
fn path_ends_at_a_global_through_its_accessor() {
    let db = db();
    let init = db.resolve("occam_flow_cut_init").unwrap();
    let helper = db.resolve("occam_flow_cut_helper").unwrap();
    let g = db.resolve("OCCAM_FLOW_HELPER").unwrap();
    let eo = EdgeOptions::default();
    let p = db.path(init, g, 5, 10_000, &eo).unwrap().expect("path");
    let rvas: Vec<u32> = p.iter().map(|n| n.rva).collect();
    assert_eq!(rvas, [init, helper, g]);
    assert_eq!(p[2].kind, "data");
    assert!(
        p[2].via.as_deref().unwrap().starts_with("write at "),
        "{p:?}"
    );
    // One hop short of the global.
    assert!(db.path(init, g, 1, 10_000, &eo).unwrap().is_none());
}

#[test]
fn field_scan_keeps_only_reads_or_writes() {
    let db = db();
    let f = db.resolve("occam_flow_fields_rw").unwrap();
    let scan = |disps: Vec<(i64, Option<u32>)>, access| {
        let r = db
            .field_scan(&FieldScanOptions {
                disps,
                base: None,
                funcs: vec![f],
                access,
                limit: 10,
            })
            .unwrap();
        let mut got: Vec<(String, String)> = r
            .matches
            .iter()
            .flat_map(|m| {
                m.accesses
                    .iter()
                    .map(|a| (m.base.clone(), a.access.clone()))
            })
            .collect();
        got.sort();
        (got, r.accesses)
    };
    let pair = |b: &str, a: &str| (b.to_string(), a.to_string());
    let (all, n) = scan(vec![(0x194, None)], None);
    assert_eq!(
        all,
        [
            pair("rcx", "address"),
            pair("rcx", "address"),
            pair("rcx", "read"),
            pair("rcx", "read"),
            pair("rcx", "read_write"),
            pair("rdx", "write"),
        ]
    );
    assert_eq!(n, 6);
    assert_eq!(
        scan(vec![(0x194, None)], Some(AccessFilter::Reads)).0,
        [
            pair("rcx", "read"),
            pair("rcx", "read"),
            pair("rcx", "read_write")
        ]
    );
    assert_eq!(
        scan(vec![(0x194, None)], Some(AccessFilter::Writes)).0,
        [pair("rcx", "read_write"), pair("rdx", "write")]
    );
    // Every displacement must be accessed that way through the same base.
    assert_eq!(
        scan(vec![(0x194, None), (0x8, None)], Some(AccessFilter::Writes)).0,
        [pair("rcx", "read_write"), pair("rcx", "write")]
    );
    assert!(
        scan(vec![(0x194, None), (0x8, None)], Some(AccessFilter::Reads))
            .0
            .is_empty()
    );
}
