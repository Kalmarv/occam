//! End-to-end tests of the index and its queries, on this test binary (whose marker functions
//! below give known calls, strings, constants and struct layouts) and, for MSVC RTTI, on the
//! system's `msvcp140.dll` (read-only).

use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::sync::Once;

use occam_bin::{
    Annotation, BinDb, Direction, Layout, LayoutOptions, LayoutRoot, LoadOptions, OpenOptions,
    PeBinary, StructAccessOptions, parse_field_spec,
};

#[repr(C)]
pub struct Marked {
    pub id: u32,
    pub speed: f32,
    pub total: u64,
}

/// # Safety
/// `p` points to a writable `Marked`.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn occam_test_touch(p: *mut Marked) {
    unsafe {
        (*p).id = black_box(7);
        (*p).speed = black_box((*p).speed * 2.0);
        if (*p).id == 0x1234 {
            (*p).total = 0;
        }
        (*p).total += black_box(1);
    }
}

/// Stores the pointer and passes it on: both make a shallow walk incomplete.
///
/// # Safety
/// `p` points to a writable `Marked` and `sink` to a writable pointer.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn occam_test_escape(p: *mut Marked, sink: *mut *mut Marked) {
    unsafe {
        (*p).id = black_box(1);
        *sink = p;
        occam_test_touch(p);
    }
}

/// A singleton: set by one function, read by two (one passes it on to a storing callee).
#[unsafe(no_mangle)]
pub static mut OCCAM_TEST_GLOBAL: *mut Marked = std::ptr::null_mut();
/// Read by one function only, never written or address-taken: a closed world.
#[unsafe(no_mangle)]
pub static mut OCCAM_TEST_CLEAN: *mut Marked = std::ptr::null_mut();
/// Read once, through `cmovne`.
#[unsafe(no_mangle)]
pub static mut OCCAM_TEST_CMOVG: *mut Marked = std::ptr::null_mut();
/// The jump slot of `occam_test_thunk_out` (stands in for an import slot).
#[unsafe(no_mangle)]
pub static mut OCCAM_TEST_SLOT: usize = 0;

/// Two magic-tagged records `{magic, u16 id, cstr name}` for typed data reads.
#[unsafe(no_mangle)]
pub static OCCAM_TEST_RECORDS: [u8; 21] = *b"OcR\x7f\x01\x00alpha\0OcR\x7f\x02\x00be\0";

/// Large enough that its end lies in `.data`'s uninitialized (`.bss`) tail.
#[unsafe(no_mangle)]
pub static mut OCCAM_TEST_BSS: [u8; 0x10000] = [0; 0x10000];

// Exact code (no debug-build checks): readers and a writer of the global pointers, thunks
// (one into a function, one through a data slot like an import thunk) and a tail call
// through the object (`jmp [rcx+0x10]`).
std::arch::global_asm!(
    ".globl occam_test_global_set",
    ".p2align 4",
    "occam_test_global_set:",
    "mov qword ptr [rip + OCCAM_TEST_GLOBAL], rcx",
    "ret",
    // speed = (*G).speed, or 0.0 for a null G
    ".globl occam_test_global_read",
    ".p2align 4",
    "occam_test_global_read:",
    "mov rax, qword ptr [rip + OCCAM_TEST_GLOBAL]",
    "test rax, rax",
    "je .Lread_null",
    "movss xmm0, dword ptr [rax + 4]",
    "ret",
    ".Lread_null:",
    "xorps xmm0, xmm0",
    "ret",
    // (*G).total = 5; occam_test_escape(G, sink)
    ".globl occam_test_global_bump",
    ".p2align 4",
    "occam_test_global_bump:",
    "sub rsp, 0x28",
    "mov rax, qword ptr [rip + OCCAM_TEST_GLOBAL]",
    "mov qword ptr [rax + 8], 5",
    "mov rdx, rcx",
    "mov rcx, rax",
    "call occam_test_escape",
    "add rsp, 0x28",
    "ret",
    ".globl occam_test_clean_read",
    ".p2align 4",
    "occam_test_clean_read:",
    "mov rax, qword ptr [rip + OCCAM_TEST_CLEAN]",
    "mov eax, dword ptr [rax]",
    "ret",
    ".globl occam_test_thunk",
    ".p2align 4",
    "occam_test_thunk:",
    "jmp occam_test_touch",
    ".globl occam_test_thunk_out",
    ".p2align 4",
    "occam_test_thunk_out:",
    "jmp qword ptr [rip + OCCAM_TEST_SLOT]",
    ".globl occam_test_vtail",
    ".p2align 4",
    "occam_test_vtail:",
    "mov eax, dword ptr [rcx]",
    "jmp qword ptr [rcx + 0x10]",
    // One leaf function, asked for at +0x10: its entry clobbers rcx, so the pointer in rcx at
    // +0x10 is only seen walking from there.
    ".globl occam_test_span",
    ".p2align 4",
    "occam_test_span:",
    "xor ecx, ecx",
    "test edx, edx",
    "jne .Lspan_mid",
    "xor eax, eax",
    "jmp .Lspan_end",
    ".p2align 4",
    ".Lspan_mid:",
    "mov dword ptr [rcx + 0x10], 7",
    "mov dword ptr [rcx + 0x14], 8",
    ".Lspan_end:",
    "ret",
    // The same, with a loop back to before +0x10 while rcx is live.
    ".globl occam_test_span_loop",
    ".p2align 4",
    "occam_test_span_loop:",
    "xor eax, eax",
    ".Lloop_top:",
    "add eax, 1",
    ".p2align 4",
    "mov dword ptr [rcx + 8], eax",
    "dec edx",
    "jne .Lloop_top",
    "ret",
    // A two-level pointer chain: [[[rcx+0xd8]+0x20]+0x114].
    ".globl occam_test_chain",
    ".p2align 4",
    "occam_test_chain:",
    "mov rax, qword ptr [rcx + 0xd8]",
    "mov rdx, qword ptr [rax + 0x20]",
    "mov eax, dword ptr [rdx + 0x114]",
    "ret",
    // Early returns: the null path kills rax (`xor eax, eax; ret`) right before the block
    // that uses it, which is reached only by the branch that keeps it.
    ".globl occam_test_early_ret",
    ".p2align 4",
    "occam_test_early_ret:",
    "cmp dword ptr [rcx + 0xac], 0",
    "sete dl",
    "cmp dword ptr [rcx + 0x9c], 0",
    "je .Ler_a",
    "xor edx, edx",
    ".Ler_a:",
    "mov al, 1",
    "test dl, dl",
    "jne .Ler_b",
    ".Ler_ret:",
    "ret",
    ".Ler_b:",
    "mov rax, qword ptr [rcx + 0xd8]",
    "test rax, rax",
    "jne .Ler_c",
    "xor eax, eax",
    "ret",
    ".Ler_c:",
    "cmp dword ptr [rax + 0x114], 0",
    "setne al",
    "jmp .Ler_ret",
    // A switch dispatch (`jmp rax`): the case block, reached only through it, follows code
    // that kills rdx.
    ".globl occam_test_switch",
    ".p2align 4",
    "occam_test_switch:",
    "mov rdx, rcx",
    "test ecx, ecx",
    "je .Lsw_end",
    "lea rax, [rip + .Lsw_case]",
    "jmp rax",
    "xor edx, edx",
    "ret",
    ".Lsw_case:",
    "mov dword ptr [rdx + 0x30], 1",
    ".Lsw_end:",
    "ret",
    // The pointer, copied to rsi, is popped in the epilogue right before the body that uses it.
    ".globl occam_test_epilogue",
    ".p2align 4",
    "occam_test_epilogue:",
    "push rsi",
    "mov rsi, rdx",
    "test ecx, ecx",
    "jne .Lep_body",
    ".Lep_out:",
    "pop rsi",
    "ret",
    ".Lep_body:",
    "mov dword ptr [rsi + 0xb8], 1",
    "jmp .Lep_out",
    // A switch jump that ends the function: its cases are outside the walked code.
    ".globl occam_test_switch_out",
    ".p2align 4",
    "occam_test_switch_out:",
    "mov rdx, rcx",
    "jmp rax",
    // The pointer as a call's fifth argument, and spilled to the caller's home space across a
    // call (no argument).
    ".globl occam_test_stack_arg_callee",
    ".p2align 4",
    "occam_test_stack_arg_callee:",
    "ret",
    ".globl occam_test_stack_arg",
    ".p2align 4",
    "occam_test_stack_arg:",
    "sub rsp, 0x38",
    "mov dword ptr [rcx + 0x10], 1",
    "mov qword ptr [rsp + 0x20], rcx",
    "xor ecx, ecx",
    "call occam_test_stack_arg_callee",
    "add rsp, 0x38",
    "ret",
    ".globl occam_test_stack_home",
    ".p2align 4",
    "occam_test_stack_home:",
    "mov qword ptr [rsp + 8], rcx",
    "sub rsp, 0x28",
    "xor ecx, ecx",
    "call occam_test_stack_arg_callee",
    "add rsp, 0x28",
    "mov rcx, qword ptr [rsp + 8]",
    "mov dword ptr [rcx + 0x14], 2",
    "ret",
    // The pointer moves through cmov (register, field and spill slot sources).
    ".globl occam_test_cmov",
    ".p2align 4",
    "occam_test_cmov:",
    "mov qword ptr [rsp + 8], rcx",
    "test r8d, r8d",
    "cmovne rdx, rcx",
    "mov dword ptr [rdx + 0x40], 1",
    "cmove rax, qword ptr [rcx + 0x18]",
    "mov eax, dword ptr [rax + 0x24]",
    "cmovne r9, qword ptr [rsp + 8]",
    "mov dword ptr [r9 + 0x44], 2",
    "ret",
    // The pointer moves through xchg (registers, a field and a spill slot).
    ".globl occam_test_xchg",
    ".p2align 4",
    "occam_test_xchg:",
    "xchg rcx, rdx",
    "mov dword ptr [rdx + 0x50], 2",
    "xchg rax, rdx",
    "mov byte ptr [rax + 0x51], 3",
    "xchg qword ptr [rax + 0x58], r8",
    "mov dword ptr [r8 + 4], 4",
    "xchg qword ptr [rsp + 8], rax",
    "xor eax, eax",
    "xchg qword ptr [rsp + 8], r10",
    "mov dword ptr [r10 + 0x5c], 5",
    "ret",
    // cmov between two tracked pointers: the walk follows one and reports the other.
    ".globl occam_test_cmov_merge",
    ".p2align 4",
    "occam_test_cmov_merge:",
    "mov rax, qword ptr [rcx + 0x60]",
    "test edx, edx",
    "cmovne rax, rcx",
    "mov dword ptr [rax + 0x64], 1",
    "ret",
    // Pointer arithmetic: add/sub by a constant moves within the object; anything else
    // (here `and`) is reported.
    ".globl occam_test_arith",
    ".p2align 4",
    "occam_test_arith:",
    "add rcx, 0x10",
    "mov dword ptr [rcx + 4], 1",
    "sub rcx, 8",
    "mov dword ptr [rcx], 2",
    "mov rax, rcx",
    "and rax, -16",
    "mov dword ptr [rax], 3",
    "ret",
    // A round trip through an XMM register.
    ".globl occam_test_movq",
    ".p2align 4",
    "occam_test_movq:",
    "movq xmm0, rcx",
    "movq rax, xmm0",
    "mov dword ptr [rax + 0x10], 1",
    "ret",
    // A spill to the home slot before the prologue moves RSP.
    ".globl occam_test_home_spill",
    ".p2align 4",
    "occam_test_home_spill:",
    "mov qword ptr [rsp + 8], rcx",
    "sub rsp, 0x28",
    "xor ecx, ecx",
    "mov rax, qword ptr [rsp + 0x30]",
    "mov dword ptr [rax + 0x70], 1",
    "add rsp, 0x28",
    "ret",
    // String instructions through the pointer, and storing it.
    ".globl occam_test_stos",
    ".p2align 4",
    "occam_test_stos:",
    "push rdi",
    "mov rdi, rcx",
    "xor eax, eax",
    "mov ecx, 0x10",
    "rep stosb",
    "pop rdi",
    "ret",
    ".globl occam_test_stosq",
    ".p2align 4",
    "occam_test_stosq:",
    "mov rax, rcx",
    "mov rdi, rdx",
    "stosq",
    "ret",
    // A callee that returns the pointer, and its caller using the result.
    ".globl occam_test_ret_this",
    ".p2align 4",
    "occam_test_ret_this:",
    "mov rax, rcx",
    "ret",
    ".globl occam_test_ret_caller",
    ".p2align 4",
    "occam_test_ret_caller:",
    "sub rsp, 0x28",
    "call occam_test_ret_this",
    "mov dword ptr [rax + 0x30], 1",
    "add rsp, 0x28",
    "ret",
    // Two different pointers in one register at a join.
    ".globl occam_test_join",
    ".p2align 4",
    "occam_test_join:",
    "test edx, edx",
    "je .Ljoin_b",
    "lea rax, [rcx + 0x10]",
    "jmp .Ljoin_end",
    ".Ljoin_b:",
    "lea rax, [rcx + 0x20]",
    ".Ljoin_end:",
    "mov dword ptr [rax], 1",
    "ret",
    // A conditional tail jump, and the epilogue form of an indirect tail call.
    ".globl occam_test_cond_tail",
    ".p2align 4",
    "occam_test_cond_tail:",
    "test edx, edx",
    "jne occam_test_touch",
    "ret",
    ".globl occam_test_rex_jmp",
    ".p2align 4",
    "occam_test_rex_jmp:",
    "lea rax, [rip + occam_test_touch]",
    ".byte 0x48, 0xff, 0xe0",
    // RBP as a general register, and as a frame pointer.
    ".globl occam_test_rbp_gpr",
    ".p2align 4",
    "occam_test_rbp_gpr:",
    "push rbp",
    "mov rbp, rdx",
    "mov qword ptr [rbp + 0x18], rcx",
    "pop rbp",
    "ret",
    ".globl occam_test_rbp_frame",
    ".p2align 4",
    "occam_test_rbp_frame:",
    "push rbp",
    "mov rbp, rsp",
    "mov qword ptr [rbp + 0x10], rcx",
    "xor ecx, ecx",
    "mov rax, qword ptr [rbp + 0x10]",
    "mov dword ptr [rax + 0x7c], 1",
    "pop rbp",
    "ret",
    // A switch case that is reached by falling through, not by a branch (the table holds
    // image-relative offsets, so the case is no function entry).
    ".globl occam_test_switch_fall",
    ".p2align 4",
    "occam_test_switch_fall:",
    "mov rdx, rcx",
    "test ecx, ecx",
    "je .Lsf_end",
    "lea r8, [rip + __ImageBase]",
    "mov eax, dword ptr [rip + .Lsf_table]",
    "add rax, r8",
    "jmp rax",
    "xor edx, edx",
    ".Lsf_case:",
    "mov dword ptr [rdx + 0x34], 1",
    ".Lsf_end:",
    "ret",
    // A global read through cmov.
    ".globl occam_test_global_cmov",
    ".p2align 4",
    "occam_test_global_cmov:",
    "xor eax, eax",
    "test ecx, ecx",
    "cmovne rax, qword ptr [rip + OCCAM_TEST_CMOVG]",
    "test rax, rax",
    "je .Lgc_end",
    "mov eax, dword ptr [rax + 0xc]",
    ".Lgc_end:",
    "ret",
    // The switch table, as MSVC writes one: image-relative offsets.
    ".section .rdata,\"dr\"",
    ".p2align 2",
    ".Lsf_table:",
    ".rva .Lsf_case",
    ".text",
);

unsafe extern "C" {
    fn occam_test_global_set(p: *mut Marked);
    fn occam_test_global_read() -> f32;
    fn occam_test_global_bump(sink: *mut *mut Marked);
    fn occam_test_clean_read() -> u32;
    fn occam_test_thunk(p: *mut Marked);
    fn occam_test_thunk_out(p: *mut Marked);
    fn occam_test_vtail(p: *mut Marked);
    fn occam_test_span(p: *mut Marked, n: u32);
    fn occam_test_span_loop(p: *mut Marked, n: u32);
    fn occam_test_chain(p: *mut Marked) -> u32;
    fn occam_test_early_ret(p: *mut Marked) -> u8;
    fn occam_test_switch(p: *mut Marked);
    fn occam_test_switch_out(p: *mut Marked);
    fn occam_test_epilogue(n: u32, p: *mut Marked);
    fn occam_test_cmov(p: *mut Marked);
    fn occam_test_stack_arg(p: *mut Marked);
    fn occam_test_stack_home(p: *mut Marked);
    fn occam_test_xchg(p: *mut Marked);
    fn occam_test_cmov_merge(p: *mut Marked);
    fn occam_test_arith(p: *mut Marked);
    fn occam_test_movq(p: *mut Marked);
    fn occam_test_home_spill(p: *mut Marked);
    fn occam_test_stos(p: *mut Marked);
    fn occam_test_stosq(p: *mut Marked);
    fn occam_test_ret_this(p: *mut Marked);
    fn occam_test_ret_caller(p: *mut Marked);
    fn occam_test_join(p: *mut Marked);
    fn occam_test_cond_tail(p: *mut Marked);
    fn occam_test_rex_jmp(p: *mut Marked);
    fn occam_test_rbp_gpr(p: *mut Marked);
    fn occam_test_rbp_frame(p: *mut Marked);
    fn occam_test_switch_fall(p: *mut Marked);
    fn occam_test_global_cmov(p: *mut Marked);
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn occam_test_callee(x: u64) -> u64 {
    black_box(x.wrapping_mul(0x5EED_1234_ABCD))
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn occam_test_caller(x: u64) -> u64 {
    let s: &'static str = black_box("occam-bin-test-marker-string");
    occam_test_callee(x) + s.len() as u64
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn occam_test_top(x: u64) -> u64 {
    occam_test_caller(x ^ 3)
}

fn tmp() -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("occam-bin-tests")
}

fn opts(sub: &str) -> OpenOptions {
    OpenOptions {
        db: Some(tmp().join(sub)),
        ..Default::default()
    }
}

static BUILD: Once = Once::new();

/// The index of this test binary, built once per run.
fn self_db() -> BinDb {
    BUILD.call_once(|| {
        let _ = std::fs::remove_dir_all(tmp().join("self"));
        let t = std::time::Instant::now();
        BinDb::open(std::env::current_exe().unwrap(), &opts("self")).unwrap();
        eprintln!("cold index of test binary: {:?}", t.elapsed());
    });
    // Keep the markers alive in the binary.
    black_box(occam_test_top as extern "C" fn(u64) -> u64);
    black_box(occam_test_touch as unsafe extern "C" fn(*mut Marked));
    black_box(occam_test_escape as unsafe extern "C" fn(*mut Marked, *mut *mut Marked));
    black_box(occam_test_global_set as unsafe extern "C" fn(*mut Marked));
    black_box(occam_test_global_read as unsafe extern "C" fn() -> f32);
    black_box(occam_test_global_bump as unsafe extern "C" fn(*mut *mut Marked));
    black_box(occam_test_clean_read as unsafe extern "C" fn() -> u32);
    black_box(occam_test_thunk as unsafe extern "C" fn(*mut Marked));
    black_box(occam_test_thunk_out as unsafe extern "C" fn(*mut Marked));
    black_box(occam_test_vtail as unsafe extern "C" fn(*mut Marked));
    black_box(occam_test_span as unsafe extern "C" fn(*mut Marked, u32));
    black_box(occam_test_span_loop as unsafe extern "C" fn(*mut Marked, u32));
    black_box(occam_test_chain as unsafe extern "C" fn(*mut Marked) -> u32);
    black_box(occam_test_early_ret as unsafe extern "C" fn(*mut Marked) -> u8);
    black_box(occam_test_switch as unsafe extern "C" fn(*mut Marked));
    black_box(occam_test_switch_out as unsafe extern "C" fn(*mut Marked));
    black_box(occam_test_epilogue as unsafe extern "C" fn(u32, *mut Marked));
    black_box(occam_test_cmov as unsafe extern "C" fn(*mut Marked));
    black_box(occam_test_stack_arg as unsafe extern "C" fn(*mut Marked));
    black_box(occam_test_stack_home as unsafe extern "C" fn(*mut Marked));
    black_box(occam_test_xchg as unsafe extern "C" fn(*mut Marked));
    black_box(occam_test_cmov_merge as unsafe extern "C" fn(*mut Marked));
    black_box(occam_test_arith as unsafe extern "C" fn(*mut Marked));
    black_box(occam_test_movq as unsafe extern "C" fn(*mut Marked));
    black_box(occam_test_home_spill as unsafe extern "C" fn(*mut Marked));
    black_box(occam_test_stos as unsafe extern "C" fn(*mut Marked));
    black_box(occam_test_stosq as unsafe extern "C" fn(*mut Marked));
    black_box(occam_test_ret_this as unsafe extern "C" fn(*mut Marked));
    black_box(occam_test_ret_caller as unsafe extern "C" fn(*mut Marked));
    black_box(occam_test_join as unsafe extern "C" fn(*mut Marked));
    black_box(occam_test_cond_tail as unsafe extern "C" fn(*mut Marked));
    black_box(occam_test_rex_jmp as unsafe extern "C" fn(*mut Marked));
    black_box(occam_test_rbp_gpr as unsafe extern "C" fn(*mut Marked));
    black_box(occam_test_rbp_frame as unsafe extern "C" fn(*mut Marked));
    black_box(occam_test_switch_fall as unsafe extern "C" fn(*mut Marked));
    black_box(occam_test_global_cmov as unsafe extern "C" fn(*mut Marked));
    black_box(&raw const OCCAM_TEST_BSS);
    BinDb::open(std::env::current_exe().unwrap(), &opts("self")).unwrap()
}

fn msvcp() -> Option<PathBuf> {
    let p = PathBuf::from(std::env::var_os("SystemRoot")?)
        .join("System32")
        .join("msvcp140.dll");
    p.is_file().then_some(p)
}

#[test]
fn indexes_functions_symbols_and_xrefs() {
    let db = self_db();
    assert!(db.built.is_none(), "second open must reuse the index");
    let info = db.info().unwrap();
    let count = |t: &str| info.counts.iter().find(|(k, _)| k == t).unwrap().1;
    assert!(count("functions") > 1000);
    assert!(count("xrefs") > 1000);
    let callee = db.resolve("occam_test_callee").unwrap();
    let caller = db.resolve("occam_test_caller").unwrap();
    assert!(db.function_at(callee).is_some());
    let (hits, _) = db.xrefs_to(callee, 50).unwrap();
    assert!(
        hits.iter()
            .any(|h| h.func_rva == Some(caller) && h.kind == "call"),
        "{hits:?}"
    );
    let (outs, _) = db.xrefs_from(caller, 50).unwrap();
    assert!(outs.iter().any(|h| h.to_rva == callee));
    // Name resolution: exact, `+off`, hex VA and FUN_ forms agree.
    assert_eq!(
        db.resolve(&format!("0x{:x}", db.va(callee))).unwrap(),
        callee
    );
    assert_eq!(
        db.resolve(&format!("FUN_{:x}", db.va(callee))).unwrap(),
        callee
    );
    assert_eq!(db.resolve("occam_test_callee+0x2").unwrap(), callee + 2);
    assert!(db.label(callee + 2).ends_with("occam_test_callee+0x2"));
}

#[test]
fn strings_link_to_code() {
    let db = self_db();
    let (hits, total) = db
        .strings(Some("occam-bin-test-marker"), false, false, 5, 10, 0)
        .unwrap();
    assert!(total >= 1, "marker string not indexed");
    let caller = db.resolve("occam_test_caller").unwrap();
    assert!(
        hits.iter()
            .any(|s| s.xrefs.iter().any(|x| x.func_rva == Some(caller))),
        "{hits:?}"
    );
    let count = |pattern: &str, regex, ignore_case| {
        db.strings(Some(pattern), regex, ignore_case, 0, 10, 0)
            .unwrap()
            .1
    };
    let re = count(r"^occam-bin-test-mark\w+", true, false);
    assert!(re >= 1);
    // A regex is case-sensitive unless `ignore_case`; a substring never is.
    let upper = format!("^{}\\w+", "occam-bin-test-mark".to_uppercase());
    assert_eq!(count(&upper, true, false), 0);
    assert!(count(&upper, true, true) >= re);
    let upper = "occam-bin-test-marker".to_uppercase();
    assert_eq!(count(&upper, false, false), total);
    assert_eq!(count(&upper, false, true), total);
}

#[test]
fn constants_are_attributed() {
    let db = self_db();
    let callee = db.resolve("occam_test_callee").unwrap();
    let (funcs, total, count) = db.consts(0x5EED_1234_ABCD, 20).unwrap();
    let f = funcs.iter().find(|f| f.rva == callee).expect("callee");
    assert!(f.name.contains("occam_test_callee") && f.hits.iter().all(|h| h.rva > callee));
    assert_eq!(total, funcs.iter().map(|f| f.hits.len()).sum::<usize>());
    assert_eq!(count, funcs.len());
}

#[test]
fn graph_and_path() {
    let db = self_db();
    let top = db.resolve("occam_test_top").unwrap();
    let caller = db.resolve("occam_test_caller").unwrap();
    let callee = db.resolve("occam_test_callee").unwrap();
    let eo = occam_bin::EdgeOptions::default();
    let g = db
        .graph(top, 2, Direction::Callees, true, 100, &eo)
        .unwrap();
    assert!(g.nodes.iter().any(|n| n.rva == callee && n.depth == 2));
    assert!(g.edges.iter().any(|e| e.from == caller && e.to == callee));
    let up = db
        .graph(callee, 1, Direction::Callers, true, 100, &eo)
        .unwrap();
    assert!(up.nodes.iter().any(|n| n.rva == caller));
    let p = db.path(top, callee, 5, 10_000, &eo).unwrap().expect("path");
    let rvas: Vec<u32> = p.iter().map(|n| n.rva).collect();
    assert_eq!(rvas, vec![top, caller, callee]);
}

#[test]
fn struct_access_recovers_layout() {
    let db = self_db();
    let f = db.resolve("occam_test_touch").unwrap();
    let sa = db
        .struct_access(f, &StructAccessOptions::default())
        .unwrap();
    let field = |off: i64| {
        sa.fields
            .iter()
            .find(|x| x.field == format!("+0x{off:x}"))
            .unwrap_or_else(|| panic!("no +0x{off:x} in {:?}", sa.fields))
    };
    assert_eq!(field(0).widths, vec![4]);
    assert!(field(0).access.contains(&"store".to_string()));
    assert!(
        field(0).values.contains(&0x1234) || field(0).values.contains(&7),
        "{:?}",
        field(0)
    );
    assert!(field(4).ty.contains(&"float".to_string()), "{:?}", field(4));
    assert_eq!(field(8).widths, vec![8]);
}

#[test]
fn struct_access_reports_escapes() {
    let db = self_db();
    let f = db.resolve("occam_test_escape").unwrap();
    let shallow = db
        .struct_access(
            f,
            &StructAccessOptions {
                depth: 0,
                ..Default::default()
            },
        )
        .unwrap();
    assert!(!shallow.complete);
    let kinds: Vec<&str> = shallow.escapes.iter().map(|e| e.kind.as_str()).collect();
    assert!(kinds.contains(&"stored"), "{:?}", shallow.escapes);
    let call = shallow
        .escapes
        .iter()
        .find(|e| {
            matches!(e.kind.as_str(), "call_not_followed" | "tail_jump")
                && e.target
                    .as_deref()
                    .is_some_and(|t| t.ends_with("occam_test_touch"))
        })
        .unwrap_or_else(|| panic!("no call escape in {:?}", shallow.escapes));
    assert_eq!(call.field, "+0x0");
    // Following the call walks the callee; the stored pointer still escapes.
    let deep = db
        .struct_access(f, &StructAccessOptions::default())
        .unwrap();
    assert!(
        deep.functions
            .iter()
            .any(|n| n.ends_with("occam_test_touch")),
        "{:?}",
        deep.functions
    );
    let own = |e: &&occam_bin::Escape| e.func.contains("occam_test_escape+");
    assert!(
        deep.escapes
            .iter()
            .filter(own)
            .all(|e| e.kind != "call_not_followed"
                || e.target
                    .as_deref()
                    .is_some_and(|t| !t.ends_with("occam_test_touch"))),
        "{:?}",
        deep.escapes
    );
    assert!(deep.escapes.iter().filter(own).any(|e| e.kind == "stored"));
    assert!(!deep.complete);
}

#[test]
fn struct_access_follows_thunks_or_escapes() {
    let db = self_db();
    let touch = db
        .struct_access(
            db.resolve("occam_test_touch").unwrap(),
            &StructAccessOptions::default(),
        )
        .unwrap();
    // A thunk into a function is followed: same fields, same completeness.
    let thunk = db.resolve("occam_test_thunk").unwrap();
    assert_eq!(db.function_at(thunk).unwrap().kind, "thunk");
    let t = db
        .struct_access(thunk, &StructAccessOptions::default())
        .unwrap();
    assert_eq!(t.root_rva, thunk);
    assert!(
        t.functions.iter().any(|f| f.ends_with("occam_test_touch")),
        "{:?}",
        t.functions
    );
    let fields = |sa: &occam_bin::StructAccess| -> Vec<(String, Vec<u32>)> {
        sa.fields
            .iter()
            .map(|f| (f.field.clone(), f.widths.clone()))
            .collect()
    };
    assert_eq!(fields(&t), fields(&touch));
    assert_eq!(t.complete, touch.complete);
    // A thunk through a data slot hands the pointer to unknown code.
    let out = db
        .struct_access(
            db.resolve("occam_test_thunk_out").unwrap(),
            &StructAccessOptions::default(),
        )
        .unwrap();
    assert!(!out.complete);
    let e = &out.escapes[0];
    assert_eq!((e.kind.as_str(), e.reg.as_str()), ("tail_jump", "rcx"));
    assert!(
        e.target
            .as_deref()
            .is_some_and(|t| t.contains("OCCAM_TEST_SLOT")),
        "{e:?}"
    );
    // `jmp [rcx+0x10]` is a tail call through the object, not a switch.
    let v = db
        .struct_access(
            db.resolve("occam_test_vtail").unwrap(),
            &StructAccessOptions::default(),
        )
        .unwrap();
    assert!(!v.complete);
    assert!(
        v.escapes.iter().any(|e| e.kind == "tail_jump"),
        "{:?}",
        v.escapes
    );
    assert!(v.fields.iter().any(|f| f.field == "+0x0"));
}

#[test]
fn struct_access_walks_from_an_address_inside_a_function() {
    let db = self_db();
    let span = db.resolve("occam_test_span").unwrap();
    // The fixture is one function, not two.
    assert_eq!(db.function_containing(span + 0x10).unwrap().rva, span);
    assert!(db.function_at(span + 0x10).is_none());
    let sa = db
        .struct_access(span + 0x10, &StructAccessOptions::default())
        .unwrap();
    assert_eq!(sa.root_rva, span + 0x10);
    let fields: Vec<&str> = sa.fields.iter().map(|f| f.field.as_str()).collect();
    assert_eq!(fields, ["+0x10", "+0x14"]);
    assert!(sa.complete, "{:?}", sa.escapes);
    // From the entry, rcx is clobbered at once: nothing to report, and nothing missed.
    let entry = db
        .struct_access(span, &StructAccessOptions::default())
        .unwrap();
    assert!(entry.fields.is_empty() && entry.complete);

    // A loop back to before the start, with the pointer live: not complete.
    let looped = db.resolve("occam_test_span_loop").unwrap();
    let sa = db
        .struct_access(looped + 0x10, &StructAccessOptions::default())
        .unwrap();
    assert!(sa.fields.iter().any(|f| f.field == "+0x8"));
    assert!(!sa.complete);
    assert!(
        sa.escapes
            .iter()
            .any(|e| e.kind == "mid_function_entry" && e.reg == "rcx"),
        "{:?}",
        sa.escapes
    );
}

#[test]
fn struct_access_reports_pointers_dereferenced_past_deref() {
    let db = self_db();
    let f = db.resolve("occam_test_chain").unwrap();
    let walk = |deref: u32| {
        db.struct_access(
            f,
            &StructAccessOptions {
                deref,
                ..Default::default()
            },
        )
        .unwrap()
    };
    let fields = |sa: &occam_bin::StructAccess| -> Vec<String> {
        sa.fields.iter().map(|f| f.field.clone()).collect()
    };
    let d0 = walk(0);
    assert_eq!(fields(&d0), ["+0xd8"]);
    assert!(!d0.complete);
    assert_eq!(
        (d0.escapes[0].kind.as_str(), d0.escapes[0].field.as_str()),
        ("deref_limit", "[+0xd8]+0x0")
    );
    let d1 = walk(1);
    assert_eq!(fields(&d1), ["+0xd8", "[+0xd8]+0x20"]);
    assert!(!d1.complete);
    assert!(d1.escapes.iter().all(|e| e.kind == "deref_limit"));
    let d2 = walk(2);
    assert_eq!(
        fields(&d2),
        ["+0xd8", "[+0xd8]+0x20", "[+0xd8][+0x20]+0x114"]
    );
    assert!(d2.complete, "{:?}", d2.escapes);
}

#[test]
fn struct_access_tracks_pointers_through_cmov_and_xchg() {
    let db = self_db();
    let walk = |name: &str| {
        db.struct_access(db.resolve(name).unwrap(), &StructAccessOptions::default())
            .unwrap()
    };
    let fields = |sa: &occam_bin::StructAccess| -> Vec<String> {
        sa.fields.iter().map(|f| f.field.clone()).collect()
    };
    let cmov = walk("occam_test_cmov");
    assert_eq!(
        fields(&cmov),
        ["+0x18", "+0x40", "+0x44", "[+0x18]+0x24"],
        "{:?}",
        cmov.escapes
    );
    assert!(cmov.complete, "{:?}", cmov.escapes);
    let xchg = walk("occam_test_xchg");
    assert_eq!(
        fields(&xchg),
        ["+0x50", "+0x51", "+0x58", "+0x5c", "[+0x58]+0x4"],
        "{:?}",
        xchg.escapes
    );
    assert!(xchg.complete, "{:?}", xchg.escapes);
    let merge = walk("occam_test_cmov_merge");
    assert!(!merge.complete);
    assert!(
        merge
            .escapes
            .iter()
            .any(|e| e.kind == "alias_merge" && e.field == "[+0x60]+0x0"),
        "{:?}",
        merge.escapes
    );
}

#[test]
fn struct_access_reports_pointers_passed_on_the_stack() {
    let db = self_db();
    let walk = |name: &str| {
        db.struct_access(db.resolve(name).unwrap(), &StructAccessOptions::default())
            .unwrap()
    };
    let arg = walk("occam_test_stack_arg");
    assert!(!arg.complete);
    assert_eq!(
        arg.escapes
            .iter()
            .map(|e| e.kind.as_str())
            .collect::<Vec<_>>(),
        ["stack_argument"]
    );
    let home = walk("occam_test_stack_home");
    assert!(home.complete, "{:?}", home.escapes);
    assert!(home.fields.iter().any(|f| f.field == "+0x14"));
}

#[test]
fn struct_access_reports_every_place_it_loses_the_pointer() {
    let db = self_db();
    let walk = |name: &str, reg: &str| {
        db.struct_access(
            db.resolve(name).unwrap(),
            &StructAccessOptions {
                reg: reg.into(),
                ..Default::default()
            },
        )
        .unwrap()
    };
    let fields = |sa: &occam_bin::StructAccess| -> Vec<String> {
        sa.fields.iter().map(|f| f.field.clone()).collect()
    };
    let kinds = |sa: &occam_bin::StructAccess| -> Vec<(String, String)> {
        sa.escapes
            .iter()
            .map(|e| (e.kind.clone(), e.reg.clone()))
            .collect()
    };
    // Pointer arithmetic by a constant is followed; `and` is reported.
    let a = walk("occam_test_arith", "rcx");
    assert_eq!(fields(&a), ["+0x8", "+0x14"], "{:?}", a.escapes);
    assert_eq!(kinds(&a), [("untracked_op".to_string(), "rax".to_string())]);
    let a = walk("occam_test_movq", "rcx");
    assert_eq!(kinds(&a), [("untracked_op".to_string(), "rcx".to_string())]);
    // Stack slots are keyed by the offset from RSP at the entry.
    let a = walk("occam_test_home_spill", "rcx");
    assert_eq!(fields(&a), ["+0x70"]);
    assert!(a.complete, "{:?}", a.escapes);
    let a = walk("occam_test_stos", "rcx");
    assert_eq!(kinds(&a), [("string_op".to_string(), "rdi".to_string())]);
    let a = walk("occam_test_stosq", "rcx");
    assert_eq!(kinds(&a), [("string_op".to_string(), "rax".to_string())]);
    // A followed callee that returns the pointer.
    let a = walk("occam_test_ret_caller", "rcx");
    assert!(
        a.escapes
            .iter()
            .any(|e| e.kind == "returned" && e.func.contains("occam_test_ret_this")),
        "{:?}",
        a.escapes
    );
    assert!(!a.complete);
    let a = walk("occam_test_join", "rcx");
    assert!(
        a.escapes
            .iter()
            .any(|e| e.kind == "alias_merge" && e.reg == "rax"),
        "{:?}",
        a.escapes
    );
    let a = walk("occam_test_cond_tail", "rcx");
    assert_eq!(kinds(&a), [("tail_jump".to_string(), "rcx".to_string())]);
    let a = walk("occam_test_rex_jmp", "rcx");
    assert_eq!(kinds(&a), [("tail_jump".to_string(), "rcx".to_string())]);
    // `[rbp+d]` is a stack slot only while RBP is a frame pointer.
    let a = walk("occam_test_rbp_gpr", "rcx");
    assert_eq!(kinds(&a), [("stored".to_string(), "rcx".to_string())]);
    let a = walk("occam_test_rbp_frame", "rcx");
    assert_eq!(fields(&a), ["+0x7c"]);
    assert!(a.complete, "{:?}", a.escapes);
    let a = walk("occam_test_switch_fall", "rcx");
    assert_eq!(fields(&a), ["+0x34"]);
    assert!(a.complete, "{:?}", a.escapes);
    let g = db
        .struct_layout(
            &LayoutRoot::Global(db.resolve("OCCAM_TEST_CMOVG").unwrap()),
            &LayoutOptions::default(),
        )
        .unwrap();
    assert_eq!(
        g.fields
            .iter()
            .map(|f| f.field.as_str())
            .collect::<Vec<_>>(),
        ["+0xc"],
        "{g:?}"
    );
}

#[test]
fn struct_access_follows_control_flow_across_early_returns() {
    let db = self_db();
    let fields = |name: &str| -> (Vec<String>, bool) {
        let sa = db
            .struct_access(db.resolve(name).unwrap(), &StructAccessOptions::default())
            .unwrap();
        (
            sa.fields.iter().map(|f| f.field.clone()).collect(),
            sa.complete,
        )
    };
    assert_eq!(
        fields("occam_test_early_ret"),
        (
            vec![
                "+0x9c".to_string(),
                "+0xac".into(),
                "+0xd8".into(),
                "[+0xd8]+0x114".into()
            ],
            true
        )
    );
    assert_eq!(
        fields("occam_test_switch"),
        (vec!["+0x30".to_string()], true)
    );
    let ep = db
        .struct_access(
            db.resolve("occam_test_epilogue").unwrap(),
            &StructAccessOptions {
                reg: "rdx".into(),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        ep.fields
            .iter()
            .map(|f| f.field.as_str())
            .collect::<Vec<_>>(),
        ["+0xb8"]
    );
    assert!(ep.complete, "{:?}", ep.escapes);
    let out = db
        .struct_access(
            db.resolve("occam_test_switch_out").unwrap(),
            &StructAccessOptions::default(),
        )
        .unwrap();
    assert!(!out.complete);
    assert!(
        out.escapes
            .iter()
            .any(|e| e.kind == "indirect_jump" && e.reg == "rdx"),
        "{:?}",
        out.escapes
    );
}

#[test]
fn struct_layout_of_a_global_merges_every_reader() {
    let db = self_db();
    let g = db.resolve("OCCAM_TEST_GLOBAL").unwrap();
    let l = db
        .struct_layout(&LayoutRoot::Global(g), &LayoutOptions::default())
        .unwrap();
    let walked: Vec<&str> = l.walks.iter().map(|w| w.func.as_str()).collect();
    assert!(
        walked.iter().any(|f| f.ends_with("occam_test_global_read")),
        "{walked:?}"
    );
    assert!(
        walked.iter().any(|f| f.ends_with("occam_test_global_bump")),
        "{walked:?}"
    );
    assert!(
        l.walks
            .iter()
            .all(|w| w.origin == "global_load" && w.reg.is_none())
    );
    assert!(
        l.references
            .iter()
            .any(|r| r.kind == "global_write" && r.at.contains("occam_test_global_set")),
        "{:?}",
        l.references
    );
    let field = |name: &str, width: u32| {
        l.fields
            .iter()
            .find(|f| f.field == name && f.width == width)
            .unwrap_or_else(|| panic!("no {name}/{width} in {:?}", l.fields))
    };
    assert!(
        field("+0x4", 4)
            .loads
            .iter()
            .any(|f| f.ends_with("occam_test_global_read"))
    );
    assert_eq!(field("+0x4", 4).ty, ["float"]);
    let total = field("+0x8", 8);
    assert!(
        total
            .stores
            .iter()
            .any(|f| f.ends_with("occam_test_global_bump"))
    );
    assert!(total.const_writes.contains(&5));
    // The pointer reaches occam_test_escape through the bump call and is stored there.
    assert!(
        field("+0x0", 4)
            .stores
            .iter()
            .any(|f| f.ends_with("occam_test_escape")),
        "{:?}",
        l.fields
    );
    assert!(l.escapes.iter().any(|e| e.kind == "stored"));
    assert!(!l.complete);

    let clean = db
        .struct_layout(
            &LayoutRoot::Global(db.resolve("OCCAM_TEST_CLEAN").unwrap()),
            &LayoutOptions::default(),
        )
        .unwrap();
    assert!(
        clean.escapes.is_empty() && clean.unresolved.is_empty(),
        "{clean:?}"
    );
    assert!(clean.complete);
    assert_eq!(clean.fields.len(), 1);
    assert_eq!(clean.fields[0].field, "+0x0");
    assert!(clean.fields[0].loads[0].ends_with("occam_test_clean_read"));
}

#[test]
fn struct_layout_of_a_root_function_flags_indirect_callers() {
    let db = self_db();
    let f = db.resolve("occam_test_touch").unwrap();
    let l = db
        .struct_layout(
            &LayoutRoot::Function {
                rva: f,
                reg: "rcx".into(),
            },
            &LayoutOptions::default(),
        )
        .unwrap();
    assert_eq!(l.walks.len(), 1);
    assert!(l.fields.iter().any(|x| x.field == "+0x8"));
    // The test takes its address (black_box of a fn pointer): it may be called indirectly.
    assert!(
        l.unresolved.iter().any(|u| u.kind == "address_taken"),
        "{:?}",
        l.unresolved
    );
    assert!(
        l.references
            .iter()
            .any(|r| r.kind == "direct_call" && r.at.contains("occam_test_escape")),
        "{:?}",
        l.references
    );
    assert!(!l.complete);
}

#[test]
fn disasm_uses_index_names() {
    let db = self_db();
    let caller = db.resolve("occam_test_caller").unwrap();
    let d = occam_bin::disassemble(&db, caller, &Default::default()).unwrap();
    assert!(
        d.symbol
            .as_deref()
            .is_some_and(|s| s.ends_with("occam_test_caller"))
    );
    assert!(
        d.instructions.iter().any(|i| i
            .annotation
            .as_deref()
            .is_some_and(|a| a.ends_with("occam_test_callee"))),
        "{:#?}",
        d.instructions
    );
    assert!(d.instructions.iter().any(|i| {
        i.annotation
            .as_deref()
            .is_some_and(|a| a.contains("occam-bin-test-marker"))
    }));
}

#[test]
fn imports_are_keyed_by_their_iat_slot() {
    // On disk an unbound IAT slot holds the same thunk as the lookup table: the hint/name RVA,
    // or the ordinal with the top bit set.
    let pe = PeBinary::load(std::env::current_exe().unwrap()).unwrap();
    assert!(
        pe.imports
            .iter()
            .any(|i| i.dll.eq_ignore_ascii_case("kernel32.dll"))
    );
    for imp in &pe.imports {
        let thunk = pe.read_u64(imp.iat_rva).unwrap();
        if thunk >> 63 == 1 {
            assert_eq!(thunk as u16, imp.ordinal, "{imp:?}");
        } else {
            let name = pe.read_cstr(thunk as u32 + 2, 256).unwrap();
            assert_eq!(name, imp.name.as_bytes(), "{imp:?}");
        }
    }

    let db = self_db();
    let through_iat: i64 = db
        .conn
        .query_row(
            "SELECT count(*) FROM xrefs WHERE to_rva IN (SELECT iat_rva FROM imports)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(through_iat > 0, "no call or jump reaches an import slot");
}

#[test]
fn overlay_persists_across_reindex_and_wins_names() {
    let exe = std::env::current_exe().unwrap();
    let o = opts("overlay");
    let _ = std::fs::remove_dir_all(tmp().join("overlay"));
    let db = BinDb::open(&exe, &o).unwrap();
    let callee = db.resolve("occam_test_callee").unwrap();
    db.annotate(
        callee,
        &Annotation {
            name: Some("seed_hash".into()),
            signature: Some("ulonglong seed_hash(ulonglong x)".into()),
            comment: Some("multiplies by a seed".into()),
            provenance: Some("test".into()),
            confidence: Some(0.9),
        },
    )
    .unwrap();
    db.annotate(
        callee,
        &Annotation {
            comment: Some("updated".into()),
            ..Default::default()
        },
    )
    .unwrap();
    db.struct_add(
        "Marked",
        Some(16),
        Some("test struct"),
        None,
        &[
            parse_field_spec("0:u32:id").unwrap(),
            parse_field_spec("4:float:speed").unwrap(),
        ],
    )
    .unwrap();
    db.struct_update(
        "Marked",
        None,
        None,
        None,
        &[parse_field_spec("8:u64:total:running sum").unwrap()],
        &[],
    )
    .unwrap();
    drop(db);

    let db = BinDb::open(
        &exe,
        &OpenOptions {
            force: true,
            ..o.clone()
        },
    )
    .unwrap();
    assert!(db.built.is_some());
    assert_eq!(db.resolve("seed_hash").unwrap(), callee);
    assert_eq!(db.label(callee), "seed_hash");
    let u = db.user_symbol(callee).unwrap();
    assert_eq!(
        u.signature.as_deref(),
        Some("ulonglong seed_hash(ulonglong x)")
    );
    assert_eq!(u.comment.as_deref(), Some("updated"));
    let s = db.struct_get("Marked").unwrap().unwrap();
    assert_eq!(s.fields.len(), 3);
    assert_eq!(s.fields[2].comment.as_deref(), Some("running sum"));
    // Typed data reads use user structs.
    let sch = db.parse_schema("@Marked").unwrap();
    assert_eq!(sch.size, 16);
    drop(db);
    let _ = std::fs::remove_dir_all(tmp().join("overlay"));
}

#[test]
fn sql_is_read_only_and_bounded() {
    let db = self_db();
    let conn = occam_timeline::open_readonly(&db.path).unwrap();
    let page =
        occam_timeline::query_bounded(&conn, "SELECT rva, kind FROM functions ORDER BY rva", 5, 0)
            .unwrap();
    assert_eq!(page.returned, 5);
    assert!(page.has_more);
    assert!(occam_timeline::query_bounded(&conn, "DELETE FROM functions", 5, 0).is_err());
}

#[test]
fn schema_listing_matches_the_index() {
    let db = self_db();
    // The analysis tables exist once `analyze` has run.
    db.analyze(&occam_bin::AnalyzeOptions::default()).unwrap();
    let tables = occam_bin::schema_tables();
    for t in &tables {
        let cols: Vec<String> = db
            .conn
            .prepare(&format!("PRAGMA table_info({})", t.name))
            .unwrap()
            .query_map([], |r| r.get(1))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let listed: Vec<&str> = t.columns.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(cols, listed, "{}", t.name);
    }
    let xrefs = tables.iter().find(|t| t.name == "xrefs").unwrap();
    assert!(xrefs.notes.iter().any(|n| n.contains("icall/ijmp")));
}

#[test]
fn data_reads_refuse_zero_initialized_memory() {
    let db = self_db();
    let slot = db.resolve("OCCAM_TEST_BSS").unwrap() + 0xf000;
    let sch = db.parse_schema("v:ptr").unwrap();
    let why = db
        .pe
        .unbacked_reason(slot)
        .expect("a zero static lives in the section's uninitialized tail");
    assert!(why.contains("zero-initialized"), "{why}");
    let err = db
        .read_data(slot, &sch, 1, None, &Default::default())
        .unwrap_err()
        .to_string();
    assert!(err.contains("zero-initialized"), "{err}");
    let f = db.resolve("occam_test_top").unwrap();
    assert!(db.pe.unbacked_reason(f).is_none());
}

#[test]
fn data_reads_variable_records_and_magic_scans_in_a_pe() {
    let db = self_db();
    black_box(&OCCAM_TEST_RECORDS);
    let at = db.resolve("OCCAM_TEST_RECORDS").unwrap();
    let sch = db.parse_schema("magic:bytes[4],id:u16,name:cstr").unwrap();
    assert!(sch.variable);
    let opts = occam_bin::ReadOptions::default();
    let recs = db.read_data(at, &sch, 2, None, &opts).unwrap();
    let names: Vec<_> = recs.iter().map(|r| r.fields[2].value.clone()).collect();
    assert_eq!(names, ["alpha", "be"]);
    assert_eq!(recs[1].rva, Some(at + 12));
    assert_eq!(recs[1].va, Some(db.va(at + 12)));
    // The same records by their magic, the id read 4 bytes past it.
    let pat = occam_bin::AobPattern::parse("4f 63 52 7f").unwrap();
    let id = db.parse_schema("id:u16:hex").unwrap();
    let (recs, total) = db.scan_data(&id, &pat, at, 4, 10, &opts);
    assert!(total >= 2, "{total}");
    assert_eq!(recs[0].magic_at, Some(at as u64));
    assert_eq!(recs[0].rva, Some(at + 4));
    assert_eq!(recs[1].fields[0].value, "0x2");
}

#[test]
fn msvc_rtti_and_vtables() {
    let Some(dll) = msvcp() else {
        eprintln!("skipping: no msvcp140.dll");
        return;
    };
    let db = BinDb::open(&dll, &opts("msvcp")).unwrap();
    let (classes, _) = db.rtti(Some("bad_alloc"), true, true, 10).unwrap();
    let c = classes
        .iter()
        .find(|c| c.name == "std::bad_alloc")
        .expect("std::bad_alloc");
    assert_eq!(c.mangled, ".?AVbad_alloc@std@@");
    assert!(c.bases.iter().any(|b| b.name == "std::exception"));
    let vt = &c.vtables[0];
    assert!(vt.slot_count >= 2 && vt.slots.len() as u32 == vt.slot_count);
    assert_eq!(db.label(vt.rva), "std::bad_alloc::vftable");
    // A pointer to the vtable reads back as the vtable; its slots as functions.
    let recs = db
        .read_data(
            vt.rva,
            &db.parse_schema("a:ptr,b:ptr").unwrap(),
            1,
            None,
            &Default::default(),
        )
        .unwrap();
    assert!(
        recs[0].fields[0]
            .desc
            .as_deref()
            .is_some_and(|d| d.starts_with("fn ")),
        "{recs:?}"
    );
    assert_eq!(
        db.describe_rva(vt.rva).as_deref(),
        Some("vtable std::bad_alloc::vftable")
    );
    // Its layout from every virtual method: never closed-world (virtual callers are unknown).
    let l = db
        .struct_layout(
            &LayoutRoot::Rtti("std::bad_alloc".into()),
            &LayoutOptions::default(),
        )
        .unwrap();
    assert!(l.walks.len() >= 2 && l.walks.iter().all(|w| w.origin == "vtable_slot"));
    assert!(l.unresolved.iter().any(|u| u.kind == "virtual_dispatch"));
    assert!(!l.complete);
    assert!(
        l.fields
            .iter()
            .any(|f| f.field == "+0x0" && !f.stores.is_empty()),
        "{:?}",
        l.fields
    );
}

/// Map a PE into a memory image (raw == RVA) relocated to `new_base`, like a process dump,
/// keeping the header's original `ImageBase`.
fn dump_image(pe: &PeBinary, new_base: u64) -> Vec<u8> {
    let mut img = vec![0u8; pe.size_of_image as usize];
    let hdr = pe
        .sections
        .iter()
        .map(|s| s.raw_offset)
        .filter(|&o| o > 0)
        .min()
        .unwrap() as usize;
    img[..hdr].copy_from_slice(&pe.data[..hdr]);
    for s in &pe.sections {
        let b = pe.section_bytes(s);
        let n = b.len().min(img.len() - s.virtual_address as usize);
        img[s.virtual_address as usize..s.virtual_address as usize + n].copy_from_slice(&b[..n]);
    }
    let delta = new_base.wrapping_sub(pe.image_base);
    let reloc = pe
        .sections
        .iter()
        .find(|s| s.name == ".reloc")
        .expect(".reloc");
    let r = pe.section_bytes(reloc);
    let mut at = 0;
    while at + 8 <= r.len() {
        let page = u32::from_le_bytes(r[at..at + 4].try_into().unwrap()) as usize;
        let size = u32::from_le_bytes(r[at + 4..at + 8].try_into().unwrap()) as usize;
        if size < 8 {
            break;
        }
        for e in r[at + 8..at + size].as_chunks::<2>().0 {
            let e = u16::from_le_bytes([e[0], e[1]]);
            if e >> 12 == 10 {
                let o = page + (e & 0xfff) as usize;
                let v = u64::from_le_bytes(img[o..o + 8].try_into().unwrap()).wrapping_add(delta);
                img[o..o + 8].copy_from_slice(&v.to_le_bytes());
            }
        }
        at += size;
    }
    img
}

fn write_dump(name: &str, src: &Path, base: u64) -> PathBuf {
    let pe = PeBinary::load(src).unwrap();
    let dir = tmp().join("dumps");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    std::fs::write(&path, dump_image(&pe, base)).unwrap();
    path
}

#[test]
fn rebased_memory_dump_loads_like_the_file() {
    let exe = std::env::current_exe().unwrap();
    let base = 0x7ff6_1234_0000u64;
    let dump = write_dump("self_dump.bin", &exe, base);
    let pe = PeBinary::load_with(&dump, &LoadOptions::default()).unwrap();
    assert_eq!(pe.layout, Layout::Virtual);
    assert_eq!(pe.image_base, base, "runtime base not detected");
    let file = PeBinary::load(&exe).unwrap();
    assert_eq!(pe.pdata.len(), file.pdata.len());
    assert_eq!(pe.imports.len(), file.imports.len());

    let dbd = BinDb::open(
        &dump,
        &OpenOptions {
            pdb: Some(exe.with_extension("pdb")),
            ..opts("dump")
        },
    )
    .unwrap();
    let callee = dbd.resolve("occam_test_callee").unwrap();
    let caller = dbd.resolve("occam_test_caller").unwrap();
    assert!(
        dbd.xrefs_to(callee, 10)
            .unwrap()
            .0
            .iter()
            .any(|h| h.func_rva == Some(caller))
    );
    assert!(
        dbd.strings(Some("occam-bin-test-marker"), false, false, 5, 5, 0)
            .unwrap()
            .0
            .iter()
            .any(|s| !s.xrefs.is_empty())
    );
    // Data pointers are interpreted against the runtime base: same count as the file layout.
    let ptrs = |db: &BinDb| -> i64 {
        db.conn
            .query_row("SELECT count(*) FROM xrefs WHERE kind='ptr'", [], |r| {
                r.get(0)
            })
            .unwrap()
    };
    let dbf = self_db();
    assert!(
        (ptrs(&dbd) - ptrs(&dbf)).abs() * 100 <= ptrs(&dbf),
        "ptr xrefs {} vs {}",
        ptrs(&dbd),
        ptrs(&dbf)
    );

    // Explicit overrides win over detection.
    let forced = PeBinary::load_with(
        &dump,
        &LoadOptions {
            layout: Some(Layout::Virtual),
            image_base: Some(0x1_8000_0000),
            rebased: false,
        },
    )
    .unwrap();
    assert_eq!(forced.image_base, 0x1_8000_0000);

    if let Some(dll) = msvcp() {
        let d = write_dump("msvcp_dump.bin", &dll, 0x7ffd_5000_0000);
        let db = BinDb::open(&d, &opts("dump")).unwrap();
        assert_eq!(db.pe.image_base, 0x7ffd_5000_0000);
        let (classes, _) = db.rtti(Some("bad_alloc"), true, true, 10).unwrap();
        let c = classes.iter().find(|c| c.name == "std::bad_alloc").unwrap();
        assert!(c.vtables[0].slot_count >= 2);
    }
}
