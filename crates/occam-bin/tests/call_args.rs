//! `call-args` on this test binary's hand-assembled fixtures: immediates, `xor r, r`, `lea` of a
//! function, a string and a global, a global's value, copies, a spilled and reloaded value,
//! stack arguments, volatile registers lost across calls, return values chained into later
//! calls (`call#k`), paths that agree or disagree where they meet, and a tail call.

use std::hint::black_box;
use std::path::PathBuf;
use std::sync::Once;

use occam_bin::{BinDb, CallArgsOptions, CallArgsReport, OpenOptions};

std::arch::global_asm!(
    // Takes one argument.
    ".globl occam_ca_make",
    ".p2align 4",
    "occam_ca_make:",
    "lea rax, [rcx + 1]",
    "ret",
    // Takes six: four registers and two stack slots.
    ".globl occam_ca_sink",
    ".p2align 4",
    "occam_ca_sink:",
    "lea rax, [rcx + rdx]",
    "add rax, r8",
    "add rax, r9",
    "add rax, qword ptr [rsp + 0x28]",
    "add rax, qword ptr [rsp + 0x30]",
    "ret",
    // Takes three.
    ".globl occam_ca_three",
    ".p2align 4",
    "occam_ca_three:",
    "lea rax, [rcx + rdx]",
    "add rax, r8",
    "ret",
    ".globl occam_ca_other",
    ".p2align 4",
    "occam_ca_other:",
    "mov eax, 3",
    "ret",
    // The builder.
    ".globl occam_ca_builder",
    ".p2align 4",
    "occam_ca_builder:",
    "push rbx",
    "sub rsp, 0x80",
    "mov ecx, 7",
    "call occam_ca_make", // #0 make(7)
    "mov rbx, rax",
    "mov qword ptr [rsp + 0x70], rax",
    "xor ecx, ecx",
    "call occam_ca_make", // #1 make(0)
    "mov rcx, rbx",
    "mov rdx, rax",
    "lea r8, [rip + occam_ca_other]",
    "lea r9, [rip + OCCAM_CA_STR]",
    "mov qword ptr [rsp + 0x20], 0x55",
    "lea rax, [rip + OCCAM_CA_DATA]",
    "mov qword ptr [rsp + 0x28], rax",
    "call occam_ca_sink", // #2
    "mov ecx, 1",
    "mov rdx, qword ptr [rip + OCCAM_CA_DATA]",
    "call occam_ca_sink",  // #3: r8, r9 and the stack arguments are gone
    "call occam_ca_other", // not asked for
    "mov rcx, rax",
    "lea rdx, [rsp + 0x30]",
    "mov r8, qword ptr [rsp + 0x70]",
    "mov r9d, 0xffffffff",
    "call occam_ca_sink", // #4
    "add rsp, 0x80",
    "pop rbx",
    "ret",
    // Paths that agree on `rdx` and disagree on `r8`.
    ".globl occam_ca_merge",
    ".p2align 4",
    "occam_ca_merge:",
    "sub rsp, 0x28",
    "mov edx, 5",
    "test ecx, ecx",
    "jz 2f",
    "mov r8d, 1",
    "jmp 3f",
    "2:",
    "mov r8d, 2",
    "3:",
    "mov ecx, 3",
    "call occam_ca_three",
    "add rsp, 0x28",
    "ret",
    // A pointer to a stack object filled in before the call.
    ".globl occam_ca_object",
    ".p2align 4",
    "occam_ca_object:",
    "sub rsp, 0x68",
    "lea rcx, [rsp + 0x40]",
    "mov qword ptr [rcx], 0x11",
    "lea rax, [rip + occam_ca_other]",
    "mov qword ptr [rcx + 8], rax",
    "mov dword ptr [rsp + 0x50], 4",
    "call occam_ca_make",
    "add rsp, 0x68",
    "ret",
    // The function's own argument, kept across a call in a non-volatile register.
    ".globl occam_ca_param",
    ".p2align 4",
    "occam_ca_param:",
    "push rsi",
    "sub rsp, 0x20",
    "mov rsi, rcx",
    "call occam_ca_other",
    "lea rcx, [rsi + 0x5c8]",
    "call occam_ca_make",
    "add rsp, 0x20",
    "pop rsi",
    "ret",
    // Reads four register arguments.
    ".globl occam_ca_four",
    ".p2align 4",
    "occam_ca_four:",
    "lea rax, [rcx + rdx]",
    "add rax, r8",
    "add rax, r9",
    "ret",
    // Immediates of each width, sign and zero extension, constant folding, and 8- and 16-bit
    // writes leaving only the low bytes known.
    ".globl occam_ca_widths",
    ".p2align 4",
    "occam_ca_widths:",
    "push rbx",
    "sub rsp, 0x30",
    "mov rbx, rcx",
    "mov ecx, 0x80000000",
    "mov rdx, -2",
    "movabs r8, 0x123456789",
    "mov eax, 0x44",
    "mov r9d, eax",
    "call occam_ca_four", // #0
    "mov al, 0xf0",
    "movsx ecx, al",
    "movzx edx, al",
    "mov eax, -5",
    "cdqe",
    "mov r8, rax",
    "or r9d, -1",
    "call occam_ca_four", // #1
    "xor ecx, ecx",
    "mov dl, 7",
    "mov r8b, 1",
    "mov r9w, 0x1234",
    "call occam_ca_four", // #2
    "mov ecx, 1",
    "shl ecx, 4",
    "or ecx, 3",
    "mov rdx, rbx",
    "call occam_ca_make", // #3: takes one argument
    "add rsp, 0x30",
    "pop rbx",
    "ret",
    // The function's own arguments narrowed and extended, and fields loaded through an
    // argument, a call's result and a global pointer.
    ".globl occam_ca_fields",
    ".p2align 4",
    "occam_ca_fields:",
    "push rbx",
    "push rsi",
    "sub rsp, 0x28",
    "mov rbx, rcx",
    "mov esi, edx",
    "movsxd r9, r8d",
    "mov r8d, esi",
    "mov rdx, qword ptr [rbx + 0x20]",
    "mov ecx, dword ptr [rbx + 0x10]",
    "call occam_ca_four", // #0
    "mov rcx, rax",
    "call occam_ca_make", // #1
    "mov rcx, qword ptr [rax + 0x48]",
    "lea edx, [rsi + 1]",
    "mov r8, qword ptr [rip + OCCAM_CA_DATA]",
    "mov r9d, dword ptr [r8 + 8]",
    "call occam_ca_four", // #2
    "add rsp, 0x28",
    "pop rsi",
    "pop rbx",
    "ret",
    // Passes its own arguments on; three callers give them values.
    ".globl occam_ca_fwd",
    ".p2align 4",
    "occam_ca_fwd:",
    "sub rsp, 0x28",
    "mov r8d, edx",
    "xor edx, edx",
    "call occam_ca_three",
    "add rsp, 0x28",
    "ret",
    ".globl occam_ca_fwd_a",
    ".p2align 4",
    "occam_ca_fwd_a:",
    "mov edx, 0x10",
    "jmp occam_ca_fwd",
    ".globl occam_ca_fwd_b",
    ".p2align 4",
    "occam_ca_fwd_b:",
    "sub rsp, 0x28",
    "lea rcx, [rip + OCCAM_CA_DATA]",
    "mov edx, 0x20",
    "call occam_ca_fwd",
    "add rsp, 0x28",
    "ret",
    ".globl occam_ca_fwd_c",
    ".p2align 4",
    "occam_ca_fwd_c:",
    "sub rsp, 0x28",
    "mov edx, 0x10",
    "call occam_ca_fwd",
    "add rsp, 0x28",
    "ret",
    // A tail call.
    ".globl occam_ca_tail",
    ".p2align 4",
    "occam_ca_tail:",
    "mov ecx, 9",
    "xor edx, edx",
    "jmp occam_ca_make",
);

#[unsafe(no_mangle)]
pub static mut OCCAM_CA_DATA: u64 = 0;

#[unsafe(no_mangle)]
pub static OCCAM_CA_STR: [u8; 16] = *b"occam_ca_name\0\0\0";

unsafe extern "C" {
    fn occam_ca_builder();
    fn occam_ca_merge(x: u32);
    fn occam_ca_tail();
    fn occam_ca_object();
    fn occam_ca_param(this: u64);
    fn occam_ca_widths(this: u64);
    fn occam_ca_fields(this: u64, a: u32, b: i32);
    fn occam_ca_fwd_a(this: u64);
    fn occam_ca_fwd_b();
    fn occam_ca_fwd_c(this: u64);
}

fn tmp() -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("occam-bin-call-args")
}

static BUILD: Once = Once::new();

fn db() -> BinDb {
    black_box(occam_ca_builder as unsafe extern "C" fn());
    black_box(occam_ca_merge as unsafe extern "C" fn(u32));
    black_box(occam_ca_tail as unsafe extern "C" fn());
    black_box(occam_ca_object as unsafe extern "C" fn());
    black_box(occam_ca_param as unsafe extern "C" fn(u64));
    black_box(occam_ca_widths as unsafe extern "C" fn(u64));
    black_box(occam_ca_fields as unsafe extern "C" fn(u64, u32, i32));
    black_box(occam_ca_fwd_a as unsafe extern "C" fn(u64));
    black_box(occam_ca_fwd_b as unsafe extern "C" fn());
    black_box(occam_ca_fwd_c as unsafe extern "C" fn(u64));
    black_box(&OCCAM_CA_STR);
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

fn run(db: &BinDb, func: &str, callees: &[&str]) -> CallArgsReport {
    run_depth(db, func, callees, 0)
}

fn run_depth(db: &BinDb, func: &str, callees: &[&str], depth: u32) -> CallArgsReport {
    let callees = callees.iter().map(|c| db.resolve(c).unwrap()).collect();
    db.call_args(
        db.resolve(func).unwrap(),
        &CallArgsOptions { callees, depth },
    )
    .unwrap()
}

fn texts(r: &CallArgsReport) -> Vec<(String, Vec<String>)> {
    r.calls
        .iter()
        .map(|c| {
            (
                c.callee.clone(),
                c.args.iter().map(|a| a.text.clone()).collect(),
            )
        })
        .collect()
}

fn call(callee: &str, args: &[&str]) -> (String, Vec<String>) {
    (callee.into(), args.iter().map(|a| a.to_string()).collect())
}

#[test]
fn builder_calls_in_program_order() {
    let db = db();
    let r = run(&db, "occam_ca_builder", &["occam_ca_make", "occam_ca_sink"]);
    let other = r.calls[3].rva + 5; // the call after #3, to occam_ca_other
    let ret_other = format!("ret@0x{other:x}");
    assert_eq!(
        texts(&r),
        [
            call("occam_ca_make", &["7"]),
            call("occam_ca_make", &["0"]),
            call(
                "occam_ca_sink",
                &[
                    "call#0",
                    "call#1",
                    "&occam_ca_other",
                    "\"occam_ca_name\"",
                    "0x55",
                    "&OCCAM_CA_DATA",
                ],
            ),
            // `r8`, `r9` and the stack arguments hold what the call before left: no arguments.
            call("occam_ca_sink", &["1", "[OCCAM_CA_DATA]"]),
            call(
                "occam_ca_sink",
                &[&ret_other, "&[rsp+0x30]", "call#0", "0xffffffff"],
            ),
        ]
    );
    let sink = &r.calls[2];
    let kinds: Vec<&str> = sink.args.iter().map(|a| a.kind.as_str()).collect();
    assert_eq!(kinds, ["ret", "ret", "addr", "addr", "imm", "addr"]);
    assert_eq!(sink.args[0].call, Some(0));
    assert_eq!(sink.args[2].target.as_deref(), Some("function"));
    assert_eq!(sink.args[3].string.as_deref(), Some("occam_ca_name"));
    assert_eq!(sink.args[4].loc, "[rsp+0x20]");
    assert_eq!(sink.args[5].target.as_deref(), Some("data"));
    assert_eq!(r.calls[4].args[1].offset, Some(0x30));
    assert_eq!(r.calls[4].args[0].call, None);
    assert_eq!(r.calls[4].args[0].call_rva, Some(other));
    assert_eq!((r.args_total, r.args_resolved), (14, 14));
    assert_eq!(r.calls_resolved, 5);
}

#[test]
fn every_call_without_callees() {
    let db = db();
    let r = run(&db, "occam_ca_builder", &[]);
    let names: Vec<&str> = r.calls.iter().map(|c| c.callee.as_str()).collect();
    assert_eq!(
        names,
        [
            "occam_ca_make",
            "occam_ca_make",
            "occam_ca_sink",
            "occam_ca_sink",
            "occam_ca_other",
            "occam_ca_sink"
        ]
    );
    // The last call now names the listed call it takes the result of.
    assert_eq!(r.calls[5].args[0].text, "call#4");
}

#[test]
fn paths_meet() {
    let db = db();
    let r = run(&db, "occam_ca_merge", &["occam_ca_three"]);
    assert_eq!(texts(&r), [call("occam_ca_three", &["3", "5", "?"])]);
}

#[test]
fn tail_call() {
    let db = db();
    let r = run(&db, "occam_ca_tail", &["occam_ca_make"]);
    assert_eq!(texts(&r), [call("occam_ca_make", &["9"])]);
    assert_eq!(r.calls[0].kind, "jmp");
}

#[test]
fn stack_object_fields() {
    let db = db();
    let r = run(&db, "occam_ca_object", &["occam_ca_make"]);
    assert_eq!(
        texts(&r),
        [call(
            "occam_ca_make",
            &["&[rsp+0x40]{+0x0=0x11, +0x8=&occam_ca_other, +0x10=4}"]
        )]
    );
    let a = &r.calls[0].args[0];
    assert_eq!(
        (a.kind.as_str(), a.offset, a.fields.len()),
        ("stack", Some(0x40), 3)
    );
    assert_eq!(a.fields[2].width, Some(4));
}

#[test]
fn own_arguments() {
    let db = db();
    let r = run(&db, "occam_ca_param", &["occam_ca_make"]);
    assert_eq!(texts(&r), [call("occam_ca_make", &["arg0+0x5c8"])]);
    let a = &r.calls[0].args[0];
    assert_eq!(
        (a.kind.as_str(), a.param, a.offset),
        ("param", Some(0), Some(0x5c8))
    );
}

#[test]
fn immediates_of_every_width() {
    let db = db();
    let r = run(&db, "occam_ca_widths", &["occam_ca_four", "occam_ca_make"]);
    assert_eq!(
        texts(&r),
        [
            // 32-bit writes zero-extend; a 32-bit immediate to a 64-bit register
            // sign-extends; a 64-bit immediate; a copy of a register holding a constant.
            call(
                "occam_ca_four",
                &["0x80000000", "-0x2", "0x123456789", "0x44"]
            ),
            // `movsx`, `movzx`, `cdqe`, and `or r32, -1`.
            call(
                "occam_ca_four",
                &["0xfffffff0", "0xf0", "-0x5", "0xffffffff"]
            ),
            // Only the low bytes the 8- and 16-bit writes set are known.
            call("occam_ca_four", &["0", "7", "1", "0x1234"]),
            // `(1 << 4) | 3`.
            call("occam_ca_make", &["0x13"]),
        ]
    );
    let widths =
        |k: usize| -> Vec<Option<u8>> { r.calls[k].args.iter().map(|a| a.width).collect() };
    assert_eq!(widths(0), [None; 4]);
    assert_eq!(widths(2), [None, Some(1), Some(1), Some(2)]);
    assert!(
        r.calls
            .iter()
            .flat_map(|c| &c.args)
            .all(|a| a.kind == "imm")
    );
    assert_eq!(r.calls[1].args[0].value.as_deref(), Some("0xfffffff0"));
    assert_eq!(
        r.calls[1].args[2].value.as_deref(),
        Some("0xfffffffffffffffb")
    );
    assert_eq!(r.calls_resolved, 4);
}

#[test]
fn narrowed_arguments_and_fields() {
    let db = db();
    let r = run(&db, "occam_ca_fields", &["occam_ca_four", "occam_ca_make"]);
    assert_eq!(
        texts(&r),
        [
            call(
                "occam_ca_four",
                &["dword[arg0+0x10]", "[arg0+0x20]", "(u32)arg1", "(i32)arg2"],
            ),
            call("occam_ca_make", &["call#0"]),
            call(
                "occam_ca_four",
                &[
                    "[call#1+0x48]",
                    "(u32)(arg1+0x1)",
                    "[OCCAM_CA_DATA]",
                    "dword[[OCCAM_CA_DATA]+0x8]",
                ],
            ),
        ]
    );
    let a = &r.calls[0].args;
    assert_eq!(
        (
            a[0].kind.as_str(),
            a[0].base.as_deref(),
            a[0].param,
            a[0].offset,
            a[0].width
        ),
        ("field", Some("param"), Some(0), Some(0x10), Some(4))
    );
    assert_eq!(
        (a[2].kind.as_str(), a[2].width, a[2].signed),
        ("param", Some(4), false)
    );
    assert_eq!(
        (a[3].kind.as_str(), a[3].width, a[3].signed),
        ("param", Some(4), true)
    );
    let b = &r.calls[2].args;
    assert_eq!(
        (b[0].base.as_deref(), b[0].call, b[0].offset),
        (Some("ret"), Some(1), Some(0x48))
    );
    let data = db.resolve("OCCAM_CA_DATA").unwrap();
    assert_eq!(
        (b[3].base.as_deref(), b[3].rva, b[3].offset, b[3].width),
        (Some("load"), Some(data), Some(8), Some(4))
    );
}

#[test]
fn arguments_followed_into_callers() {
    let db = db();
    let r = run(&db, "occam_ca_fwd", &["occam_ca_three"]);
    assert_eq!(
        texts(&r),
        [call("occam_ca_three", &["arg0", "0", "(u32)arg1"])]
    );
    let r = run_depth(&db, "occam_ca_fwd", &["occam_ca_three"], 1);
    assert_eq!(r.depth, 1);
    assert_eq!(
        texts(&r),
        [call(
            "occam_ca_three",
            &[
                "arg0 <- {arg0 x2, &OCCAM_CA_DATA}",
                "0",
                "(u32)arg1 <- {0x10 x2, 0x20}"
            ]
        )]
    );
    let a = &r.calls[0].args[2];
    assert_eq!(a.callers_total, Some(3));
    let from: Vec<(&str, &str)> = a
        .callers
        .iter()
        .map(|s| (s.func.as_str(), s.arg.text.as_str()))
        .collect();
    assert_eq!(
        from,
        [
            ("occam_ca_fwd_a", "0x10"),
            ("occam_ca_fwd_b", "0x20"),
            ("occam_ca_fwd_c", "0x10")
        ]
    );
    // Two levels: the callers' own arguments are followed too (nobody calls them).
    let r = run_depth(&db, "occam_ca_fwd", &["occam_ca_three"], 2);
    let a = &r.calls[0].args[0];
    assert_eq!(a.callers[0].arg.text, "arg0 <- {}");
    assert_eq!(a.callers[0].arg.callers_total, Some(0));
}
