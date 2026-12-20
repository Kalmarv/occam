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
    let callees = callees.iter().map(|c| db.resolve(c).unwrap()).collect();
    db.call_args(db.resolve(func).unwrap(), &CallArgsOptions { callees })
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
            call("occam_ca_sink", &["1", "[OCCAM_CA_DATA]", "?", "?"]),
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
    assert_eq!((r.args_total, r.args_resolved), (16, 14));
    assert_eq!(r.calls_resolved, 4);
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
