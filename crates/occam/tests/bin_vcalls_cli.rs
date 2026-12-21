//! `occam bin vcalls --vtable/--func` on this test binary: two stripped vtables (`A`, `B`)
//! installed by their constructors, a call through slot 1 on a constructed `A`, one on a
//! constructed `B`, and one on an object nothing traces. The filter keeps the matching site,
//! counts the others, lists untraced ones with `--untyped`, and `--func` alone picks its slot.
#![cfg(windows)]

use std::hint::black_box;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::OnceLock;

std::arch::global_asm!(
    ".globl occam_vcli_a_m0",
    ".p2align 4",
    "occam_vcli_a_m0:",
    "xor eax, eax",
    "ret",
    ".globl occam_vcli_a_m1",
    ".p2align 4",
    "occam_vcli_a_m1:",
    "mov eax, 1",
    "ret",
    ".globl occam_vcli_b_m0",
    ".p2align 4",
    "occam_vcli_b_m0:",
    "mov eax, 10",
    "ret",
    ".globl occam_vcli_b_m1",
    ".p2align 4",
    "occam_vcli_b_m1:",
    "mov eax, 11",
    "ret",
    ".globl occam_vcli_a_ctor",
    ".p2align 4",
    "occam_vcli_a_ctor:",
    "lea rax, [rip + occam_vcli_vt_a]",
    "mov qword ptr [rcx], rax",
    "mov rax, rcx",
    "ret",
    ".globl occam_vcli_b_ctor",
    ".p2align 4",
    "occam_vcli_b_ctor:",
    "lea rax, [rip + occam_vcli_vt_b]",
    "mov qword ptr [rcx], rax",
    "mov rax, rcx",
    "ret",
    ".globl occam_vcli_call_a",
    ".p2align 4",
    "occam_vcli_call_a:",
    "push rbx",
    "sub rsp, 0x20",
    "mov rbx, rcx",
    "call occam_vcli_a_ctor",
    "mov rax, qword ptr [rbx]",
    "mov rcx, rbx",
    "call qword ptr [rax + 8]",
    "add rsp, 0x20",
    "pop rbx",
    "ret",
    ".globl occam_vcli_call_b",
    ".p2align 4",
    "occam_vcli_call_b:",
    "push rbx",
    "sub rsp, 0x20",
    "mov rbx, rcx",
    "call occam_vcli_b_ctor",
    "mov rax, qword ptr [rbx]",
    "mov rcx, rbx",
    "call qword ptr [rax + 8]",
    "add rsp, 0x20",
    "pop rbx",
    "ret",
    ".globl occam_vcli_call_any",
    ".p2align 4",
    "occam_vcli_call_any:",
    "mov rcx, rdx",
    "mov rax, qword ptr [rdx]",
    "jmp qword ptr [rax + 8]",
    ".section .rdata,\"dr\"",
    ".p2align 3",
    ".globl occam_vcli_vt_a",
    "occam_vcli_vt_a:",
    ".quad occam_vcli_a_m0",
    ".quad occam_vcli_a_m1",
    ".quad 0",
    ".globl occam_vcli_vt_b",
    "occam_vcli_vt_b:",
    ".quad occam_vcli_b_m0",
    ".quad occam_vcli_b_m1",
    ".quad 0",
    ".text",
);

unsafe extern "C" {
    fn occam_vcli_call_a(obj: *mut u64) -> u32;
    fn occam_vcli_call_b(obj: *mut u64) -> u32;
    fn occam_vcli_call_any(_: u64, obj: *mut u64) -> u32;
}

fn db_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("occam-bin-vcalls-cli")
}

/// Runs `occam bin vcalls <this exe> <rest...> --db <dir>`, indexing once first.
fn vcalls(rest: &[&str]) -> Output {
    black_box(occam_vcli_call_a as unsafe extern "C" fn(*mut u64) -> u32);
    black_box(occam_vcli_call_b as unsafe extern "C" fn(*mut u64) -> u32);
    black_box(occam_vcli_call_any as unsafe extern "C" fn(u64, *mut u64) -> u32);
    static INDEXED: OnceLock<()> = OnceLock::new();
    let db = db_dir();
    let db = db.to_str().unwrap();
    let exe = std::env::current_exe().unwrap();
    INDEXED.get_or_init(|| {
        let _ = std::fs::remove_dir_all(db);
        let o = Command::new(env!("CARGO_BIN_EXE_occam"))
            .args(["bin", "index"])
            .arg(&exe)
            .args(["--db", db])
            .output()
            .unwrap();
        assert!(o.status.success());
    });
    Command::new(env!("CARGO_BIN_EXE_occam"))
        .args(["bin", "vcalls"])
        .arg(&exe)
        .args(rest)
        .args(["--db", db])
        .output()
        .unwrap()
}

fn ok(rest: &[&str]) -> String {
    let o = vcalls(rest);
    assert!(
        o.status.success(),
        "{rest:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn fixtures_behave() {
    let mut obj = [0u64; 1];
    unsafe {
        assert_eq!(occam_vcli_call_a(obj.as_mut_ptr()), 1);
        assert_eq!(occam_vcli_call_b(obj.as_mut_ptr()), 11);
        assert_eq!(occam_vcli_call_any(0, obj.as_mut_ptr()), 11);
    }
}

#[test]
fn vtable_filter_json() {
    let v: serde_json::Value =
        serde_json::from_str(&ok(&["0x8", "--vtable", "occam_vcli_vt_a", "--json"])).unwrap();
    assert_eq!(v["schema"], "occam.bin.vcalls");
    assert_eq!(v["schema_version"], 2);
    let f = &v["filter"];
    assert_eq!(
        (f["matched"].as_u64(), f["exact"].as_bool()),
        (Some(1), Some(false))
    );
    assert!(f["other"].as_u64().unwrap() >= 1, "{f}");
    assert!(f["untyped"].as_u64().unwrap() >= 1, "{f}");
    assert_eq!(f["accepted"][0]["name"], "occam_vcli_vt_a");
    assert_eq!(
        (v["total"].as_u64(), v["shown"].as_u64()),
        (Some(1), Some(1))
    );
    assert_eq!(v["truncated"], false);
    let s = &v["sites"][0];
    assert!(
        s["at"].as_str().unwrap().starts_with("occam_vcli_call_a+"),
        "{s}"
    );
    assert_eq!(s["matched"], true);
    let r = &s["receiver"];
    assert_eq!(
        (&r["how"], &r["via"], &r["vtables"][0]["name"]),
        (
            &"constructed".into(),
            &"occam_vcli_a_ctor".into(),
            &"occam_vcli_vt_a".into()
        )
    );
    // Only the accepted vtable's slot function is a target.
    assert_eq!(v["targets"].as_array().unwrap().len(), 1);
    assert_eq!(v["targets"][0]["func"], "occam_vcli_a_m1");
}

#[test]
fn func_filter_text_and_untyped() {
    // No offset: the slot holding the function.
    let out = ok(&["--func", "occam_vcli_b_m1", "--untyped", "--all"]);
    assert!(out.starts_with("VCALLS slot 1 (+0x8)"), "{out}");
    assert!(
        out.contains("filter: receiver can have a vtable holding occam_vcli_b_m1"),
        "{out}"
    );
    let sites: Vec<&str> = out
        .lines()
        .skip_while(|l| *l != "sites:")
        .skip(1)
        .take_while(|l| *l != "targets:")
        .collect();
    let b = sites
        .iter()
        .position(|l| l.contains("occam_vcli_call_b+"))
        .expect("the B call");
    assert!(
        sites[b].ends_with("<- constructed rcx (occam_vcli_b_ctor): occam_vcli_vt_b"),
        "{}",
        sites[b]
    );
    let any = sites
        .iter()
        .position(|l| l.contains("occam_vcli_call_any+"))
        .expect("the untraced call, with --untyped");
    assert!(
        b < any && sites[any].ends_with("<- not traced"),
        "{sites:?}"
    );
    assert!(!out.contains("occam_vcli_call_a+"), "{out}");
}

#[test]
fn bad_filters_say_why() {
    let o = vcalls(&["0x8", "--vtable", "occam_vcli_a_m0"]);
    assert!(!o.status.success());
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("is not an indexed vtable"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let o = vcalls(&["--func", "occam_vcli_a_ctor"]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("is in no indexed vtable"));
}
