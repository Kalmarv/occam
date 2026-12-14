//! Index facts for control and data flow on this test binary's hand-assembled fixtures: switch
//! tables, stripped vtables with their installs, indirect call sites by slot, typed constants
//! in `disasm` (and float constants that are no strings) and the `deps` footprint.

use std::hint::black_box;
use std::path::PathBuf;
use std::sync::Once;

use occam_bin::{BinDb, DepsOptions, OpenOptions};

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
    // deps: a root calling a leaf that reads the TLS array, writes a global and calls
    // through a register.
    ".globl occam_flow_deps_leaf",
    ".p2align 4",
    "occam_flow_deps_leaf:",
    "mov rax, qword ptr gs:[0x58]",
    "mov dword ptr [rip + OCCAM_FLOW_STATE], 1",
    "jmp rdx",
    ".globl occam_flow_deps_root",
    ".p2align 4",
    "occam_flow_deps_root:",
    "sub rsp, 0x28",
    "call occam_flow_deps_leaf",
    "add rsp, 0x28",
    "ret",
    ".section .rdata,\"dr\"",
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
    ".text",
);

#[unsafe(no_mangle)]
pub static mut OCCAM_FLOW_STATE: u32 = 0;

unsafe extern "C" {
    fn occam_flow_switch(n: u32) -> u32;
    fn occam_flow_msvc_switch(n: u32) -> u32;
    fn occam_flow_ctor(p: *mut usize) -> *mut usize;
    fn occam_flow_vcall(p: *mut usize) -> u32;
    fn occam_flow_float() -> f32;
    fn occam_flow_deps_root(a: usize, f: usize);
}

fn tmp() -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("occam-bin-flow")
}

static BUILD: Once = Once::new();

fn db() -> BinDb {
    black_box(occam_flow_switch as unsafe extern "C" fn(u32) -> u32);
    black_box(occam_flow_msvc_switch as unsafe extern "C" fn(u32) -> u32);
    black_box(occam_flow_ctor as unsafe extern "C" fn(*mut usize) -> *mut usize);
    black_box(occam_flow_vcall as unsafe extern "C" fn(*mut usize) -> u32);
    black_box(occam_flow_float as unsafe extern "C" fn() -> f32);
    black_box(occam_flow_deps_root as unsafe extern "C" fn(usize, usize));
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
        let mut obj = 0usize;
        occam_flow_ctor(&mut obj);
        assert_eq!(occam_flow_vcall(&mut obj), 2);
        assert!((occam_flow_float() - 0.9 / 1600.0).abs() < 1e-7);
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
