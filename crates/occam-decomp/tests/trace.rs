//! `occam bin trace` and `occam bin icall` on hand-assembled fixtures in this test binary
//! (needs a Ghidra install for `x86-64.sla`; skipped without one).

use std::hint::black_box;
use std::path::PathBuf;
use std::sync::Once;

use occam_bin::{BinDb, OpenOptions};
use occam_decomp::trace::{
    IcallEvidence, IcallLimits, Leaf, Start, TraceOptions, TraceReport, icall_evidence,
    trace_backward, trace_forward,
};

mod common;

std::arch::global_asm!(
    // A setting: an initial value in the image, one unconditional and one conditional writer,
    // and a reader.
    ".globl occam_tr_set_a",
    ".p2align 4",
    "occam_tr_set_a:",
    "mov dword ptr [rip + OCCAM_TR_SETTING], 0x40000000",
    "ret",
    ".globl occam_tr_set_b",
    ".p2align 4",
    "occam_tr_set_b:",
    "test ecx, ecx",
    "je .Ltr_b_end",
    "mov dword ptr [rip + OCCAM_TR_SETTING], 0x40400000",
    ".Ltr_b_end:",
    "ret",
    ".globl occam_tr_read",
    ".p2align 4",
    "occam_tr_read:",
    "movss xmm0, dword ptr [rip + OCCAM_TR_SETTING]",
    "ret",
    // The width a script sees: a field of the object it is given.
    ".globl occam_tr_width",
    ".p2align 4",
    "occam_tr_width:",
    "mov eax, dword ptr [rcx + 0x48]",
    "ret",
    // Its caller copies a 32-byte record (fields 0x40..0x60) from the settings in rdx into a
    // stack object, overwrites the width when r8d is set, then calls it.
    ".globl occam_tr_caller",
    ".p2align 4",
    "occam_tr_caller:",
    "sub rsp, 0x88",
    "vmovups ymm0, ymmword ptr [rdx + 0x40]",
    "vmovups ymmword ptr [rsp + 0x60], ymm0",
    "test r8d, r8d",
    "je .Ltr_c_skip",
    "mov dword ptr [rsp + 0x68], 800",
    ".Ltr_c_skip:",
    "lea rcx, [rsp + 0x20]",
    "vzeroupper",
    "call occam_tr_width",
    "add rsp, 0x88",
    "ret",
    // A virtual call on an object whose vtable a constructor installs.
    ".globl occam_tr_vget",
    ".p2align 4",
    "occam_tr_vget:",
    "mov eax, 1280",
    "ret",
    ".globl occam_tr_vother",
    ".p2align 4",
    "occam_tr_vother:",
    "mov eax, 7",
    "ret",
    ".globl occam_tr_ctor",
    ".p2align 4",
    "occam_tr_ctor:",
    "lea rax, [rip + occam_tr_vtbl]",
    "mov qword ptr [rcx], rax",
    "ret",
    ".globl occam_tr_vuser",
    ".p2align 4",
    "occam_tr_vuser:",
    "sub rsp, 0x38",
    "lea rcx, [rsp + 0x20]",
    "call occam_tr_ctor",
    "lea rcx, [rsp + 0x20]",
    "mov rax, qword ptr [rcx]",
    ".globl occam_tr_vsite",
    "occam_tr_vsite:",
    "call qword ptr [rax + 8]",
    "add rsp, 0x38",
    "ret",
    // A settings struct written only through pointers formed by `lea`: directly, and by a
    // callee it is passed to; and read through a pointer.
    ".globl occam_tr_fill",
    ".p2align 4",
    "occam_tr_fill:",
    "mov dword ptr [rcx + 0x48], 1920",
    "ret",
    ".globl occam_tr_init_struct",
    ".p2align 4",
    "occam_tr_init_struct:",
    "lea rcx, [rip + OCCAM_TR_STRUCT]",
    "jmp .Ltr_init_call",
    ".Ltr_init_call:",
    "sub rsp, 0x28",
    "call occam_tr_fill",
    "add rsp, 0x28",
    "ret",
    ".globl occam_tr_set_ptr",
    ".p2align 4",
    "occam_tr_set_ptr:",
    "lea rax, [rip + OCCAM_TR_STRUCT]",
    "mov dword ptr [rax + 0x48], 2560",
    "ret",
    ".globl occam_tr_read_struct",
    ".p2align 4",
    "occam_tr_read_struct:",
    "mov eax, dword ptr [rip + OCCAM_TR_STRUCT + 0x48]",
    "ret",
    ".globl occam_tr_read_ptr",
    ".p2align 4",
    "occam_tr_read_ptr:",
    "lea rax, [rip + OCCAM_TR_STRUCT]",
    "mov eax, dword ptr [rax + 0x48]",
    "ret",
    // A function that returns its argument, called with different constants, and with a
    // setting whose value then also goes to a tail call.
    ".globl occam_tr_ident",
    ".p2align 4",
    "occam_tr_ident:",
    "mov eax, ecx",
    "ret",
    ".globl occam_tr_ctx_a",
    ".p2align 4",
    "occam_tr_ctx_a:",
    "sub rsp, 0x28",
    "mov ecx, 5",
    "call occam_tr_ident",
    "add rsp, 0x28",
    "ret",
    ".globl occam_tr_ctx_b",
    ".p2align 4",
    "occam_tr_ctx_b:",
    "sub rsp, 0x28",
    "mov ecx, 9",
    "call occam_tr_ident",
    "add rsp, 0x28",
    "ret",
    ".globl occam_tr_fwd_src",
    ".p2align 4",
    "occam_tr_fwd_src:",
    "sub rsp, 0x28",
    "mov ecx, dword ptr [rip + OCCAM_TR_FWD]",
    "call occam_tr_ident",
    "mov dword ptr [rip + OCCAM_TR_OUT], eax",
    "mov ecx, dword ptr [rip + OCCAM_TR_FWD]",
    "add rsp, 0x28",
    "jmp occam_tr_tail_dst",
    ".globl occam_tr_tail_dst",
    ".p2align 4",
    "occam_tr_tail_dst:",
    "mov dword ptr [rip + OCCAM_TR_OUT2], ecx",
    "ret",
    // A virtual method with no direct callers reading a field of `this`; its caller builds
    // the object, sets the field and calls it through slot 1.
    ".globl occam_tr_vwidth",
    ".p2align 4",
    "occam_tr_vwidth:",
    "mov eax, dword ptr [rcx + 0x10]",
    "ret",
    ".globl occam_tr_ctor2",
    ".p2align 4",
    "occam_tr_ctor2:",
    "lea rax, [rip + occam_tr_vtbl2]",
    "mov qword ptr [rcx], rax",
    "ret",
    ".globl occam_tr_vcaller",
    ".p2align 4",
    "occam_tr_vcaller:",
    "sub rsp, 0x48",
    "lea rcx, [rsp + 0x20]",
    "call occam_tr_ctor2",
    "mov dword ptr [rsp + 0x30], 3840",
    "lea rcx, [rsp + 0x20]",
    "mov rax, qword ptr [rcx]",
    "call qword ptr [rax + 8]",
    "add rsp, 0x48",
    "ret",
    // An object made by a factory from fresh heap memory: one field set inside the factory,
    // one never written.
    ".globl occam_tr_alloc",
    ".p2align 4",
    "occam_tr_alloc:",
    "sub rsp, 0x28",
    "call qword ptr [rip + __imp_GetProcessHeap]",
    "mov rcx, rax",
    "xor edx, edx",
    "mov r8d, 0x40",
    "call qword ptr [rip + __imp_HeapAlloc]",
    "add rsp, 0x28",
    "ret",
    ".globl occam_tr_factory",
    ".p2align 4",
    "occam_tr_factory:",
    "sub rsp, 0x28",
    "call occam_tr_alloc",
    "mov dword ptr [rax + 0x18], 640",
    "add rsp, 0x28",
    "ret",
    ".globl occam_tr_use_a",
    ".p2align 4",
    "occam_tr_use_a:",
    "sub rsp, 0x28",
    "call occam_tr_factory",
    ".globl occam_tr_use_a_read",
    "occam_tr_use_a_read:",
    "mov eax, dword ptr [rax + 0x18]",
    "add rsp, 0x28",
    "ret",
    ".globl occam_tr_use_b",
    ".p2align 4",
    "occam_tr_use_b:",
    "sub rsp, 0x28",
    "call occam_tr_factory",
    ".globl occam_tr_use_b_read",
    "occam_tr_use_b_read:",
    "mov eax, dword ptr [rax + 0x20]",
    "add rsp, 0x28",
    "ret",
    // A table-relative switch with a bounds check: 3 cases and a default.
    ".globl occam_tr_switch",
    ".p2align 4",
    "occam_tr_switch:",
    "cmp ecx, 2",
    "ja .Ltr_s_def",
    "mov eax, ecx",
    "lea rdx, [rip + .Ltr_s_table]",
    "movsxd rax, dword ptr [rdx + 4*rax]",
    "add rax, rdx",
    "jmp rax",
    ".Ltr_s_c0:",
    "mov eax, 10",
    "ret",
    ".Ltr_s_c1:",
    "mov eax, 11",
    "ret",
    ".Ltr_s_c2:",
    "mov eax, 12",
    "ret",
    ".Ltr_s_def:",
    "xor eax, eax",
    "ret",
    ".p2align 2",
    ".Ltr_s_table:",
    ".long .Ltr_s_c0 - .Ltr_s_table",
    ".long .Ltr_s_c1 - .Ltr_s_table",
    ".long .Ltr_s_c2 - .Ltr_s_table",
    ".section .rdata,\"dr\"",
    ".p2align 3",
    ".globl occam_tr_vtbl",
    "occam_tr_vtbl:",
    ".quad occam_tr_vother",
    ".quad occam_tr_vget",
    ".quad 0",
    ".p2align 3",
    ".globl occam_tr_vtbl2",
    "occam_tr_vtbl2:",
    ".quad occam_tr_vother",
    ".quad occam_tr_vwidth",
    ".quad 0",
    ".text",
);

#[unsafe(no_mangle)]
pub static mut OCCAM_TR_SETTING: u32 = 0x3f80_0000;

#[unsafe(no_mangle)]
pub static mut OCCAM_TR_STRUCT: [u32; 32] = [1; 32];

#[unsafe(no_mangle)]
pub static mut OCCAM_TR_FWD: u32 = 77;
#[unsafe(no_mangle)]
pub static mut OCCAM_TR_OUT: u32 = 1;
#[unsafe(no_mangle)]
pub static mut OCCAM_TR_OUT2: u32 = 1;

unsafe extern "C" {
    fn occam_tr_set_a();
    fn occam_tr_set_b(on: u32);
    fn occam_tr_read() -> f32;
    fn occam_tr_caller(_: usize, settings: *const u8, overwrite: u32) -> u32;
    fn occam_tr_vuser() -> u32;
    fn occam_tr_switch(k: u32) -> u32;
    fn occam_tr_init_struct();
    fn occam_tr_set_ptr();
    fn occam_tr_read_struct() -> u32;
    fn occam_tr_read_ptr() -> u32;
    fn occam_tr_ctx_a() -> u32;
    fn occam_tr_ctx_b() -> u32;
    fn occam_tr_fwd_src();
    fn occam_tr_vcaller() -> u32;
    fn occam_tr_use_a() -> u32;
    fn occam_tr_use_b() -> u32;
}

fn tmp() -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("occam-trace")
}

static BUILD: Once = Once::new();

fn db() -> BinDb {
    black_box(occam_tr_set_a as unsafe extern "C" fn());
    black_box(occam_tr_set_b as unsafe extern "C" fn(u32));
    black_box(occam_tr_read as unsafe extern "C" fn() -> f32);
    black_box(occam_tr_caller as unsafe extern "C" fn(usize, *const u8, u32) -> u32);
    black_box(occam_tr_vuser as unsafe extern "C" fn() -> u32);
    black_box(occam_tr_switch as unsafe extern "C" fn(u32) -> u32);
    black_box(occam_tr_init_struct as unsafe extern "C" fn());
    black_box(occam_tr_set_ptr as unsafe extern "C" fn());
    black_box(occam_tr_read_struct as unsafe extern "C" fn() -> u32);
    black_box(occam_tr_read_ptr as unsafe extern "C" fn() -> u32);
    black_box(occam_tr_ctx_a as unsafe extern "C" fn() -> u32);
    black_box(occam_tr_ctx_b as unsafe extern "C" fn() -> u32);
    black_box(occam_tr_fwd_src as unsafe extern "C" fn());
    black_box(occam_tr_vcaller as unsafe extern "C" fn() -> u32);
    black_box(occam_tr_use_a as unsafe extern "C" fn() -> u32);
    black_box(occam_tr_use_b as unsafe extern "C" fn() -> u32);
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

fn run(db: &BinDb, start: Start, forward: bool) -> Option<TraceReport> {
    let l = common::lifter().or_else(|| {
        eprintln!("skipping: no Ghidra install found");
        None
    })?;
    let program = occam_decomp::BinProgram::new(db);
    let mut b = occam_decomp::ir::Builder::new(l, &program).unwrap();
    let opts = TraceOptions::default();
    let r = if forward {
        trace_forward(&mut b, db, &start, &opts)
    } else {
        trace_backward(&mut b, db, &start, &opts)
    }
    .unwrap();
    eprintln!("{}", occam_decomp::trace::to_text(&r));
    Some(r)
}

fn evidence(db: &BinDb, site: u32) -> Option<IcallEvidence> {
    let l = common::lifter()?;
    let program = occam_decomp::BinProgram::new(db);
    let mut b = occam_decomp::ir::Builder::new(l, &program).unwrap();
    let limits = IcallLimits {
        targets: 16,
        ..Default::default()
    };
    Some(icall_evidence(&mut b, db, site, &TraceOptions::default(), limits).unwrap())
}

fn leaf(r: &TraceReport, pred: impl Fn(&Leaf) -> bool) -> &Leaf {
    r.leaves
        .iter()
        .find(|l| pred(l))
        .unwrap_or_else(|| panic!("no such leaf in {:#?}", r.leaves))
}

#[test]
fn fixtures_behave() {
    unsafe {
        let mut settings = [0u8; 0x60];
        settings[0x48..0x4c].copy_from_slice(&640u32.to_le_bytes());
        assert_eq!(occam_tr_caller(0, settings.as_ptr(), 0), 640);
        assert_eq!(occam_tr_caller(0, settings.as_ptr(), 1), 800);
        assert_eq!(occam_tr_vuser(), 1280);
        assert_eq!(occam_tr_read(), 1.0);
        let got: Vec<u32> = (0..4).map(|k| occam_tr_switch(k)).collect();
        assert_eq!(got, [10, 11, 12, 0]);
        occam_tr_set_ptr();
        assert_eq!(occam_tr_read_ptr(), 2560);
        occam_tr_init_struct();
        assert_eq!(occam_tr_read_struct(), 1920);
        assert_eq!((occam_tr_ctx_a(), occam_tr_ctx_b()), (5, 9));
        occam_tr_fwd_src();
        assert_eq!((OCCAM_TR_OUT, OCCAM_TR_OUT2), (77, 77));
        assert_eq!(occam_tr_vcaller(), 3840);
        assert_eq!(occam_tr_use_a(), 640);
    }
}

#[test]
fn a_global_traces_to_its_initial_value_and_every_writer() {
    let db = db();
    let read = db.resolve("occam_tr_read").unwrap();
    let Some(r) = run(&db, Start::Site(read), false) else {
        return;
    };
    assert!(r.complete, "{:#?}", r.lost);
    assert_eq!(r.leaves.len(), 3);
    leaf(&r, |l| l.kind == "initial" && l.text.contains("0x3f800000"));
    let a = leaf(&r, |l| {
        l.kind == "constant" && l.text.starts_with("0x40000000")
    });
    assert!(a.conditions[0].contains("occam_tr_set_a"));
    // The conditional writer names the branch that guards it.
    let b = leaf(&r, |l| {
        l.kind == "constant" && l.text.starts_with("0x40400000")
    });
    assert!(
        b.conditions[0].contains("occam_tr_set_b") && b.conditions[0].contains("which runs if"),
        "{:?}",
        b.conditions
    );
}

#[test]
fn a_field_traces_through_the_caller_overwrite_and_record_copy() {
    let db = db();
    let width = db.resolve("occam_tr_width").unwrap();
    let Some(r) = run(&db, Start::Site(width), false) else {
        return;
    };
    // The overwrite wins when r8d != 0.
    let w = leaf(&r, |l| l.kind == "constant" && l.text.starts_with("0x320"));
    assert!(
        w.conditions
            .iter()
            .any(|c| c.contains("called from occam_tr_caller")),
        "{:?}",
        w.conditions
    );
    assert!(
        w.conditions
            .iter()
            .any(|c| c.contains("R8") && c.contains("!=")),
        "{:?}",
        w.conditions
    );
    // Otherwise the copied record supplies it: field 0x48 of the settings in RDX (followed
    // further into this test's own caller).
    let conds = path_to(&r.root, &|n| {
        n.kind == "field" && n.text.starts_with("[RDX+0x48]")
    })
    .unwrap_or_else(|| panic!("no [RDX+0x48] field in {:#?}", r.root));
    assert!(
        conds.iter().any(|c| c.contains("R8") && c.contains("==")),
        "{conds:?}"
    );
    let copy = path_to(&r.root, &|n| {
        n.kind == "stored" && n.insn.as_deref().is_some_and(|i| i.starts_with("vmovups"))
    });
    assert!(copy.is_some(), "the record copy is a step");
}

/// The conditions on the path from `n` to the first node matching `pred`.
fn path_to(
    n: &occam_decomp::trace::Node,
    pred: &dyn Fn(&occam_decomp::trace::Node) -> bool,
) -> Option<Vec<String>> {
    let here: Vec<String> = n.condition.iter().cloned().collect();
    if pred(n) {
        return Some(here);
    }
    for c in &n.children {
        if let Some(mut rest) = path_to(c, pred) {
            let mut all = here.clone();
            all.append(&mut rest);
            return Some(all);
        }
    }
    None
}

#[test]
fn a_virtual_call_is_resolved_through_its_constructor() {
    let db = db();
    let site = db.resolve("occam_tr_vsite").unwrap();
    let Some(ev) = evidence(&db, site) else {
        return;
    };
    assert_eq!(
        (ev.shape, ev.slot, ev.certainty),
        ("vtable", Some(1), "certain"),
        "{ev:#?}"
    );
    let vget = db.resolve("occam_tr_vget").unwrap();
    assert_eq!(ev.targets.len(), 1);
    assert_eq!(ev.targets[0].func_rva, vget);
    let vt = &ev.targets[0].vtables[0];
    assert_eq!(vt.source, "stripped");
    let ctor = db.resolve("occam_tr_ctor").unwrap();
    assert!(vt.installed_by.iter().any(|i| i.func_rva == ctor));
    // The return value flows out of the virtual call.
    let user = db.resolve("occam_tr_vuser").unwrap();
    let Some(r) = run(&db, Start::Ret(user, false), false) else {
        return;
    };
    let c = leaf(&r, |l| l.kind == "constant" && l.text.starts_with("0x500"));
    assert!(
        c.conditions
            .iter()
            .any(|x| x.contains("dispatches to occam_tr_vget")),
        "{:?}",
        c.conditions
    );
}

#[test]
fn a_global_traces_forward_to_its_readers() {
    let db = db();
    let g = db.resolve("OCCAM_TR_SETTING").unwrap();
    let Some(r) = run(&db, Start::Global(g, 4), true) else {
        return;
    };
    let read = db.resolve("occam_tr_read").unwrap();
    fn find(n: &occam_decomp::trace::Node, kind: &str, f: u32) -> bool {
        (n.kind == kind && n.func_rva == Some(f)) || n.children.iter().any(|c| find(c, kind, f))
    }
    assert!(find(&r.root, "read_by", read), "{:#?}", r.root);
    let writers = r
        .root
        .children
        .iter()
        .find(|c| c.kind == "writers")
        .expect("writers listed");
    assert_eq!(writers.notes.len(), 2);
}

#[test]
fn a_switch_is_followed_into_its_cases() {
    use occam_decomp::ir::{IrOptions, Term, lift_indexed};
    let db = db();
    let sw = db.resolve("occam_tr_switch").unwrap();
    let Some(l) = common::lifter() else {
        return;
    };
    let f = lift_indexed(l, &db, sw, &IrOptions::default()).unwrap();
    let cases: Vec<_> = f
        .blocks
        .iter()
        .filter_map(|b| match &b.term {
            Term::Switch { cases, .. } => Some(cases),
            _ => None,
        })
        .collect();
    assert_eq!(cases.len(), 1);
    assert_eq!(cases[0].len(), 3);
    assert!(f.unsupported.iter().all(|u| u.kind != "indirect_jump"));
    // Each case's return value names the case that produces it.
    let Some(r) = run(&db, Start::Ret(sw, false), false) else {
        return;
    };
    assert!(r.complete, "{:#?}", r.lost);
    for (k, v) in [(0, "0xa"), (1, "0xb"), (2, "0xc")] {
        let c = leaf(&r, |l| l.kind == "constant" && l.text.starts_with(v));
        assert!(
            c.conditions
                .iter()
                .any(|x| x.contains(&format!("takes case {k}"))),
            "{:?}",
            c.conditions
        );
    }
    leaf(&r, |l| l.kind == "constant" && l.text.starts_with("0 (xor"));
}

#[test]
fn writes_and_reads_through_a_taken_address_are_followed() {
    let db = db();
    let read = db.resolve("occam_tr_read_struct").unwrap();
    let Some(r) = run(&db, Start::Site(read), false) else {
        return;
    };
    assert!(r.complete, "{:#?}", r.lost);
    leaf(&r, |l| {
        l.kind == "initial" && l.text == "initial value in the image: 0x1"
    });
    // Stored through the pointer `lea` formed.
    let direct = leaf(&r, |l| l.kind == "constant" && l.text.starts_with("0xa00"));
    assert!(
        direct
            .conditions
            .iter()
            .any(|c| c.contains("written by occam_tr_set_ptr")),
        "{:?}",
        direct.conditions
    );
    // Written by the callee the pointer is passed to.
    let callee = leaf(&r, |l| l.kind == "constant" && l.text.starts_with("0x780"));
    assert!(
        callee
            .conditions
            .iter()
            .any(|c| c.contains("passed by occam_tr_init_struct")),
        "{:?}",
        callee.conditions
    );
    // Forward: the read through a pointer is found too.
    let g = db.resolve("OCCAM_TR_STRUCT").unwrap();
    let Some(f) = run(&db, Start::Global(g + 0x48, 4), true) else {
        return;
    };
    let via_ptr = db.resolve("occam_tr_read_ptr").unwrap();
    fn find(n: &occam_decomp::trace::Node, f: u32) -> bool {
        (n.kind == "read_by" && n.func_rva == Some(f)) || n.children.iter().any(|c| find(c, f))
    }
    assert!(find(&f.root, via_ptr), "{:#?}", f.root);
    assert!(find(&f.root, read), "{:#?}", f.root);
}

/// Whether any node under `n` is in function `f`.
fn touches(n: &occam_decomp::trace::Node, f: u32) -> bool {
    n.func_rva == Some(f) || n.children.iter().any(|c| touches(c, f))
}

#[test]
fn a_callee_s_parameter_comes_from_the_call_it_was_entered_through() {
    let db = db();
    let a = db.resolve("occam_tr_ctx_a").unwrap();
    let Some(r) = run(&db, Start::Ret(a, false), false) else {
        return;
    };
    assert!(r.complete, "{:#?}", r.lost);
    assert_eq!(r.leaves.len(), 1, "{:#?}", r.leaves);
    let c = leaf(&r, |l| l.kind == "constant" && l.text == "0x5");
    assert!(
        c.conditions
            .iter()
            .any(|x| x.contains("back in occam_tr_ctx_a")),
        "{:?}",
        c.conditions
    );
}

#[test]
fn a_value_is_followed_forward_through_a_call_s_return_and_a_tail_call() {
    let db = db();
    let g = db.resolve("OCCAM_TR_FWD").unwrap();
    let Some(r) = run(&db, Start::Global(g, 4), true) else {
        return;
    };
    fn stored(n: &occam_decomp::trace::Node, what: &str) -> bool {
        (n.kind == "stored_to" && n.text.contains(what))
            || n.children.iter().any(|c| stored(c, what))
    }
    assert!(stored(&r.root, "OCCAM_TR_OUT2"), "{:#?}", r.root);
    assert!(stored(&r.root, "OCCAM_TR_OUT"), "{:#?}", r.root);
    // The identity function returns to the call that passed the value, not to its other
    // callers.
    for other in ["occam_tr_ctx_a", "occam_tr_ctx_b"] {
        let f = db.resolve(other).unwrap();
        assert!(!touches(&r.root, f), "{other} in {:#?}", r.root);
    }
    assert!(
        !r.lost.iter().any(|l| l.text.contains("tail")),
        "{:#?}",
        r.lost
    );
}

#[test]
fn a_virtual_method_s_parameter_is_followed_into_its_virtual_callers() {
    let db = db();
    let m = db.resolve("occam_tr_vwidth").unwrap();
    let Some(r) = run(&db, Start::Site(m), false) else {
        return;
    };
    let c = leaf(&r, |l| l.kind == "constant" && l.text.starts_with("0xf00"));
    assert!(
        c.conditions
            .iter()
            .any(|x| x.contains("called virtually from occam_tr_vcaller") && x.contains("certain")),
        "{:?}",
        c.conditions
    );
    // The other call through slot 1 dispatches to occam_tr_vget: ruled out.
    let user = db.resolve("occam_tr_vuser").unwrap();
    assert!(!touches(&r.root, user), "{:#?}", r.root);
    // This binary's other slot-1 calls (the standard library's `dyn` calls) cannot be
    // resolved: listed once, not followed.
    assert_eq!(r.lost.len(), 1, "{:#?}", r.lost);
    assert!(
        r.lost[0].text.contains("could not be resolved"),
        "{:#?}",
        r.lost
    );
}

#[test]
fn a_field_of_an_object_made_by_a_factory_is_followed_into_it() {
    let db = db();
    let a = db.resolve("occam_tr_use_a_read").unwrap();
    let Some(r) = run(&db, Start::Site(a), false) else {
        return;
    };
    assert!(r.complete, "{:#?}", r.lost);
    let c = leaf(&r, |l| l.kind == "constant" && l.text.starts_with("0x280"));
    assert!(
        c.conditions
            .iter()
            .any(|x| x.contains("occam_tr_factory returns at")),
        "{:?}",
        c.conditions
    );
    // A field nothing writes: fresh memory from the allocator the factory calls.
    let b = db.resolve("occam_tr_use_b_read").unwrap();
    let Some(r) = run(&db, Start::Site(b), false) else {
        return;
    };
    assert!(r.complete, "{:#?}", r.lost);
    let f = leaf(&r, |l| l.kind == "fresh");
    assert!(f.text.contains("HeapAlloc"), "{f:?}");
}
