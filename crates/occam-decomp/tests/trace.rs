//! `occam bin trace` and `occam bin icall` on hand-assembled fixtures in this test binary
//! (needs a Ghidra install for `x86-64.sla`; skipped without one).

use std::hint::black_box;
use std::path::PathBuf;
use std::sync::Once;

use occam_bin::{BinDb, OpenOptions};
use occam_decomp::trace::{
    IcallEvidence, Leaf, Start, TraceOptions, TraceReport, icall_evidence, trace_backward,
    trace_forward,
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
    ".text",
);

#[unsafe(no_mangle)]
pub static mut OCCAM_TR_SETTING: u32 = 0x3f80_0000;

unsafe extern "C" {
    fn occam_tr_set_a();
    fn occam_tr_set_b(on: u32);
    fn occam_tr_read() -> f32;
    fn occam_tr_caller(_: usize, settings: *const u8, overwrite: u32) -> u32;
    fn occam_tr_vuser() -> u32;
    fn occam_tr_switch(k: u32) -> u32;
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
    Some(icall_evidence(&mut b, db, site, &TraceOptions::default(), 16).unwrap())
}

fn leaf<'r>(r: &'r TraceReport, pred: impl Fn(&Leaf) -> bool) -> &'r Leaf {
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
