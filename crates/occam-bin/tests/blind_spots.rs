//! Getters and value flow, indirect-edge completeness, and import splits on this test binary's
//! hand-assembled fixtures, shaped after a game's per-player array read through a getter whose
//! result is published to a global and handed to a job callback, a dispatcher calling through
//! a function table, and a startup function where one leaf brings in an import.

use std::hint::black_box;
use std::path::PathBuf;
use std::sync::Once;

use occam_bin::{BinDb, FlowOptions, ImpactOptions, OpenOptions, SplitOptions};

std::arch::global_asm!(
    // `return players[i]->field_50`.
    ".globl occam_bs_getter",
    ".p2align 4",
    "occam_bs_getter:",
    "mov eax, ecx",
    "lea rdx, [rip + OCCAM_BS_ARR]",
    "mov rax, qword ptr [rdx + 8*rax]",
    "mov rax, qword ptr [rax + 0x50]",
    "ret",
    // `*out = players[i]->field_60` (16 bytes), xmm0 left holding the same value.
    ".globl occam_bs_out_getter",
    ".p2align 4",
    "occam_bs_out_getter:",
    "mov eax, edx",
    "lea r8, [rip + OCCAM_BS_ARR]",
    "mov rax, qword ptr [r8 + 8*rax]",
    "movups xmm0, xmmword ptr [rax + 0x60]",
    "movups xmmword ptr [rcx], xmm0",
    "ret",
    // Reads the array but also writes a global: no getter.
    ".globl occam_bs_not_getter",
    ".p2align 4",
    "occam_bs_not_getter:",
    "mov qword ptr [rip + OCCAM_BS_CB], 1",
    "mov rax, qword ptr [rip + OCCAM_BS_ARR]",
    "ret",
    // Publishes the getter's result to a global.
    ".globl occam_bs_publish",
    ".p2align 4",
    "occam_bs_publish:",
    "sub rsp, 0x28",
    "xor ecx, ecx",
    "call occam_bs_getter",
    "mov qword ptr [rip + OCCAM_BS_DST], rax",
    "add rsp, 0x28",
    "ret",
    // Builds a job `{fn, ..., +0x28: value}` and queues it.
    ".globl occam_bs_submit",
    ".p2align 4",
    "occam_bs_submit:",
    "mov rax, qword ptr [rip + OCCAM_BS_DST]",
    "lea rcx, [rip + occam_bs_job_fn]",
    "mov qword ptr [rip + OCCAM_BS_JOB], rcx",
    "mov qword ptr [rip + OCCAM_BS_JOB + 0x28], rax",
    "lea rcx, [rip + OCCAM_BS_JOB]",
    "jmp occam_bs_queue",
    ".globl occam_bs_queue",
    ".p2align 4",
    "occam_bs_queue:",
    "ret",
    // The job's callback reads the value from the job it is given.
    ".globl occam_bs_job_fn",
    ".p2align 4",
    "occam_bs_job_fn:",
    "mov rax, qword ptr [rcx + 0x28]",
    "mov rax, qword ptr [rax + 0x10]",
    "ret",
    // Every indirect edge kind: a table call, a slot call, a register call, a callback
    // address taken, and an indirect tail jump.
    ".globl occam_bs_dispatch",
    ".p2align 4",
    "occam_bs_dispatch:",
    "push rbx",
    "sub rsp, 0x20",
    "mov rbx, rcx",
    "mov eax, edx",
    "call qword ptr [rbx + 8*rax]",
    "call qword ptr [rbx + 0x18]",
    "call rbx",
    "lea rax, [rip + occam_bs_split_pure]",
    "mov qword ptr [rip + OCCAM_BS_CB], rax",
    "add rsp, 0x20",
    "pop rbx",
    "jmp rax",
    // A root whose second callee reaches the import through two paths into one leaf.
    ".globl occam_bs_split_root",
    ".p2align 4",
    "occam_bs_split_root:",
    "sub rsp, 0x28",
    "call occam_bs_split_pure",
    "call occam_bs_split_mid",
    "add rsp, 0x28",
    "ret",
    ".globl occam_bs_split_pure",
    ".p2align 4",
    "occam_bs_split_pure:",
    "mov eax, 1",
    "ret",
    ".globl occam_bs_split_mid",
    ".p2align 4",
    "occam_bs_split_mid:",
    "sub rsp, 0x28",
    "call occam_bs_split_a",
    "call occam_bs_split_b",
    "add rsp, 0x28",
    "ret",
    ".globl occam_bs_split_a",
    ".p2align 4",
    "occam_bs_split_a:",
    "jmp occam_bs_split_leaf",
    ".globl occam_bs_split_b",
    ".p2align 4",
    "occam_bs_split_b:",
    "sub rsp, 0x28",
    "call occam_bs_split_leaf",
    "add rsp, 0x28",
    "ret",
    ".globl occam_bs_split_leaf",
    ".p2align 4",
    "occam_bs_split_leaf:",
    "sub rsp, 0x28",
    "call qword ptr [rip + __imp_GetTickCount]",
    "add rsp, 0x28",
    "ret",
);

#[unsafe(no_mangle)]
pub static mut OCCAM_BS_ARR: [usize; 4] = [0; 4];
#[unsafe(no_mangle)]
pub static mut OCCAM_BS_DST: usize = 0;
#[unsafe(no_mangle)]
pub static mut OCCAM_BS_JOB: [usize; 8] = [0; 8];
#[unsafe(no_mangle)]
pub static mut OCCAM_BS_CB: usize = 0;

unsafe extern "C" {
    fn occam_bs_getter(i: u32) -> u64;
    fn occam_bs_out_getter(out: *mut [u64; 2], i: u32);
    fn occam_bs_not_getter() -> usize;
    fn occam_bs_publish();
    fn occam_bs_submit();
    fn occam_bs_job_fn(job: *const usize) -> u64;
    fn occam_bs_dispatch(table: usize, i: u32);
    fn occam_bs_split_root();
}

// Links kernel32's import library for the `__imp_GetTickCount` slot.
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetTickCount() -> u32;
}

fn tmp() -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("occam-bin-blind-spots")
}

static BUILD: Once = Once::new();

fn db() -> BinDb {
    black_box(occam_bs_getter as unsafe extern "C" fn(u32) -> u64);
    black_box(occam_bs_out_getter as unsafe extern "C" fn(*mut [u64; 2], u32));
    black_box(occam_bs_not_getter as unsafe extern "C" fn() -> usize);
    black_box(occam_bs_publish as unsafe extern "C" fn());
    black_box(occam_bs_submit as unsafe extern "C" fn());
    black_box(occam_bs_job_fn as unsafe extern "C" fn(*const usize) -> u64);
    black_box(occam_bs_dispatch as unsafe extern "C" fn(usize, u32));
    black_box(occam_bs_split_root as unsafe extern "C" fn());
    black_box(GetTickCount as unsafe extern "system" fn() -> u32);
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
    let player: [u64; 16] = std::array::from_fn(|i| i as u64 * 0x100);
    unsafe {
        OCCAM_BS_ARR[0] = player.as_ptr() as usize;
        assert_eq!(occam_bs_getter(0), 0xa00);
        let mut out = [0u64; 2];
        occam_bs_out_getter(&mut out, 0);
        assert_eq!(out, [0xc00, 0xd00]);
        occam_bs_split_root();
    }
}

#[test]
fn getters_return_values_reached_from_the_global() {
    let db = db();
    let arr = db.resolve("OCCAM_BS_ARR").unwrap();
    let f = |n: &str| db.resolve(n).unwrap();
    let gs = db.getters(arr, 8).unwrap();
    let get = |rva: u32| gs.iter().find(|g| g.rva == rva);
    let g = get(f("occam_bs_getter")).expect("the getter");
    assert_eq!(
        (g.returns.as_str(), g.how.as_str(), g.loads),
        ("[[OCCAM_BS_ARR+i*8]+0x50]", "rax", 2),
        "{g:?}"
    );
    assert!(
        g.callers
            .iter()
            .any(|c| c.func_rva == f("occam_bs_publish") && c.kind == "call"),
        "{:?}",
        g.callers
    );
    let o = get(f("occam_bs_out_getter")).expect("the out getter");
    assert_eq!(
        (o.returns.as_str(), o.how.as_str()),
        ("[[OCCAM_BS_ARR+i*8]+0x60]", "[rcx]"),
        "{o:?}"
    );
    assert!(get(f("occam_bs_not_getter")).is_none(), "{gs:?}");

    // `xrefs --through-getters` attributes the getter's callers.
    let hits = db.xrefs_through_getters(arr).unwrap();
    assert!(
        hits.iter().any(|h| h.kind == "getter"
            && h.func_rva == Some(f("occam_bs_publish"))
            && h.base.as_deref() == Some("occam_bs_getter() = [[OCCAM_BS_ARR+i*8]+0x50]")),
        "{hits:?}"
    );
    // `reads` lists them.
    let r = db.reads(arr, 8, 50, None).unwrap();
    assert!(r.getters.iter().any(|g| g.rva == f("occam_bs_getter")));
}

#[test]
fn flow_follows_a_getter_into_a_global_and_a_job_callback() {
    let db = db();
    let arr = db.resolve("OCCAM_BS_ARR").unwrap();
    let dst = db.resolve("OCCAM_BS_DST").unwrap();
    let job = db.resolve("OCCAM_BS_JOB").unwrap();
    let f = |n: &str| db.resolve(n).unwrap();
    let r = db.flow(arr, &FlowOptions::default()).unwrap();
    let node = |kind: &str, rva: u32| {
        r.nodes
            .iter()
            .find(|n| n.kind == kind && n.rva == rva)
            .unwrap_or_else(|| panic!("no {kind} node at 0x{rva:x}: {:#?}", r.nodes))
    };
    let getter = node("returns", f("occam_bs_getter"));
    assert_eq!((getter.hop, getter.parent), (1, Some(0)));
    let g = node("global", dst);
    assert_eq!((g.hop, g.parent), (2, Some(getter.id)), "{g:?}");
    let field = node("global", job + 0x28);
    assert_eq!((field.hop, field.parent), (3, Some(g.id)), "{field:?}");
    let cb = node("field", f("occam_bs_job_fn"));
    assert_eq!((cb.hop, cb.parent), (4, Some(field.id)), "{cb:?}");
    assert_eq!(cb.label, "occam_bs_job_fn [rcx+0x28]");
    let whats: Vec<&str> = cb.sites.iter().map(|s| s.what.as_str()).collect();
    assert!(
        whats.contains(&"load") && whats.contains(&"deref +0x10"),
        "{whats:?}"
    );

    // One hop fewer stops before the callback.
    let short = db
        .flow(
            arr,
            &FlowOptions {
                hops: 3,
                ..Default::default()
            },
        )
        .unwrap();
    assert!(short.nodes.iter().all(|n| n.kind != "field" && n.hop <= 3));
}

#[test]
fn impact_reports_every_indirect_edge_leaving_the_cut() {
    let db = db();
    let f = |n: &str| db.resolve(n).unwrap();
    let exact = ImpactOptions {
        exact: true,
        ..Default::default()
    };
    let r = db.impact(&[f("occam_bs_dispatch")], &exact).unwrap();
    let c = &r.completeness;
    assert!(!c.complete);
    let details = |l: &occam_bin::IndirectSites| -> Vec<String> {
        l.sites.iter().map(|s| s.detail.clone()).collect()
    };
    assert_eq!(details(&c.unresolved_indirect_calls), ["call rbx"]);
    assert_eq!(
        details(&c.table_dispatches),
        ["call [rbx+rax*8]", "call [rbx+0x18]"]
    );
    assert_eq!(details(&c.tail_jumps), ["jmp rax"]);
    assert_eq!(details(&c.callback_escapes), ["&occam_bs_split_pure"]);

    let clean = db.impact(&[f("occam_bs_split_pure")], &exact).unwrap();
    assert!(clean.completeness.complete, "{:?}", clean.completeness);
}

#[test]
fn split_imports_finds_the_one_leaf_every_path_needs() {
    let db = db();
    let f = |n: &str| db.resolve(n).unwrap();
    let r = db
        .split_imports(
            f("occam_bs_split_root"),
            &SplitOptions {
                by: vec!["KERNEL32".into()],
                sinks: Vec::new(),
                depth: 16,
                max_functions: 4096,
                stop: Vec::new(),
                limit: 8,
            },
        )
        .unwrap();
    let callee = |n: &str| r.callees.iter().find(|c| c.rva == f(n)).unwrap();
    assert_eq!((r.pure, r.tainted), (1, 1), "{:#?}", r.callees);
    let pure = callee("occam_bs_split_pure");
    assert_eq!((pure.class.as_str(), pure.functions), ("pure", 1));
    let mid = callee("occam_bs_split_mid");
    assert_eq!(mid.class, "tainted");
    let chain: Vec<u32> = mid.cut_chain.iter().map(|c| c.rva).collect();
    assert_eq!(chain, [f("occam_bs_split_mid"), f("occam_bs_split_leaf")]);
    assert_eq!(mid.cut.as_ref().unwrap().rva, f("occam_bs_split_leaf"));
    assert_eq!(mid.entries.len(), 1);
    assert_eq!(
        mid.entries[0].imports,
        ["KERNEL32.dll!GetTickCount".to_string()]
    );
    let root_chain: Vec<u32> = r.cut_chain.iter().map(|c| c.rva).collect();
    assert_eq!(
        root_chain,
        [
            f("occam_bs_split_root"),
            f("occam_bs_split_mid"),
            f("occam_bs_split_leaf")
        ]
    );
}
