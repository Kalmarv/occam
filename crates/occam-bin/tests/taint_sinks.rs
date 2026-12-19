//! Internal taint sinks and barriers in `split-imports` and `seams`, and shared functions in
//! `analyze`'s DLL reach, on this test binary's hand-assembled fixtures:
//!
//! - `root` calls a pure tree, a chain ending in an internal sink (`pool_sink`, which calls
//!   on), a function using `timeGetTime`, and one calling a generic allocator that does.
//! - `s_top -> s_mid -> s_gate -> s_sink`, with a pure tree off `s_top`.
//! - Ten pairs `c_i`/`d_i` (one subsystem each, through a shared global) whose `c_i` all call
//!   `shared`, which uses `timeGetTime`; and `local_a -> local_b -> timeGetTime`. Nothing
//!   calls the pairs: their unwind info (`.seh_proc`) is what finds them.

use std::hint::black_box;
use std::path::PathBuf;
use std::sync::Once;

use occam_bin::{AnalyzeOptions, BinDb, OpenOptions, SeamsOptions, SplitOptions};

std::arch::global_asm!(
    ".globl occam_ts_root",
    ".p2align 4",
    "occam_ts_root:",
    "sub rsp, 0x28",
    "call occam_ts_pure",
    "call occam_ts_pool_user",
    "call occam_ts_dll_user",
    "call occam_ts_alloc_user",
    "add rsp, 0x28",
    "ret",
    ".globl occam_ts_pure",
    ".p2align 4",
    "occam_ts_pure:",
    "sub rsp, 0x28",
    "call occam_ts_pure2",
    "add rsp, 0x28",
    "ret",
    ".globl occam_ts_pure2",
    ".p2align 4",
    "occam_ts_pure2:",
    "mov eax, 3",
    "ret",
    ".globl occam_ts_pool_user",
    ".p2align 4",
    "occam_ts_pool_user:",
    "sub rsp, 0x28",
    "call occam_ts_pool_mid",
    "add rsp, 0x28",
    "ret",
    ".globl occam_ts_pool_mid",
    ".p2align 4",
    "occam_ts_pool_mid:",
    "sub rsp, 0x28",
    "call occam_ts_pool_sink",
    "add rsp, 0x28",
    "ret",
    ".globl occam_ts_pool_sink",
    ".p2align 4",
    "occam_ts_pool_sink:",
    "sub rsp, 0x28",
    "call occam_ts_pool_inner",
    "add rsp, 0x28",
    "ret",
    ".globl occam_ts_pool_inner",
    ".p2align 4",
    "occam_ts_pool_inner:",
    "mov eax, 4",
    "ret",
    ".globl occam_ts_dll_user",
    ".p2align 4",
    "occam_ts_dll_user:",
    "sub rsp, 0x28",
    "call qword ptr [rip + __imp_timeGetTime]",
    "add rsp, 0x28",
    "ret",
    ".globl occam_ts_alloc_user",
    ".p2align 4",
    "occam_ts_alloc_user:",
    "sub rsp, 0x28",
    "call occam_ts_alloc",
    "add rsp, 0x28",
    "ret",
    ".globl occam_ts_alloc",
    ".p2align 4",
    "occam_ts_alloc:",
    "sub rsp, 0x28",
    "call qword ptr [rip + __imp_timeGetTime]",
    "add rsp, 0x28",
    "ret",
    ".globl occam_ts_s_top",
    ".p2align 4",
    "occam_ts_s_top:",
    "sub rsp, 0x28",
    "call occam_ts_s_pure",
    "call occam_ts_s_mid",
    "add rsp, 0x28",
    "ret",
    ".globl occam_ts_s_mid",
    ".p2align 4",
    "occam_ts_s_mid:",
    "sub rsp, 0x28",
    "call occam_ts_s_gate",
    "add rsp, 0x28",
    "ret",
    ".globl occam_ts_s_gate",
    ".p2align 4",
    "occam_ts_s_gate:",
    "sub rsp, 0x28",
    "call occam_ts_s_sink",
    "add rsp, 0x28",
    "ret",
    ".globl occam_ts_s_sink",
    ".p2align 4",
    "occam_ts_s_sink:",
    "sub rsp, 0x28",
    "call occam_ts_s_inner",
    "add rsp, 0x28",
    "ret",
    ".globl occam_ts_s_inner",
    ".p2align 4",
    "occam_ts_s_inner:",
    "mov eax, 5",
    "ret",
    ".globl occam_ts_s_pure",
    ".p2align 4",
    "occam_ts_s_pure:",
    "sub rsp, 0x28",
    "call occam_ts_s_pure2",
    "add rsp, 0x28",
    "ret",
    ".globl occam_ts_s_pure2",
    ".p2align 4",
    "occam_ts_s_pure2:",
    "mov eax, 6",
    "ret",
    ".globl occam_ts_c0",
    ".p2align 4",
    "occam_ts_c0:",
    ".seh_proc occam_ts_c0",
    "sub rsp, 0x28",
    ".seh_stackalloc 0x28",
    ".seh_endprologue",
    "mov qword ptr [rip + OCCAM_TS_PAIRS + 0], rcx",
    "call occam_ts_d0",
    "call occam_ts_shared",
    "add rsp, 0x28",
    "ret",
    ".seh_endproc",
    ".globl occam_ts_d0",
    ".p2align 4",
    "occam_ts_d0:",
    ".seh_proc occam_ts_d0",
    ".seh_endprologue",
    "mov rax, qword ptr [rip + OCCAM_TS_PAIRS + 0]",
    "ret",
    ".seh_endproc",
    ".globl occam_ts_c1",
    ".p2align 4",
    "occam_ts_c1:",
    ".seh_proc occam_ts_c1",
    "sub rsp, 0x28",
    ".seh_stackalloc 0x28",
    ".seh_endprologue",
    "mov qword ptr [rip + OCCAM_TS_PAIRS + 64], rcx",
    "call occam_ts_d1",
    "call occam_ts_shared",
    "add rsp, 0x28",
    "ret",
    ".seh_endproc",
    ".globl occam_ts_d1",
    ".p2align 4",
    "occam_ts_d1:",
    ".seh_proc occam_ts_d1",
    ".seh_endprologue",
    "mov rax, qword ptr [rip + OCCAM_TS_PAIRS + 64]",
    "ret",
    ".seh_endproc",
    ".globl occam_ts_c2",
    ".p2align 4",
    "occam_ts_c2:",
    ".seh_proc occam_ts_c2",
    "sub rsp, 0x28",
    ".seh_stackalloc 0x28",
    ".seh_endprologue",
    "mov qword ptr [rip + OCCAM_TS_PAIRS + 128], rcx",
    "call occam_ts_d2",
    "call occam_ts_shared",
    "add rsp, 0x28",
    "ret",
    ".seh_endproc",
    ".globl occam_ts_d2",
    ".p2align 4",
    "occam_ts_d2:",
    ".seh_proc occam_ts_d2",
    ".seh_endprologue",
    "mov rax, qword ptr [rip + OCCAM_TS_PAIRS + 128]",
    "ret",
    ".seh_endproc",
    ".globl occam_ts_c3",
    ".p2align 4",
    "occam_ts_c3:",
    ".seh_proc occam_ts_c3",
    "sub rsp, 0x28",
    ".seh_stackalloc 0x28",
    ".seh_endprologue",
    "mov qword ptr [rip + OCCAM_TS_PAIRS + 192], rcx",
    "call occam_ts_d3",
    "call occam_ts_shared",
    "add rsp, 0x28",
    "ret",
    ".seh_endproc",
    ".globl occam_ts_d3",
    ".p2align 4",
    "occam_ts_d3:",
    ".seh_proc occam_ts_d3",
    ".seh_endprologue",
    "mov rax, qword ptr [rip + OCCAM_TS_PAIRS + 192]",
    "ret",
    ".seh_endproc",
    ".globl occam_ts_c4",
    ".p2align 4",
    "occam_ts_c4:",
    ".seh_proc occam_ts_c4",
    "sub rsp, 0x28",
    ".seh_stackalloc 0x28",
    ".seh_endprologue",
    "mov qword ptr [rip + OCCAM_TS_PAIRS + 256], rcx",
    "call occam_ts_d4",
    "call occam_ts_shared",
    "add rsp, 0x28",
    "ret",
    ".seh_endproc",
    ".globl occam_ts_d4",
    ".p2align 4",
    "occam_ts_d4:",
    ".seh_proc occam_ts_d4",
    ".seh_endprologue",
    "mov rax, qword ptr [rip + OCCAM_TS_PAIRS + 256]",
    "ret",
    ".seh_endproc",
    ".globl occam_ts_c5",
    ".p2align 4",
    "occam_ts_c5:",
    ".seh_proc occam_ts_c5",
    "sub rsp, 0x28",
    ".seh_stackalloc 0x28",
    ".seh_endprologue",
    "mov qword ptr [rip + OCCAM_TS_PAIRS + 320], rcx",
    "call occam_ts_d5",
    "call occam_ts_shared",
    "add rsp, 0x28",
    "ret",
    ".seh_endproc",
    ".globl occam_ts_d5",
    ".p2align 4",
    "occam_ts_d5:",
    ".seh_proc occam_ts_d5",
    ".seh_endprologue",
    "mov rax, qword ptr [rip + OCCAM_TS_PAIRS + 320]",
    "ret",
    ".seh_endproc",
    ".globl occam_ts_c6",
    ".p2align 4",
    "occam_ts_c6:",
    ".seh_proc occam_ts_c6",
    "sub rsp, 0x28",
    ".seh_stackalloc 0x28",
    ".seh_endprologue",
    "mov qword ptr [rip + OCCAM_TS_PAIRS + 384], rcx",
    "call occam_ts_d6",
    "call occam_ts_shared",
    "add rsp, 0x28",
    "ret",
    ".seh_endproc",
    ".globl occam_ts_d6",
    ".p2align 4",
    "occam_ts_d6:",
    ".seh_proc occam_ts_d6",
    ".seh_endprologue",
    "mov rax, qword ptr [rip + OCCAM_TS_PAIRS + 384]",
    "ret",
    ".seh_endproc",
    ".globl occam_ts_c7",
    ".p2align 4",
    "occam_ts_c7:",
    ".seh_proc occam_ts_c7",
    "sub rsp, 0x28",
    ".seh_stackalloc 0x28",
    ".seh_endprologue",
    "mov qword ptr [rip + OCCAM_TS_PAIRS + 448], rcx",
    "call occam_ts_d7",
    "call occam_ts_shared",
    "add rsp, 0x28",
    "ret",
    ".seh_endproc",
    ".globl occam_ts_d7",
    ".p2align 4",
    "occam_ts_d7:",
    ".seh_proc occam_ts_d7",
    ".seh_endprologue",
    "mov rax, qword ptr [rip + OCCAM_TS_PAIRS + 448]",
    "ret",
    ".seh_endproc",
    ".globl occam_ts_c8",
    ".p2align 4",
    "occam_ts_c8:",
    ".seh_proc occam_ts_c8",
    "sub rsp, 0x28",
    ".seh_stackalloc 0x28",
    ".seh_endprologue",
    "mov qword ptr [rip + OCCAM_TS_PAIRS + 512], rcx",
    "call occam_ts_d8",
    "call occam_ts_shared",
    "add rsp, 0x28",
    "ret",
    ".seh_endproc",
    ".globl occam_ts_d8",
    ".p2align 4",
    "occam_ts_d8:",
    ".seh_proc occam_ts_d8",
    ".seh_endprologue",
    "mov rax, qword ptr [rip + OCCAM_TS_PAIRS + 512]",
    "ret",
    ".seh_endproc",
    ".globl occam_ts_c9",
    ".p2align 4",
    "occam_ts_c9:",
    ".seh_proc occam_ts_c9",
    "sub rsp, 0x28",
    ".seh_stackalloc 0x28",
    ".seh_endprologue",
    "mov qword ptr [rip + OCCAM_TS_PAIRS + 576], rcx",
    "call occam_ts_d9",
    "call occam_ts_shared",
    "add rsp, 0x28",
    "ret",
    ".seh_endproc",
    ".globl occam_ts_d9",
    ".p2align 4",
    "occam_ts_d9:",
    ".seh_proc occam_ts_d9",
    ".seh_endprologue",
    "mov rax, qword ptr [rip + OCCAM_TS_PAIRS + 576]",
    "ret",
    ".seh_endproc",
    ".globl occam_ts_shared",
    ".p2align 4",
    "occam_ts_shared:",
    ".seh_proc occam_ts_shared",
    "sub rsp, 0x28",
    ".seh_stackalloc 0x28",
    ".seh_endprologue",
    "call qword ptr [rip + __imp_timeGetTime]",
    "add rsp, 0x28",
    "ret",
    ".seh_endproc",
    ".globl occam_ts_local_a",
    ".p2align 4",
    "occam_ts_local_a:",
    "sub rsp, 0x28",
    "mov qword ptr [rip + OCCAM_TS_LOCAL], rcx",
    "call occam_ts_local_b",
    "add rsp, 0x28",
    "ret",
    ".globl occam_ts_local_b",
    ".p2align 4",
    "occam_ts_local_b:",
    "sub rsp, 0x28",
    "mov rax, qword ptr [rip + OCCAM_TS_LOCAL]",
    "call qword ptr [rip + __imp_timeGetTime]",
    "add rsp, 0x28",
    "ret",
);

#[unsafe(no_mangle)]
pub static mut OCCAM_TS_PAIRS: [u64; 80] = [0; 80];
#[unsafe(no_mangle)]
pub static mut OCCAM_TS_LOCAL: u64 = 0;

unsafe extern "C" {
    fn occam_ts_root();
    fn occam_ts_s_top();
    fn occam_ts_local_a(v: u64);
}

#[link(name = "winmm")]
unsafe extern "system" {
    fn timeGetTime() -> u32;
}

fn tmp() -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("occam-bin-taint-sinks")
}

static BUILD: Once = Once::new();

fn db() -> BinDb {
    black_box(occam_ts_root as unsafe extern "C" fn());
    black_box(timeGetTime as unsafe extern "system" fn() -> u32);
    let opts = OpenOptions {
        db: Some(tmp()),
        ..Default::default()
    };
    BUILD.call_once(|| {
        let _ = std::fs::remove_dir_all(tmp());
        let db = BinDb::open(std::env::current_exe().unwrap(), &opts).unwrap();
        db.analyze(&AnalyzeOptions::default()).unwrap();
    });
    BinDb::open(std::env::current_exe().unwrap(), &opts).unwrap()
}

fn split(db: &BinDb, by: &[&str], sinks: &[&str], stop: &[&str]) -> occam_bin::SplitReport {
    let f = |n: &&str| db.resolve(n).unwrap();
    db.split_imports(
        db.resolve("occam_ts_root").unwrap(),
        &SplitOptions {
            by: by.iter().map(|b| b.to_string()).collect(),
            sinks: sinks.iter().map(f).collect(),
            depth: 16,
            max_functions: 4096,
            stop: stop.iter().map(f).collect(),
            limit: 8,
        },
    )
    .unwrap()
}

fn class(db: &BinDb, r: &occam_bin::SplitReport, n: &str) -> String {
    let rva = db.resolve(n).unwrap();
    r.callees
        .iter()
        .find(|c| c.rva == rva)
        .unwrap_or_else(|| panic!("{n}: {:#?}", r.callees))
        .class
        .clone()
}

#[test]
fn fixtures_behave() {
    unsafe {
        occam_ts_root();
        occam_ts_s_top();
        occam_ts_local_a(1);
        assert_eq!((&raw const OCCAM_TS_LOCAL).read(), 1);
    }
}

#[test]
fn neither_imports_nor_sinks_is_an_error() {
    let db = db();
    let root = db.resolve("occam_ts_root").unwrap();
    let opts = SplitOptions {
        by: Vec::new(),
        sinks: Vec::new(),
        depth: 16,
        max_functions: 4096,
        stop: Vec::new(),
        limit: 8,
    };
    assert!(db.split_imports(root, &opts).is_err());
    let seams = SeamsOptions {
        by: Vec::new(),
        sinks: Vec::new(),
        stop: Vec::new(),
        min_size: 0,
        limit: 10,
    };
    assert!(db.seams(&seams).is_err());
}

#[test]
fn a_sink_alone_taints_the_callee_reaching_it() {
    let db = db();
    let f = |n: &str| db.resolve(n).unwrap();
    let r = split(&db, &[], &["occam_ts_pool_sink"], &[]);
    assert_eq!((r.pure, r.tainted), (3, 1), "{:#?}", r.callees);
    assert_eq!(class(&db, &r, "occam_ts_pool_user"), "tainted");
    assert_eq!(class(&db, &r, "occam_ts_dll_user"), "pure");
    assert_eq!(r.sinks.len(), 1);
    assert_eq!(r.sinks[0].rva, f("occam_ts_pool_sink"));
    let c = r
        .callees
        .iter()
        .find(|c| c.rva == f("occam_ts_pool_user"))
        .unwrap();
    // The sink is a leaf: pool_inner below it is not walked.
    assert_eq!(c.functions, 3, "{c:#?}");
    assert!(c.imports.is_empty());
    assert_eq!(c.sinks.len(), 1);
    assert_eq!(c.entries.len(), 1);
    assert!(c.entries[0].sink && c.entries[0].imports.is_empty());
    let chain: Vec<u32> = c.cut_chain.iter().map(|x| x.rva).collect();
    assert_eq!(
        chain,
        [
            f("occam_ts_pool_user"),
            f("occam_ts_pool_mid"),
            f("occam_ts_pool_sink")
        ]
    );
    let root_chain: Vec<u32> = r.cut_chain.iter().map(|x| x.rva).collect();
    assert_eq!(root_chain[0], f("occam_ts_root"));
    assert_eq!(*root_chain.last().unwrap(), f("occam_ts_pool_sink"));
    // A thunk-free sink outside the closure taints nothing.
    let none = split(&db, &[], &["occam_ts_s_sink"], &[]);
    assert_eq!(none.tainted, 0, "{:#?}", none.callees);
}

#[test]
fn imports_and_sinks_combine() {
    let db = db();
    let f = |n: &str| db.resolve(n).unwrap();
    let r = split(&db, &["winmm"], &["occam_ts_pool_sink"], &[]);
    assert_eq!((r.pure, r.tainted), (1, 3), "{:#?}", r.callees);
    assert_eq!(class(&db, &r, "occam_ts_pure"), "pure");
    let dll = r
        .callees
        .iter()
        .find(|c| c.rva == f("occam_ts_dll_user"))
        .unwrap();
    assert!(!dll.entries[0].sink);
    assert_eq!(
        dll.entries[0].imports,
        ["WINMM.dll!timeGetTime".to_string()]
    );
    assert!(dll.sinks.is_empty());
    // Two separate branches: every path meets only at the root.
    let root_chain: Vec<u32> = r.cut_chain.iter().map(|x| x.rva).collect();
    assert_eq!(root_chain, [f("occam_ts_root")]);
}

#[test]
fn stop_keeps_taint_from_crossing_a_generic_allocator() {
    let db = db();
    let r = split(&db, &["winmm"], &[], &[]);
    assert_eq!(class(&db, &r, "occam_ts_alloc_user"), "tainted");
    let r = split(&db, &["winmm"], &[], &["occam_ts_alloc"]);
    assert_eq!(class(&db, &r, "occam_ts_alloc_user"), "pure");
    assert_eq!(class(&db, &r, "occam_ts_dll_user"), "tainted");
    // A stopped sink is no sink.
    let r = split(&db, &[], &["occam_ts_pool_sink"], &["occam_ts_pool_sink"]);
    assert_eq!(r.tainted, 0, "{:#?}", r.callees);
}

#[test]
fn seams_recover_the_gate_above_a_sink() {
    let db = db();
    let f = |n: &str| db.resolve(n).unwrap();
    let opts = |by: Vec<String>, sinks: Vec<u32>, stop: Vec<u32>| SeamsOptions {
        by,
        sinks,
        stop,
        min_size: 0,
        limit: 10_000,
    };
    // The chain uses no import: by imports alone it has no gate.
    let by = db
        .seams(&opts(vec!["winmm".into()], Vec::new(), Vec::new()))
        .unwrap();
    let chain = [
        f("occam_ts_s_mid"),
        f("occam_ts_s_gate"),
        f("occam_ts_s_sink"),
    ];
    assert!(
        by.gates.iter().all(|g| !chain.contains(&g.rva)),
        "{:#?}",
        by.gates
    );

    let r = db
        .seams(&opts(
            vec!["winmm".into()],
            vec![f("occam_ts_s_sink")],
            Vec::new(),
        ))
        .unwrap();
    assert_eq!(r.sinks.len(), 1);
    assert_eq!(r.entries, by.entries + 1, "{r:#?}");
    let gate = r
        .gates
        .iter()
        .find(|g| g.rva == f("occam_ts_s_sink") || g.rva == f("occam_ts_s_gate"))
        .unwrap_or_else(|| panic!("{:#?}", r.gates));
    assert!(gate.gated >= 2, "{gate:#?}");
    assert!(gate.pure_above >= 2, "{gate:#?}");
    assert!(gate.imports.is_empty(), "{gate:#?}");
    assert_eq!(gate.sinks.len(), 1);
    assert_eq!(gate.sinks[0].rva, f("occam_ts_s_sink"));
    assert_eq!(gate.sink, gate.rva == f("occam_ts_s_sink"));
    let roots: Vec<Vec<u32>> = gate
        .roots
        .iter()
        .map(|x| x.chain.iter().map(|c| c.rva).collect())
        .collect();
    let want = [
        f("occam_ts_s_top"),
        f("occam_ts_s_mid"),
        f("occam_ts_s_gate"),
    ];
    assert!(
        roots.iter().any(|c| c.windows(3).any(|w| w == want)),
        "{gate:#?}"
    );
    // The sink's own callee is not tainted (sinks are leaves).
    let inner = f("occam_ts_s_inner");
    assert!(r.gates.iter().all(|g| g.rva != inner));
    // Stopping the gate drops the sink's whole chain above it.
    let stopped = db
        .seams(&opts(
            Vec::new(),
            vec![f("occam_ts_s_sink")],
            vec![f("occam_ts_s_gate")],
        ))
        .unwrap();
    assert_eq!(stopped.tainted, 1, "{stopped:#?}");
}

#[test]
fn analyze_records_caller_subsystems_and_keeps_direct_and_local_reach() {
    // On a binary this small Louvain puts the pairs and `shared` in one subsystem, so the
    // shared-function rule itself is tested on a synthetic graph in `analyze`'s unit tests;
    // here: the column is written and direct and subsystem-local reach survive.
    let db = db();
    let f = |n: &str| db.resolve(n).unwrap();
    let q = |sql: &str, a: u32| -> Option<i64> {
        db.conn
            .query_row(sql, [a], |r| r.get(0))
            .unwrap_or_else(|e| panic!("{sql}: {e}"))
    };
    let cluster = |n: &str| q("SELECT cluster FROM an_members WHERE func_rva=?1", f(n));
    for i in 0..10 {
        let k = q(
            "SELECT caller_clusters FROM an_members WHERE func_rva=?1",
            f(&format!("occam_ts_c{i}")),
        );
        assert_eq!(k, Some(0), "nothing calls occam_ts_c{i}");
    }
    let reach = |c: Option<i64>| -> i64 {
        let c = c.expect("clustered");
        q(
            "SELECT coalesce(sum(reach), 0) FROM an_cluster_taint WHERE dll='winmm' AND cluster=?1",
            c as u32,
        )
        .unwrap()
    };
    let shared = cluster("occam_ts_shared");
    // shared and every c_i calling it.
    assert!(reach(shared) >= 11, "{}", reach(shared));
    assert!(reach(cluster("occam_ts_local_a")) >= 2);
}
