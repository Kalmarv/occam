//! `analyze`, `seams` and the `an_*` tables on this test binary's hand-assembled fixtures: a
//! counter lock taken with `cmpxchg` and given with `lock inc`, a flag set through a wrapper
//! and never cleared, a setter, a callback stored into a global and passed to a call, and a
//! call tree where one leaf brings in an import below a single gate.

use std::hint::black_box;
use std::path::PathBuf;
use std::sync::Once;

use occam_bin::{AnalyzeOptions, BinDb, OpenOptions, SeamsOptions};

std::arch::global_asm!(
    // Take: `cmpxchg` of the loaded value minus one.
    ".globl occam_st_take",
    ".p2align 4",
    "occam_st_take:",
    "mov rax, qword ptr [rip + OCCAM_ST_LOCK + 128]",
    "lea rcx, [rax - 1]",
    "lock cmpxchg qword ptr [rip + OCCAM_ST_LOCK + 128], rcx",
    "ret",
    // Give: `lock inc`.
    ".globl occam_st_give",
    ".p2align 4",
    "occam_st_give:",
    "lock inc qword ptr [rip + OCCAM_ST_LOCK + 128]",
    "ret",
    // A wrapper setting the flag 8 bytes into the object it is given.
    ".globl occam_st_set_flag",
    ".p2align 4",
    "occam_st_set_flag:",
    "mov eax, 1",
    "xchg dword ptr [rcx + 8], eax",
    "ret",
    ".globl occam_st_flag_user",
    ".p2align 4",
    "occam_st_flag_user:",
    "sub rsp, 0x28",
    "lea rcx, [rip + OCCAM_ST_FLAGS + 128]",
    "call occam_st_set_flag",
    "add rsp, 0x28",
    "ret",
    // A setter.
    ".globl occam_st_setter",
    ".p2align 4",
    "occam_st_setter:",
    "mov qword ptr [rip + OCCAM_ST_VAL], rcx",
    "ret",
    // A callback stored into a global, and passed to a queue.
    ".globl occam_st_register",
    ".p2align 4",
    "occam_st_register:",
    "sub rsp, 0x28",
    "lea rax, [rip + occam_st_cb]",
    "mov qword ptr [rip + OCCAM_ST_SLOT], rax",
    "xor ecx, ecx",
    "lea rdx, [rip + occam_st_cb]",
    "call occam_st_queue",
    "add rsp, 0x28",
    "ret",
    ".globl occam_st_queue",
    ".p2align 4",
    "occam_st_queue:",
    "ret",
    ".globl occam_st_cb",
    ".p2align 4",
    "occam_st_cb:",
    "mov eax, 2",
    "ret",
    // top -> mid -> gate -> leaf -> GetTickCount; top -> pure -> pure2.
    ".globl occam_st_top",
    ".p2align 4",
    "occam_st_top:",
    "sub rsp, 0x28",
    "call occam_st_pure",
    "call occam_st_mid",
    "add rsp, 0x28",
    "ret",
    ".globl occam_st_mid",
    ".p2align 4",
    "occam_st_mid:",
    "sub rsp, 0x28",
    "call occam_st_gate",
    "add rsp, 0x28",
    "ret",
    ".globl occam_st_gate",
    ".p2align 4",
    "occam_st_gate:",
    "sub rsp, 0x28",
    "call occam_st_leaf",
    "add rsp, 0x28",
    "ret",
    ".globl occam_st_leaf",
    ".p2align 4",
    "occam_st_leaf:",
    "sub rsp, 0x28",
    "call qword ptr [rip + __imp_GetTickCount]",
    "add rsp, 0x28",
    "ret",
    ".globl occam_st_pure",
    ".p2align 4",
    "occam_st_pure:",
    "sub rsp, 0x28",
    "call occam_st_pure2",
    "add rsp, 0x28",
    "ret",
    ".globl occam_st_pure2",
    ".p2align 4",
    "occam_st_pure2:",
    "mov eax, 3",
    "ret",
);

/// A value 128 bytes clear of its neighbours, so no other static's atomics join its lock
/// object.
#[repr(C)]
pub struct Padded<T> {
    pre: [u64; 16],
    v: T,
    post: [u64; 16],
}

#[unsafe(no_mangle)]
pub static mut OCCAM_ST_LOCK: Padded<u64> = Padded {
    pre: [0; 16],
    v: 0,
    post: [0; 16],
};
#[unsafe(no_mangle)]
pub static mut OCCAM_ST_FLAGS: Padded<[u32; 4]> = Padded {
    pre: [0; 16],
    v: [0; 4],
    post: [0; 16],
};
#[unsafe(no_mangle)]
pub static mut OCCAM_ST_VAL: u64 = 0;
#[unsafe(no_mangle)]
pub static mut OCCAM_ST_SLOT: usize = 0;

unsafe extern "C" {
    fn occam_st_take();
    fn occam_st_give();
    fn occam_st_flag_user();
    fn occam_st_setter(v: u64);
    fn occam_st_register();
    fn occam_st_top();
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetTickCount() -> u32;
}

fn tmp() -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("occam-bin-structure")
}

static BUILD: Once = Once::new();

fn db() -> BinDb {
    black_box(occam_st_take as unsafe extern "C" fn());
    black_box(occam_st_give as unsafe extern "C" fn());
    black_box(occam_st_flag_user as unsafe extern "C" fn());
    black_box(occam_st_setter as unsafe extern "C" fn(u64));
    black_box(occam_st_register as unsafe extern "C" fn());
    black_box(occam_st_top as unsafe extern "C" fn());
    black_box(GetTickCount as unsafe extern "system" fn() -> u32);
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

fn one<T: rusqlite::types::FromSql>(db: &BinDb, sql: &str, args: impl rusqlite::Params) -> T {
    db.conn
        .query_row(sql, args, |r| r.get(0))
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
}

#[test]
fn fixtures_behave() {
    unsafe {
        occam_st_take();
        occam_st_give();
        occam_st_flag_user();
        occam_st_setter(7);
        occam_st_register();
        occam_st_top();
        let flags = &raw const OCCAM_ST_FLAGS;
        assert_eq!((*flags).v[2], 1);
        assert_eq!(((*flags).pre[0], (*flags).post[0]), (0, 0));
        assert_eq!((&raw const OCCAM_ST_VAL).read(), 7);
        assert_ne!((&raw const OCCAM_ST_SLOT).read(), 0);
    }
}

#[test]
fn analysis_is_stored_once_and_reused() {
    let db = db();
    let r = db.analyze(&AnalyzeOptions::default()).unwrap();
    assert!(r.cached, "{r:?}");
    assert!(r.functions > 0 && r.clusters > 0, "{r:?}");
    let tables = occam_bin::schema_tables();
    assert!(tables.iter().any(|t| t.name == "an_locks"));
}

#[test]
fn locks_get_directions_and_wrapper_operations() {
    let db = db();
    let f = |n: &str| db.resolve(n).unwrap();
    let lock = f("OCCAM_ST_LOCK") + 128;
    let (dec, inc, asym): (u32, u32, bool) = db
        .conn
        .query_row(
            "SELECT n_dec, n_inc, asymmetric FROM an_locks WHERE global_rva=?1",
            [lock],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!((dec, inc, asym), (1, 1, false));
    let take_role: String = one(
        &db,
        "SELECT role FROM an_sync WHERE global_rva=?1 AND func_rva=?2",
        [lock, f("occam_st_take")],
    );
    assert_eq!(take_role, "dec");

    // The wrapper's `xchg [rcx+8]` lands on FLAGS+8 at the call passing &FLAGS.
    let flags = f("OCCAM_ST_FLAGS") + 128;
    let (role, via): (String, u32) = db
        .conn
        .query_row(
            "SELECT role, via FROM an_sync WHERE global_rva=?1 AND func_rva=?2",
            [flags + 8, f("occam_st_flag_user")],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((role.as_str(), via), ("set", f("occam_st_set_flag")));
    let (asym, unpaired): (bool, String) = db
        .conn
        .query_row(
            "SELECT asymmetric, unpaired FROM an_locks WHERE global_rva=?1",
            [flags + 8],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert!(asym);
    assert_eq!(unpaired, "set without clear");
}

#[test]
fn accessors_and_callbacks_are_indexed() {
    let db = db();
    let f = |n: &str| db.resolve(n).unwrap();
    let (kind, global, how): (String, u32, String) = db
        .conn
        .query_row(
            "SELECT kind, global_rva, how FROM an_accessors WHERE func_rva=?1",
            [f("occam_st_setter")],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        (kind.as_str(), global, how.as_str()),
        ("setter", f("OCCAM_ST_VAL"), "rcx")
    );
    let mut st = db
        .conn
        .prepare("SELECT how, sink_rva, callee_rva, arg FROM an_callbacks WHERE func_rva=?1 AND target_rva=?2 ORDER BY site_rva")
        .unwrap();
    type Row = (String, Option<u32>, Option<u32>, Option<u8>);
    let rows: Vec<Row> = st
        .query_map([f("occam_st_register"), f("occam_st_cb")], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(
        rows,
        [
            ("global".to_string(), Some(f("OCCAM_ST_SLOT")), None, None),
            ("arg".to_string(), None, Some(f("occam_st_queue")), Some(1)),
        ]
    );
}

#[test]
fn the_call_tree_is_one_cluster() {
    let db = db();
    let f = |n: &str| db.resolve(n).unwrap();
    let cluster = |n: &str| -> Option<u32> {
        one(
            &db,
            "SELECT cluster FROM an_members WHERE func_rva=?1",
            [f(n)],
        )
    };
    let top = cluster("occam_st_top");
    assert!(top.is_some());
    for n in [
        "occam_st_mid",
        "occam_st_gate",
        "occam_st_leaf",
        "occam_st_pure",
    ] {
        assert_eq!(cluster(n), top, "{n}");
    }
}

#[test]
fn seams_find_the_gate_and_the_pure_code_above_it() {
    let db = db();
    let f = |n: &str| db.resolve(n).unwrap();
    let r = db
        .seams(&SeamsOptions {
            by: vec!["GetTickCount".into()],
            sinks: Vec::new(),
            stop: Vec::new(),
            min_size: 0,
            // Every pure root (the fixture's is small), with few tainted functions to list.
            limit: 10_000,
        })
        .unwrap();
    // occam_st_leaf, and the test's own `black_box(GetTickCount)`.
    assert!(r.entries >= 1, "{r:#?}");
    let gate = r
        .gates
        .iter()
        .find(|g| g.rva == f("occam_st_leaf") || g.rva == f("occam_st_gate"))
        .unwrap_or_else(|| panic!("{:#?}", r.gates));
    // mid and top (and gate, when the gate is the leaf) reach the import only through it, as
    // does the test calling top; pure and pure2 hang off top.
    assert!(gate.gated >= 2, "{gate:#?}");
    assert!(gate.pure_above >= 2, "{gate:#?}");
    let chain: Vec<u32> = gate.roots[0].chain.iter().map(|c| c.rva).collect();
    let want = [f("occam_st_top"), f("occam_st_mid"), f("occam_st_gate")];
    assert!(chain.windows(3).any(|w| w == want), "{gate:#?}");
    let pure = r
        .pure_roots
        .iter()
        .find(|p| p.rva == f("occam_st_pure"))
        .unwrap_or_else(|| panic!("{:#?}", r.pure_roots));
    assert_eq!((pure.closure, pure.tainted_callers), (2, 1));

    // Stopping the gate leaves nothing tainted above it.
    let stopped = db
        .seams(&SeamsOptions {
            by: vec!["GetTickCount".into()],
            sinks: Vec::new(),
            stop: vec![f("occam_st_gate")],
            min_size: 0,
            limit: 50,
        })
        .unwrap();
    assert!(stopped.tainted < r.tainted, "{stopped:#?}");
    let mid = f("occam_st_mid");
    assert!(
        stopped
            .gates
            .iter()
            .all(|g| g.rva != mid && g.roots.iter().all(|x| x.chain.iter().all(|c| c.rva != mid))),
        "{stopped:#?}"
    );
}
