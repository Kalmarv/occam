//! Where `disasm` stops, on this test binary's hand-assembled fixtures: a whole function by
//! default however long, every byte of a `--len`, a `--count` that stops at the function end
//! unless told to go past it, and every early stop reported as truncation.

use std::hint::black_box;
use std::path::PathBuf;
use std::sync::Once;

use occam_bin::{
    BinDb, DisasmOptions, OpenOptions, StopReason, UNBOUNDED_CAP, disassemble, disassemble_around,
};

/// `add eax, 1` instructions in the big fixture (plus `push rbx; mov eax, ecx` and `pop rbx; ret`).
const BIG_BODY: usize = 400;
/// Bytes of `nop` outside any function.
const BLOB: usize = 4000;

std::arch::global_asm!(
    // Far past any instruction cap: push, mov, 400 adds, pop, ret.
    ".globl occam_db_big",
    ".p2align 4",
    ".seh_proc occam_db_big",
    "occam_db_big:",
    "push rbx",
    ".seh_pushreg rbx",
    ".seh_endprologue",
    "mov eax, ecx",
    ".rept 400",
    "add eax, 1",
    ".endr",
    "pop rbx",
    "ret",
    ".seh_endproc",
    // A small function with its neighbour right behind it.
    ".globl occam_db_small",
    ".p2align 4",
    ".seh_proc occam_db_small",
    "occam_db_small:",
    "push rbx",
    ".seh_pushreg rbx",
    ".seh_endprologue",
    "mov eax, ecx",
    "add eax, 7",
    "pop rbx",
    "ret",
    ".seh_endproc",
    ".globl occam_db_next",
    ".seh_proc occam_db_next",
    "occam_db_next:",
    "push rbx",
    ".seh_pushreg rbx",
    ".seh_endprologue",
    "mov eax, ecx",
    ".rept 40",
    "sub eax, 3",
    ".endr",
    "pop rbx",
    "ret",
    ".seh_endproc",
    // Decodable bytes no function holds.
    ".section .rdata,\"dr\"",
    ".globl occam_db_blob",
    ".p2align 4",
    "occam_db_blob:",
    ".fill 4000, 1, 0x90",
    ".text",
);

unsafe extern "C" {
    fn occam_db_big(a: u32) -> u32;
    fn occam_db_small(a: u32) -> u32;
    fn occam_db_next(a: u32) -> u32;
    static occam_db_blob: [u8; BLOB];
}

fn tmp() -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("occam-bin-disasm-bounds")
}

static BUILD: Once = Once::new();

fn db() -> BinDb {
    black_box(occam_db_big as unsafe extern "C" fn(u32) -> u32);
    black_box(occam_db_small as unsafe extern "C" fn(u32) -> u32);
    black_box(occam_db_next as unsafe extern "C" fn(u32) -> u32);
    black_box(&raw const occam_db_blob);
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

fn texts(r: &occam_bin::DisasmResult) -> Vec<&str> {
    r.instructions.iter().map(|i| i.text.as_str()).collect()
}

#[test]
fn fixtures_behave() {
    unsafe {
        assert_eq!(occam_db_big(0), BIG_BODY as u32);
        assert_eq!(occam_db_small(1), 8);
        assert_eq!(occam_db_next(120), 0);
        assert_eq!(occam_db_blob[BLOB - 1], 0x90);
    }
}

#[test]
fn a_function_longer_than_any_cap_is_listed_whole_by_default() {
    let db = db();
    let f = db.resolve("occam_db_big").unwrap();
    let r = disassemble(&db, f, &DisasmOptions::default()).unwrap();
    assert_eq!(r.instructions.len(), BIG_BODY + 4);
    assert_eq!(texts(&r).last(), Some(&"ret"));
    assert!(r.bounded_by_function);
    assert_eq!(r.stop_reason, StopReason::FunctionEnd);
    assert!(!r.truncated);
    assert_eq!(Some(r.end_rva), r.function_end_rva);
}

#[test]
fn len_lists_every_byte_it_asks_for() {
    let db = db();
    let f = db.resolve("occam_db_big").unwrap();
    let whole = disassemble(&db, f, &DisasmOptions::default()).unwrap();
    let r = disassemble(
        &db,
        f,
        &DisasmOptions {
            max_bytes: Some((whole.end_rva - f) as usize),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(r.instructions.len(), BIG_BODY + 4);
    assert_eq!((r.stop_reason, r.truncated), (StopReason::Length, false));

    let blob = db.resolve("occam_db_blob").unwrap();
    let r = disassemble(
        &db,
        blob,
        &DisasmOptions {
            max_bytes: Some(1000),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(r.instructions.len(), 1000);
    assert_eq!(r.end_rva, blob + 1000);
    assert_eq!((r.stop_reason, r.truncated), (StopReason::Length, false));
}

#[test]
fn len_ending_inside_an_instruction_keeps_it_whole() {
    let db = db();
    let f = db.resolve("occam_db_big").unwrap();
    // push rbx (1), mov eax, ecx (2), ten 3-byte adds, then one byte into the eleventh.
    let r = disassemble(
        &db,
        f,
        &DisasmOptions {
            max_bytes: Some(3 + 3 * 10 + 1),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(r.instructions.len(), 13);
    assert!(texts(&r)[2..].iter().all(|t| *t == "add eax, 1"));
    assert_eq!(r.end_rva, f + 3 + 3 * 11);
    assert_eq!((r.stop_reason, r.truncated), (StopReason::Length, false));
}

#[test]
fn count_stops_at_the_function_end() {
    let db = db();
    let f = db.resolve("occam_db_small").unwrap();
    let next = db.resolve("occam_db_next").unwrap();
    let r = disassemble(
        &db,
        f,
        &DisasmOptions {
            max_instructions: Some(1000),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        texts(&r),
        ["push rbx", "mov eax, ecx", "add eax, 7", "pop rbx", "ret"]
    );
    assert!(r.end_rva <= next);
    assert!(r.instructions.iter().all(|i| i.rva < next));
    assert_eq!(
        (r.stop_reason, r.truncated),
        (StopReason::FunctionEnd, false)
    );
}

#[test]
fn past_end_runs_into_the_next_function() {
    let db = db();
    let f = db.resolve("occam_db_small").unwrap();
    let next = db.resolve("occam_db_next").unwrap();
    let r = disassemble(
        &db,
        f,
        &DisasmOptions {
            max_instructions: Some(20),
            past_end: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(r.instructions.len(), 20);
    assert!(r.instructions.iter().any(|i| i.rva == next));
    assert!(!r.bounded_by_function);
    assert!(r.end_rva > r.function_end_rva.unwrap());
    assert_eq!((r.stop_reason, r.truncated), (StopReason::Count, false));
}

#[test]
fn count_inside_a_function_reports_the_rest_as_truncated() {
    let db = db();
    let f = db.resolve("occam_db_big").unwrap();
    let r = disassemble(
        &db,
        f,
        &DisasmOptions {
            max_instructions: Some(3),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(r.instructions.len(), 3);
    assert_eq!((r.stop_reason, r.truncated), (StopReason::Count, true));
    assert!(r.function_end_rva.unwrap() > r.end_rva);

    // A count cutting a byte range short is truncation too.
    let r = disassemble(
        &db,
        f,
        &DisasmOptions {
            max_bytes: Some(600),
            max_instructions: Some(10),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(r.instructions.len(), 10);
    assert_eq!((r.stop_reason, r.truncated), (StopReason::Count, true));
}

#[test]
fn outside_any_function_the_cap_is_reported_and_a_count_is_the_range() {
    let db = db();
    let blob = db.resolve("occam_db_blob").unwrap();
    assert!(db.function_containing(blob).is_none());
    let r = disassemble(&db, blob, &DisasmOptions::default()).unwrap();
    assert_eq!(r.instructions.len(), UNBOUNDED_CAP);
    assert_eq!(r.function_end_rva, None);
    assert_eq!((r.stop_reason, r.truncated), (StopReason::Cap, true));

    let r = disassemble(
        &db,
        blob,
        &DisasmOptions {
            max_instructions: Some(UNBOUNDED_CAP + 44),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(r.instructions.len(), UNBOUNDED_CAP + 44);
    assert_eq!((r.stop_reason, r.truncated), (StopReason::Count, false));
}

#[test]
fn around_shows_its_window_deep_inside_a_long_function() {
    let db = db();
    let f = db.resolve("occam_db_big").unwrap();
    // push rbx (1 byte), mov eax, ecx (2), then 3-byte adds: the 300th add.
    let site = f + 3 + 3 * 299;
    let r = disassemble_around(&db, site + 1, 4).unwrap();
    assert_eq!(r.site_insn_rva, Some(site));
    assert_eq!(r.instructions.len(), 9);
    assert_eq!(r.instructions[4].rva, site);
    assert_eq!((r.stop_reason, r.truncated), (StopReason::Window, false));

    // Near the end the window stops at the function end.
    let whole = disassemble(&db, f, &DisasmOptions::default()).unwrap();
    let ret = whole.instructions.last().unwrap().rva;
    let r = disassemble_around(&db, ret, 4).unwrap();
    assert_eq!(r.instructions.len(), 5);
    assert_eq!(r.stop_reason, StopReason::FunctionEnd);
    assert!(!r.truncated);
}

#[test]
fn json_carries_the_stop() {
    let db = db();
    let f = db.resolve("occam_db_big").unwrap();
    let r = disassemble(
        &db,
        f,
        &DisasmOptions {
            max_instructions: Some(2),
            ..Default::default()
        },
    )
    .unwrap();
    let v = serde_json::to_value(&r).unwrap();
    assert_eq!(v["stop_reason"], "count");
    assert_eq!(v["truncated"], true);
    assert_eq!(v["function_end_rva"], r.function_end_rva.unwrap());
}
