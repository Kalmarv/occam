//! Live end-to-end decompilation through Ghidra's native `decompile.exe`, fed from an occam-bin
//! index of this test binary, with user names, signatures, comments and structs in the output,
//! imports called straight through their IAT slot, and string literals beside their address.

use std::hint::black_box;
use std::path::PathBuf;

use occam_bin::{Annotation, BinDb, OpenOptions, parse_field_spec};
use occam_decomp::{Decompiler, GhidraInstall, decompile_set};

#[repr(C)]
pub struct Player {
    pub id: u32,
    pub health: f32,
    pub score: u64,
}

/// # Safety
/// `p` points to a writable `Player`.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn occam_decomp_test_hit(p: *mut Player, dmg: f32) -> u64 {
    unsafe {
        (*p).health -= dmg;
        if (*p).health <= 0.0 {
            (*p).score += black_box(100);
        }
        (*p).score
    }
}

/// # Safety
/// `p` points to a writable `Player`.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn occam_decomp_test_round(p: *mut Player) -> u64 {
    unsafe { occam_decomp_test_hit(p, black_box(5.0)) + 1 }
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn occam_decomp_test_sink(p: *const u8) -> u32 {
    black_box(p) as u32
}

// `call [__imp_GetTickCount]` (no thunk) and a string passed by address (a local label, so it
// has no symbol and prints as a constant).
std::arch::global_asm!(
    // A zero-initialized out parameter must stay live across a callee that
    // reads RDX but also forwards registers to an unknown call.
    ".globl occam_decomp_test_out",
    ".p2align 4",
    "occam_decomp_test_out:",
    "sub rsp, 0x38",
    "mov qword ptr [rsp+0x28], 0",
    "lea rdx, [rsp+0x28]",
    "call occam_decomp_test_fill",
    "cmp qword ptr [rsp+0x28], 0",
    "je .Lout_done",
    "call occam_decomp_test_iat",
    ".Lout_done:",
    "add rsp, 0x38",
    "ret",
    ".globl occam_decomp_test_fill",
    ".p2align 4",
    "occam_decomp_test_fill:",
    "sub rsp, 0x28",
    "mov [rdx], rcx",
    "call qword ptr [rip + __imp_GetTickCount]",
    "add rsp, 0x28",
    "ret",
    ".globl occam_decomp_test_iat",
    ".p2align 4",
    "occam_decomp_test_iat:",
    "sub rsp, 0x28",
    "lea rcx, [rip + .Ldecomp_str]",
    "call occam_decomp_test_sink",
    "call qword ptr [rip + __imp_GetTickCount]",
    "add rsp, 0x28",
    "ret",
    ".section .rdata,\"dr\"",
    ".Ldecomp_str:",
    ".asciz \"occam-decomp-preview-string\"",
    ".text",
    // A value passed through from a call, which only the callers show is a return value.
    ".globl occam_decomp_test_pass",
    ".p2align 4",
    "occam_decomp_test_pass:",
    "sub rsp, 0x28",
    "call qword ptr [rip + __imp_GetTickCount]",
    "add rsp, 0x28",
    "ret",
    ".globl occam_decomp_test_pass_user",
    ".p2align 4",
    "occam_decomp_test_pass_user:",
    "sub rsp, 0x28",
    "call occam_decomp_test_pass",
    "test eax, eax",
    "setne al",
    "add rsp, 0x28",
    "ret",
);

unsafe extern "C" {
    fn occam_decomp_test_out(x: usize) -> u32;
    fn occam_decomp_test_iat() -> u32;
    fn occam_decomp_test_pass_user() -> bool;
}

// Links kernel32's import library for the `__imp_GetTickCount` slot.
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetTickCount() -> u32;
}

#[test]
fn decompiles_with_user_symbols_and_structs() {
    let Ok(g) = GhidraInstall::discover(None) else {
        eprintln!("skipping: no Ghidra install found");
        return;
    };
    black_box(occam_decomp_test_round as unsafe extern "C" fn(*mut Player) -> u64);
    black_box(occam_decomp_test_out as unsafe extern "C" fn(usize) -> u32);
    black_box(occam_decomp_test_iat as unsafe extern "C" fn() -> u32);
    black_box(occam_decomp_test_pass_user as unsafe extern "C" fn() -> bool);
    black_box(GetTickCount as unsafe extern "system" fn() -> u32);
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("occam-decomp-tests");
    let _ = std::fs::remove_dir_all(&dir);
    let db = BinDb::open(
        std::env::current_exe().unwrap(),
        &OpenOptions {
            db: Some(dir.clone()),
            ..Default::default()
        },
    )
    .unwrap();

    let hit = db.resolve("occam_decomp_test_hit").unwrap();
    let round = db.resolve("occam_decomp_test_round").unwrap();
    db.struct_add(
        "PlayerState",
        Some(16),
        None,
        Some("test"),
        &[
            parse_field_spec("0:u32:player_id").unwrap(),
            parse_field_spec("4:float:hit_points").unwrap(),
            parse_field_spec("8:u64:kill_score").unwrap(),
        ],
    )
    .unwrap();
    db.annotate(
        hit,
        &Annotation {
            name: Some("Player_TakeDamage".into()),
            signature: Some("ulonglong Player_TakeDamage(PlayerState *self, float damage)".into()),
            comment: Some("applies damage and scores kills".into()),
            ..Default::default()
        },
    )
    .unwrap();

    let t = std::time::Instant::now();
    let mut d = Decompiler::start(&g).unwrap();
    eprintln!("decompiler start {:?}", t.elapsed());
    let set = decompile_set(&mut d, &db, &[round], 1, None).unwrap();
    for f in &set.functions {
        eprintln!("--- {} ({:.1} ms)\n{}", f.name, f.ms, f.c);
        assert!(f.error.is_none(), "{:?}", f.error);
    }
    let root = &set.functions[0];
    assert!(
        root.c.contains("Player_TakeDamage("),
        "caller must use the user name:\n{}",
        root.c
    );
    let callee = set
        .functions
        .iter()
        .find(|f| f.rva == hit)
        .expect("callee decompiled at depth 1");
    for needle in [
        "Player_TakeDamage",
        "PlayerState *self",
        "damage",
        "->hit_points",
        "->kill_score",
        "applies damage and scores kills",
    ] {
        assert!(
            callee.c.contains(needle),
            "missing {needle:?} in:\n{}",
            callee.c
        );
    }

    // A direct IAT call is named after the import, and a string argument is shown beside its
    // address.
    let iat = db.resolve("occam_decomp_test_iat").unwrap();
    let set = decompile_set(&mut d, &db, &[iat], 0, None).unwrap();
    let c = &set.functions[0].c;
    eprintln!("--- iat\n{c}");
    assert!(c.contains("GetTickCount()"), "import call unnamed:\n{c}");
    assert!(!c.contains("func_0x"), "{c}");
    assert!(
        c.contains("/* \"occam-decomp-preview-string\" */"),
        "no string preview:\n{c}"
    );

    // A call's result returned as is: its callers read `eax`, so it is no `void` function.
    let pass = db.resolve("occam_decomp_test_pass").unwrap();
    let set = decompile_set(&mut d, &db, &[pass], 0, None).unwrap();
    let c = &set.functions[0].c;
    eprintln!("--- pass\n{c}");
    assert!(!c.contains("void occam_decomp_test_pass"), "{c}");
    assert!(c.contains("return "), "{c}");

    let out = db.resolve("occam_decomp_test_out").unwrap();
    let fill = db.resolve("occam_decomp_test_fill").unwrap();
    let args = occam_bin::ArgCounter::new(&db).count(fill).unwrap();
    assert_eq!(args.count, 2);
    assert!(args.open);
    let set = decompile_set(&mut d, &db, &[out], 0, None).unwrap();
    let c = &set.functions[0].c;
    assert!(
        c.contains("occam_decomp_test_fill(") && c.contains("occam_decomp_test_iat("),
        "{c}"
    );
    assert!(!c.contains("Removing unreachable block"), "{c}");

    // Budgeting: a tiny budget keeps the root, truncated, and lists the rest as skipped.
    let small = decompile_set(&mut d, &db, &[round], 1, Some(40)).unwrap();
    assert_eq!(small.functions.len(), 1);
    assert!(small.functions[0].truncated);
    assert!(!small.skipped.is_empty());

    // Warm latency over a batch of real functions.
    let batch: Vec<u32> = db
        .pe
        .pdata
        .iter()
        .step_by(db.pe.pdata.len() / 20)
        .map(|f| f.begin_rva)
        .collect();
    let t = std::time::Instant::now();
    let many = decompile_set(&mut d, &db, &batch, 0, None).unwrap();
    eprintln!("{} functions in {:?}", many.functions.len(), t.elapsed());
    assert!(
        many.functions.iter().filter(|f| f.error.is_none()).count()
            >= many.functions.len() * 9 / 10
    );
    drop(d);
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
