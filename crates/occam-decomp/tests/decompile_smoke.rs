//! Live end-to-end decompilation through Ghidra's native `decompile.exe`, fed from an occam-bin
//! index of this test binary, with user names, signatures, comments and structs in the output.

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

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn occam_decomp_test_hit(p: *mut Player, dmg: f32) -> u64 {
    unsafe {
        (*p).health -= dmg;
        if (*p).health <= 0.0 {
            (*p).score += black_box(100);
        }
        (*p).score
    }
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn occam_decomp_test_round(p: *mut Player) -> u64 {
    occam_decomp_test_hit(p, black_box(5.0)) + 1
}

#[test]
fn decompiles_with_user_symbols_and_structs() {
    let Ok(g) = GhidraInstall::discover(None) else {
        eprintln!("skipping: no Ghidra install found");
        return;
    };
    black_box(occam_decomp_test_round as extern "C" fn(*mut Player) -> u64);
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
