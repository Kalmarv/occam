//! `hash` on this test binary's fixtures: a name's Jenkins one-at-a-time hash as a code
//! immediate (32-bit and sign-extended into a 64-bit operation), a lowercased name's hash in a
//! descriptor table `{u32 idx, u32 hash, f32 default, u32 flags, u64 extra}`, an FNV-1a 64 hash
//! as a 64-bit immediate and in data, a hash at an unaligned offset, and a name found nowhere.

use std::hint::black_box;
use std::path::PathBuf;
use std::sync::Once;

use occam_bin::{BinDb, Fold, HashAlgo, HashOptions, HashReport, HashTable, OpenOptions};

const fn joaat(s: &[u8]) -> u32 {
    let mut h: u32 = 0;
    let mut i = 0;
    while i < s.len() {
        h = h.wrapping_add(s[i] as u32);
        h = h.wrapping_add(h << 10);
        h ^= h >> 6;
        i += 1;
    }
    h = h.wrapping_add(h << 3);
    h ^= h >> 11;
    h.wrapping_add(h << 15)
}

const fn fnv1a64(s: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut i = 0;
    while i < s.len() {
        h ^= s[i] as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        i += 1;
    }
    h
}

const ALPHA: u32 = joaat(b"occam_hash_alpha");
const BETA: u32 = joaat(b"occam_hash_beta");
const DELTA: u32 = joaat(b"occam_hash_delta");
const WIDE: u64 = fnv1a64(b"occam_hash_wide");

std::arch::global_asm!(
    ".globl occam_hash_code",
    ".p2align 4",
    "occam_hash_code:",
    "xor eax, eax",
    "cmp ecx, {alpha}",
    "jne 2f",
    "mov eax, 1",
    "2:",
    "and rcx, {alpha_sx}",
    "movabs rdx, {wide}",
    "ret",
    alpha = const ALPHA,
    alpha_sx = const ALPHA as i32 as i64,
    wide = const WIDE,
);

#[repr(C)]
pub struct Desc {
    idx: u32,
    hash: u32,
    default: f32,
    flags: u32,
    extra: u64,
}

/// Rows 0 and 2 hold known names; row 1 doesn't.
#[unsafe(no_mangle)]
pub static OCCAM_HASH_TABLE: [Desc; 3] = [
    Desc {
        idx: 0,
        hash: BETA,
        default: 1.0,
        flags: 0,
        extra: 0,
    },
    Desc {
        idx: 1,
        hash: 0x1234_5678,
        default: 2.0,
        flags: 0,
        extra: 0,
    },
    Desc {
        idx: 2,
        hash: ALPHA,
        default: 3.0,
        flags: 0,
        extra: WIDE,
    },
];

/// `DELTA` at offset 1: found only by an unaligned scan.
#[unsafe(no_mangle)]
pub static OCCAM_HASH_PACKED: [u8; 8] = {
    let b = DELTA.to_le_bytes();
    [0xee, b[0], b[1], b[2], b[3], 0xee, 0xee, 0xee]
};

#[unsafe(no_mangle)]
pub static OCCAM_HASH_STR: [u8; 20] = *b"occam_hash_alpha\0\0\0\0";

unsafe extern "C" {
    fn occam_hash_code(x: u64) -> u32;
}

fn tmp() -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("occam-bin-hash")
}

static BUILD: Once = Once::new();

fn db() -> BinDb {
    black_box(occam_hash_code as unsafe extern "C" fn(u64) -> u32);
    black_box(&OCCAM_HASH_TABLE);
    black_box(&OCCAM_HASH_PACKED);
    black_box(&OCCAM_HASH_STR);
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

fn lookup(db: &BinDb, opts: HashOptions) -> HashReport {
    db.hash_lookup(&HashOptions {
        limit: usize::MAX,
        ..opts
    })
    .unwrap()
}

fn names(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

#[test]
fn fixtures_behave() {
    unsafe {
        assert_eq!(occam_hash_code(ALPHA as u64), 1);
        assert_eq!(occam_hash_code(7), 0);
    }
}

#[test]
fn code_data_and_table_hits() {
    let db = db();
    let code = db.resolve("occam_hash_code").unwrap();
    let table = db.resolve("OCCAM_HASH_TABLE").unwrap();
    let r = lookup(
        &db,
        HashOptions {
            algos: vec![HashAlgo::Joaat],
            fold: Fold::Lower,
            names: names(&["occam_hash_alpha", "OCCAM_HASH_BETA", "occam_hash_gamma"]),
            table: Some(HashTable {
                rva: table,
                stride: 24,
                field: 4,
                count: Some(3),
            }),
            ..Default::default()
        },
    );
    assert_eq!((r.hashed, r.found, r.total), (3, 2, 3));
    let listed: Vec<&str> = r.names.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(
        listed,
        ["occam_hash_alpha", "OCCAM_HASH_BETA", "occam_hash_gamma"]
    );
    // Alpha: `cmp ecx, imm32` and `and rcx, imm32` (sign-extended) in the fixture, and row 2.
    let alpha = &r.names[0].hashes[0];
    assert_eq!(alpha.value, format!("0x{ALPHA:x}"));
    let in_fixture: Vec<u32> = alpha
        .code
        .iter()
        .filter(|c| c.func_rva == Some(code))
        .map(|c| c.rva - code)
        .collect();
    assert_eq!(in_fixture.len(), 2, "{:?}", alpha.code);
    assert!(
        alpha
            .code
            .iter()
            .all(|c| c.at.starts_with("occam_hash_code+") || c.func_rva != Some(code))
    );
    let rows: Vec<u32> = alpha.rows.iter().map(|x| x.index).collect();
    assert_eq!(rows, [2]);
    assert!(
        alpha
            .data
            .iter()
            .any(|d| d.rva == table + 2 * 24 + 4 && d.aligned)
    );
    // Beta: lowercased before hashing, so it matches row 0.
    let beta = &r.names[1];
    assert_eq!(beta.hashed.as_deref(), Some("occam_hash_beta"));
    assert_eq!(
        beta.hashes[0]
            .rows
            .iter()
            .map(|x| x.index)
            .collect::<Vec<_>>(),
        [0]
    );
    assert!(beta.hashes[0].data.iter().any(|d| d.rva == table + 4));
    // Gamma: nowhere.
    assert_eq!(r.names[2].hits, 0);
    let t = r.table.as_ref().unwrap();
    assert_eq!((t.rows, t.matched, t.unmatched_total), (3, 2, 1));
    assert_eq!(
        (t.unmatched[0].index, t.unmatched[0].value.as_str()),
        (1, "0x12345678")
    );
    // Found only.
    let r = lookup(
        &db,
        HashOptions {
            algos: vec![HashAlgo::Joaat],
            fold: Fold::Lower,
            names: names(&["occam_hash_alpha", "occam_hash_gamma"]),
            found_only: true,
            ..Default::default()
        },
    );
    assert_eq!((r.found, r.total, r.names.len()), (1, 1, 1));
    // Without folding, the upper-case name hashes differently.
    let r = lookup(
        &db,
        HashOptions {
            algos: vec![HashAlgo::Joaat],
            names: names(&["OCCAM_HASH_BETA"]),
            ..Default::default()
        },
    );
    assert_eq!(r.names[0].hits, 0);
}

#[test]
fn wide_hashes_and_unaligned_bytes() {
    let db = db();
    let code = db.resolve("occam_hash_code").unwrap();
    let table = db.resolve("OCCAM_HASH_TABLE").unwrap();
    let packed = db.resolve("OCCAM_HASH_PACKED").unwrap();
    let r = lookup(
        &db,
        HashOptions {
            algos: vec![HashAlgo::Joaat, HashAlgo::Fnv1a64],
            names: names(&["occam_hash_wide", "occam_hash_delta"]),
            ..Default::default()
        },
    );
    let wide = &r.names[0].hashes[1];
    assert_eq!(
        (wide.algo.as_str(), wide.value.clone()),
        ("fnv1a-64", format!("0x{WIDE:x}"))
    );
    assert!(
        wide.code
            .iter()
            .any(|c| c.func_rva == Some(code) && c.width == 8)
    );
    assert!(wide.data.iter().any(|d| d.rva == table + 2 * 24 + 16));
    // `delta` sits at an odd offset: missed by the aligned scan, found by `unaligned`.
    let delta = &r.names[1].hashes[0];
    assert!(!delta.data.iter().any(|d| d.rva == packed + 1));
    let r = lookup(
        &db,
        HashOptions {
            algos: vec![HashAlgo::Joaat],
            names: names(&["occam_hash_delta"]),
            unaligned: true,
            ..Default::default()
        },
    );
    let hit = r.names[0].hashes[0]
        .data
        .iter()
        .find(|d| d.rva == packed + 1)
        .expect("the unaligned copy");
    assert!(!hit.aligned);
}

#[test]
fn indexed_strings_that_hash_to_something_in_the_binary() {
    let db = db();
    let str_rva = db.resolve("OCCAM_HASH_STR").unwrap();
    let r = lookup(
        &db,
        HashOptions {
            algos: vec![HashAlgo::Joaat],
            strings: true,
            ..Default::default()
        },
    );
    assert!(r.hashed > 1);
    let alpha = r
        .names
        .iter()
        .find(|n| n.string_rva == Some(str_rva))
        .expect("the string whose hash the code compares with");
    assert_eq!(alpha.name, "occam_hash_alpha");
    assert!(alpha.hits >= 3);
    // Only strings with hits are listed.
    assert!(r.names.iter().all(|n| n.hits > 0));
    assert_eq!(r.total, r.found);
}

#[test]
fn table_checks() {
    let db = db();
    let table = db.resolve("OCCAM_HASH_TABLE").unwrap();
    let bad = |stride, field| {
        db.hash_lookup(&HashOptions {
            algos: vec![HashAlgo::Joaat],
            names: names(&["x"]),
            table: Some(HashTable {
                rva: table,
                stride,
                field,
                count: Some(3),
            }),
            limit: 10,
            ..Default::default()
        })
        .is_err()
    };
    assert!(bad(0, 0));
    assert!(bad(24, 22));
    assert!(!bad(24, 20));
}
