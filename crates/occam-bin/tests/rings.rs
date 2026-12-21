//! Indexed accesses to large-stride ring buffers and small per-slot tables in globals, on this
//! test binary's hand-assembled fixtures: `[base + 0x11e50*p + off]` with the index sign- or
//! zero-extended before or after scaling, the scaled index added to the base first, a
//! read-modify-write, a pointer stepped by the record size, a record pointer passed to a callee,
//! and `[obj + slot*8 + off]`. The targets lie far past the reach of a field offset, so
//! `reads` and `xrefs --via-base` find them through the nearest address-taken global below
//! (the ring's or table's start) without `--base`, and say which element covers the target.

use std::hint::black_box;
use std::path::PathBuf;
use std::sync::Once;

use occam_bin::{BinDb, OpenOptions};

const STRIDE: u32 = 0x11e50;

std::arch::global_asm!(
    // `ring[p].f40 = v`: sign-extend, then scale.
    ".globl occam_rg_put",
    ".p2align 4",
    "occam_rg_put:",
    "movsxd rax, ecx",
    "imul rax, rax, 0x11e50",
    "lea rcx, [rip + OCCAM_RG_RING]",
    "mov dword ptr [rcx + rax + 0x40], edx",
    "ret",
    // `return ring[p].f44`: scale in 32 bits, then sign-extend.
    ".globl occam_rg_get",
    ".p2align 4",
    "occam_rg_get:",
    "imul ecx, ecx, 0x11e50",
    "movsxd rcx, ecx",
    "lea rax, [rip + OCCAM_RG_RING]",
    "mov eax, dword ptr [rax + rcx + 0x44]",
    "ret",
    // `ring[p].f48++`: the scaled index added to the base, then a read-modify-write.
    ".globl occam_rg_bump",
    ".p2align 4",
    "occam_rg_bump:",
    "lea rax, [rip + OCCAM_RG_RING]",
    "mov ecx, ecx",
    "imul rcx, rcx, 0x11e50",
    "add rax, rcx",
    "inc dword ptr [rax + 0x48]",
    "ret",
    // Clears `f4c` of every element, stepping a pointer by the record size.
    ".globl occam_rg_clear",
    ".p2align 4",
    "occam_rg_clear:",
    "lea rdx, [rip + OCCAM_RG_RING]",
    "mov ecx, 4",
    ".Lrg_clear:",
    "mov dword ptr [rdx + 0x4c], 0",
    "add rdx, 0x11e50",
    "dec ecx",
    "jnz .Lrg_clear",
    "ret",
    // `touch(&ring[p])`, which sets `f50`: through a callee, by a tail jump. The index is
    // scaled in steps (`p*509*9*16`).
    ".globl occam_rg_touch",
    ".p2align 4",
    "occam_rg_touch:",
    "mov dword ptr [rcx + 0x50], 1",
    "ret",
    ".globl occam_rg_touch_at",
    ".p2align 4",
    "occam_rg_touch_at:",
    "imul eax, ecx, 509",
    "lea rax, [rax + rax*8]",
    "shl rax, 4",
    "lea rcx, [rip + OCCAM_RG_RING]",
    "add rcx, rax",
    "jmp occam_rg_touch",
    // `obj.slots[i] = v` and `return obj.slots[i]`, 8-byte slots from +0x1a0.
    ".globl occam_rg_slot_set",
    ".p2align 4",
    "occam_rg_slot_set:",
    "lea r9, [rip + OCCAM_RG_OBJ]",
    "mov eax, ecx",
    "mov qword ptr [r9 + rax*8 + 0x1a0], rdx",
    "ret",
    ".globl occam_rg_slot_get",
    ".p2align 4",
    "occam_rg_slot_get:",
    "lea r9, [rip + OCCAM_RG_OBJ]",
    "movzx eax, cx",
    "mov rax, qword ptr [r9 + rax*8 + 0x1a0]",
    "ret",
    // `split.slots[i] = v` from the start, and code taking the address of `split + 0x800`,
    // where another object starts: the slots don't reach past it.
    ".globl occam_rg_split_set",
    ".p2align 4",
    "occam_rg_split_set:",
    "lea r9, [rip + OCCAM_RG_SPLIT]",
    "mov eax, ecx",
    "mov qword ptr [r9 + rax*8], rdx",
    "ret",
    ".globl occam_rg_split_next",
    ".p2align 4",
    "occam_rg_split_next:",
    "lea rax, [rip + OCCAM_RG_SPLIT + 0x800]",
    "ret",
    // Within a field offset's reach: an `int` array at `near`, another object at `near +
    // 0x100` whose address is taken, and a scalar at `near + 0x1b0` read directly. The array's
    // elements end where the next object starts, so its indexed read is no read of the scalar.
    ".globl occam_rg_near_arr",
    ".p2align 4",
    "occam_rg_near_arr:",
    "lea rdx, [rip + OCCAM_RG_NEAR]",
    "mov eax, ecx",
    "mov eax, dword ptr [rdx + rax*4]",
    "ret",
    ".globl occam_rg_near_mid",
    ".p2align 4",
    "occam_rg_near_mid:",
    "lea rax, [rip + OCCAM_RG_NEAR + 0x100]",
    "ret",
    ".globl occam_rg_near_get",
    ".p2align 4",
    "occam_rg_near_get:",
    "mov eax, dword ptr [rip + OCCAM_RG_NEAR + 0x1b0]",
    "ret",
    // The same with nothing taken between the array at `near + 0x200` and `near + 0x300`:
    // the element covering it is listed.
    ".globl occam_rg_near_arr2",
    ".p2align 4",
    "occam_rg_near_arr2:",
    "lea rdx, [rip + OCCAM_RG_NEAR + 0x200]",
    "mov eax, ecx",
    "mov eax, dword ptr [rdx + rax*4]",
    "ret",
    ".globl occam_rg_near_get2",
    ".p2align 4",
    "occam_rg_near_get2:",
    "mov eax, dword ptr [rip + OCCAM_RG_NEAR + 0x300]",
    "ret",
);

#[unsafe(no_mangle)]
pub static mut OCCAM_RG_RING: [u8; 0x11e50 * 4] = [0; 0x11e50 * 4];
#[unsafe(no_mangle)]
pub static mut OCCAM_RG_OBJ: [u8; 0x1000] = [0; 0x1000];
#[unsafe(no_mangle)]
pub static mut OCCAM_RG_SPLIT: [u8; 0x1000] = [0; 0x1000];
#[unsafe(no_mangle)]
pub static mut OCCAM_RG_NEAR: [u8; 0x400] = [0; 0x400];

unsafe extern "C" {
    fn occam_rg_put(p: i32, v: u32);
    fn occam_rg_get(p: u32) -> u32;
    fn occam_rg_bump(p: u32);
    fn occam_rg_clear();
    fn occam_rg_touch_at(p: u32);
    fn occam_rg_slot_set(i: u32, v: u64);
    fn occam_rg_slot_get(i: u32) -> u64;
    fn occam_rg_split_set(i: u32, v: u64);
    fn occam_rg_split_next() -> *mut u8;
    fn occam_rg_near_arr(i: u32) -> u32;
    fn occam_rg_near_mid() -> *mut u8;
    fn occam_rg_near_get() -> u32;
    fn occam_rg_near_arr2(i: u32) -> u32;
    fn occam_rg_near_get2() -> u32;
}

fn tmp() -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("occam-bin-rings")
}

static BUILD: Once = Once::new();

fn db() -> BinDb {
    black_box(occam_rg_put as unsafe extern "C" fn(i32, u32));
    black_box(occam_rg_get as unsafe extern "C" fn(u32) -> u32);
    black_box(occam_rg_bump as unsafe extern "C" fn(u32));
    black_box(occam_rg_clear as unsafe extern "C" fn());
    black_box(occam_rg_touch_at as unsafe extern "C" fn(u32));
    black_box(occam_rg_slot_set as unsafe extern "C" fn(u32, u64));
    black_box(occam_rg_slot_get as unsafe extern "C" fn(u32) -> u64);
    black_box(occam_rg_split_set as unsafe extern "C" fn(u32, u64));
    black_box(occam_rg_split_next as unsafe extern "C" fn() -> *mut u8);
    black_box(occam_rg_near_arr as unsafe extern "C" fn(u32) -> u32);
    black_box(occam_rg_near_mid as unsafe extern "C" fn() -> *mut u8);
    black_box(occam_rg_near_get as unsafe extern "C" fn() -> u32);
    black_box(occam_rg_near_arr2 as unsafe extern "C" fn(u32) -> u32);
    black_box(occam_rg_near_get2 as unsafe extern "C" fn() -> u32);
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
        occam_rg_clear();
        occam_rg_put(2, 7);
        occam_rg_bump(2);
        occam_rg_touch_at(3);
        occam_rg_slot_set(150, 9);
        occam_rg_split_set(3, 5);
        assert_eq!(occam_rg_near_arr(3), 0);
        assert_eq!(
            occam_rg_near_get() + occam_rg_near_get2() + occam_rg_near_arr2(1),
            0
        );
        assert_eq!(
            occam_rg_near_mid(),
            (std::ptr::addr_of_mut!(OCCAM_RG_NEAR) as *mut u8).add(0x100)
        );
        assert_eq!(
            occam_rg_split_next(),
            (std::ptr::addr_of_mut!(OCCAM_RG_SPLIT) as *mut u8).add(0x800)
        );
        assert_eq!(occam_rg_slot_get(150), 9);
        let r = black_box(std::ptr::addr_of!(OCCAM_RG_RING) as *const u8);
        let s = STRIDE as usize;
        assert_eq!(occam_rg_get(2), *r.add(2 * s + 0x44) as u32);
        assert_eq!(
            [
                *r.add(2 * s + 0x40),
                *r.add(2 * s + 0x48),
                *r.add(3 * s + 0x50)
            ],
            [7, 1, 1]
        );
    }
}

/// `(function, read, write, stride, element)` of every access `reads` lists for `size` bytes
/// at `rva`.
fn accesses(db: &BinDb, rva: u32, size: u64) -> Vec<(u32, bool, bool, u32, Option<u64>)> {
    let r = db.reads(rva, size as u32, usize::MAX, None).unwrap();
    let mut out: Vec<_> = r
        .writes
        .iter()
        .map(|w| (w.func_rva, false, true, w.stride, w.element))
        .chain(
            r.reads
                .iter()
                .map(|x| (x.func_rva, true, false, x.stride, x.element)),
        )
        .collect();
    out.sort();
    out
}

#[test]
fn ring_fields_far_past_the_start_are_found_without_a_base() {
    let db = db();
    let ring = db.resolve("OCCAM_RG_RING").unwrap();
    let f = |n: &str| db.resolve(n).unwrap();
    let el = |p: u32, off: u32| ring + p * STRIDE + off;
    // Each field of element 2 (3 for `f50`): exactly its own accessors, with the element.
    let cases = [
        (el(2, 0x40), vec![(f("occam_rg_put"), false, true)]),
        (el(2, 0x44), vec![(f("occam_rg_get"), true, false)]),
        (
            el(2, 0x48),
            vec![
                (f("occam_rg_bump"), false, true),
                (f("occam_rg_bump"), true, false),
            ],
        ),
        (el(2, 0x4c), vec![(f("occam_rg_clear"), false, true)]),
    ];
    for (at, want) in cases {
        let got = accesses(&db, at, 4);
        let want: Vec<_> = want
            .into_iter()
            .map(|(f, r, w)| (f, r, w, STRIDE, Some(2)))
            .collect();
        assert_eq!(got, want, "at ring+0x{:x}", at - ring);
    }
    // Through a callee given the record pointer.
    let got = accesses(&db, el(3, 0x50), 4);
    assert_eq!(
        got,
        [(f("occam_rg_touch"), false, true, STRIDE, Some(3))],
        "{got:?}"
    );
    // Between the fields nothing is touched; the ring's start is still the hint.
    assert_eq!(accesses(&db, el(1, 0x60), 4), []);
    let hint = db.reads(el(1, 0x60), 4, 50, None).unwrap().nearest_base;
    let hint = hint.expect("a base to try");
    assert_eq!((hint.rva, hint.followed), (ring, 0));
    let r = db.reads(el(2, 0x40), 4, 50, None).unwrap();
    let base = r.nearest_base.expect("the ring's start is named");
    assert_eq!((base.rva, base.followed), (ring, 1));
}

#[test]
fn per_slot_tables_past_the_reach() {
    let db = db();
    let obj = db.resolve("OCCAM_RG_OBJ").unwrap();
    let f = |n: &str| db.resolve(n).unwrap();
    let at = obj + 0x1a0 + 150 * 8;
    assert_eq!(
        accesses(&db, at, 8),
        [
            (f("occam_rg_slot_set"), false, true, 8, Some(150)),
            (f("occam_rg_slot_get"), true, false, 8, Some(150)),
        ]
    );
    // The upper half of a slot is the same element.
    assert_eq!(accesses(&db, at + 4, 4).len(), 2);
    // Below the slots, nothing.
    assert_eq!(accesses(&db, obj + 0x100, 8), []);
}

#[test]
fn xrefs_via_base_find_ring_elements_without_a_base() {
    let db = db();
    let ring = db.resolve("OCCAM_RG_RING").unwrap();
    let f = |n: &str| db.resolve(n).unwrap();
    let hits = db
        .xrefs_via_base(ring + 2 * STRIDE + 0x40, 0x100, None)
        .unwrap();
    let got: Vec<_> = hits
        .iter()
        .map(|h| {
            (
                h.func_rva.unwrap(),
                h.kind.clone(),
                h.access.clone(),
                h.stride,
                h.element,
            )
        })
        .collect();
    assert_eq!(
        got,
        [(
            f("occam_rg_put"),
            "write".to_string(),
            Some("indexed".to_string()),
            Some(STRIDE),
            Some(2)
        )]
    );
}

#[test]
fn a_table_stops_where_code_takes_another_address() {
    let db = db();
    let split = db.resolve("OCCAM_RG_SPLIT").unwrap();
    let set = db.resolve("occam_rg_split_set").unwrap();
    // Slot 0xdf lies before `split + 0x800`: followed from the start.
    assert_eq!(
        accesses(&db, split + 0xdf * 8, 8),
        [(set, false, true, 8, Some(0xdf))]
    );
    // Past it, another object: not, and the start is only a hint.
    let at = split + 0x900;
    assert_eq!(accesses(&db, at, 8), []);
    let r = db.reads(at, 8, 50, None).unwrap();
    let hint = r.nearest_base.expect("a base to try");
    assert_eq!((hint.rva, hint.followed), (split, 0));
    assert!(db.xrefs_via_base(at, 0x100, None).unwrap().is_empty());
    // Given as `--base`, the slot write is listed.
    let r = db.reads(at, 8, 50, Some(split)).unwrap();
    assert_eq!(r.writes.len(), 1, "{:?}", r.writes);
}

#[test]
fn a_neighbouring_array_is_no_reader_of_the_next_object() {
    let db = db();
    let near = db.resolve("OCCAM_RG_NEAR").unwrap();
    let f = |n: &str| db.resolve(n).unwrap();
    // `near + 0x1b0`: only its direct reader; the array at `near` ends at `near + 0x100`.
    assert_eq!(
        accesses(&db, near + 0x1b0, 4),
        [(f("occam_rg_near_get"), true, false, 0, None)]
    );
    assert!(
        db.xrefs_via_base(near + 0x1b0, 0x400, None)
            .unwrap()
            .is_empty()
    );
    // Given as `--base`, the array is taken to reach it.
    let r = db.reads(near + 0x1b0, 4, 50, Some(near)).unwrap();
    let mut got: Vec<_> = r
        .reads
        .iter()
        .map(|x| (x.func_rva, x.stride, x.element))
        .collect();
    got.sort();
    assert_eq!(
        got,
        [
            (f("occam_rg_near_arr"), 4, Some(0x6c)),
            (f("occam_rg_near_get"), 0, None)
        ]
    );
    // Nothing taken between the array at `near + 0x200` and `near + 0x300`: its element 0x40.
    assert_eq!(
        accesses(&db, near + 0x300, 4),
        [
            (f("occam_rg_near_arr2"), true, false, 4, Some(0x40)),
            (f("occam_rg_near_get2"), true, false, 0, None),
        ]
    );
    let hits = db.xrefs_via_base(near + 0x300, 0x400, None).unwrap();
    let got: Vec<_> = hits
        .iter()
        .map(|h| (h.func_rva, h.stride, h.element))
        .collect();
    assert_eq!(got, [(Some(f("occam_rg_near_arr2")), Some(4), Some(0x40))]);
}
