//! Accesses to a global through a register holding the address of the global it lies in, on
//! this test binary's hand-assembled fixtures: a field at a fixed offset, a copy of the
//! register, and elements of a static array of records (`[rdx+r10+0xc]` with either register
//! holding the address, `[r10+rdx*8+0x100]`, a pointer stepped by the record size in a loop),
//! as `xrefs --via-base` and `reads` list them.

use std::hint::black_box;
use std::path::PathBuf;
use std::sync::Once;

use occam_bin::{BinDb, OpenOptions};

std::arch::global_asm!(
    // `table.field_10 = v` through a register.
    ".globl occam_vb_field",
    ".p2align 4",
    "occam_vb_field:",
    "lea rcx, [rip + OCCAM_VB_TABLE]",
    "mov dword ptr [rcx + 0x10], edx",
    "ret",
    // `x = rows[i].field_c; rows[i].field_10 = x`, rows 0x58 bytes apart: the row offset in
    // one register, the table's address added unscaled from the other (both orders).
    ".globl occam_vb_rows",
    ".p2align 4",
    "occam_vb_rows:",
    "lea r10, [rip + OCCAM_VB_TABLE]",
    "movsxd rdx, ecx",
    "imul rdx, rdx, 0x58",
    "mov eax, dword ptr [rdx + r10 + 0xc]",
    "lea rdx, [r10 + rdx + 8]",
    "mov dword ptr [rdx + 8], eax",
    "ret",
    // `slots[i] = v`, 8-byte slots from +0x100.
    ".globl occam_vb_slots",
    ".p2align 4",
    "occam_vb_slots:",
    "lea r10, [rip + OCCAM_VB_TABLE]",
    "mov edx, ecx",
    "mov qword ptr [r10 + rdx*8 + 0x100], r8",
    "ret",
    // A copy of the register, moved on by a constant, then written through.
    ".globl occam_vb_copy",
    ".p2align 4",
    "occam_vb_copy:",
    "lea r10, [rip + OCCAM_VB_TABLE]",
    "mov r11, r10",
    "add r11, 0x20",
    "mov dword ptr [r11 + 4], ecx",
    "ret",
    // Clears field +0x30 of the first 4 rows, stepping a pointer by the row size.
    ".globl occam_vb_walk",
    ".p2align 4",
    "occam_vb_walk:",
    "lea rdi, [rip + OCCAM_VB_TABLE]",
    "mov ecx, 4",
    ".Lvb_walk:",
    "mov dword ptr [rdi + 0x30], 0",
    "add rdi, 0x58",
    "dec ecx",
    "jnz .Lvb_walk",
    "ret",
);

#[unsafe(no_mangle)]
pub static mut OCCAM_VB_TABLE: [u8; 0x800] = [0; 0x800];

unsafe extern "C" {
    fn occam_vb_field(_: u64, v: u32);
    fn occam_vb_rows(i: i32);
    fn occam_vb_slots(i: u32, _: u64, v: u64);
    fn occam_vb_copy(v: u32);
    fn occam_vb_walk();
}

fn tmp() -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("occam-bin-via-base")
}

static BUILD: Once = Once::new();

fn db() -> BinDb {
    black_box(occam_vb_field as unsafe extern "C" fn(u64, u32));
    black_box(occam_vb_rows as unsafe extern "C" fn(i32));
    black_box(occam_vb_slots as unsafe extern "C" fn(u32, u64, u64));
    black_box(occam_vb_copy as unsafe extern "C" fn(u32));
    black_box(occam_vb_walk as unsafe extern "C" fn());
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

/// `(function, kind, base, access, stride)` of each hit `xrefs --via-base` lists for `rva`.
fn hits(
    db: &BinDb,
    rva: u32,
    base: Option<u32>,
) -> Vec<(u32, String, String, String, Option<u32>)> {
    db.xrefs_via_base(rva, 0x100, base)
        .unwrap()
        .into_iter()
        .map(|h| {
            (
                h.func_rva.unwrap(),
                h.kind,
                h.base.unwrap_or_default(),
                h.access.unwrap_or_default(),
                h.stride,
            )
        })
        .collect()
}

fn hit(
    f: u32,
    kind: &str,
    base: &str,
    access: &str,
    stride: Option<u32>,
) -> (u32, String, String, String, Option<u32>) {
    (f, kind.into(), base.into(), access.into(), stride)
}

#[test]
fn fixtures_behave() {
    unsafe {
        occam_vb_rows(2);
        occam_vb_field(0, 7);
        occam_vb_slots(3, 0, 9);
        occam_vb_copy(5);
        occam_vb_walk();
        // Read through an opaque pointer: no other address in the table is taken.
        let t = black_box(std::ptr::addr_of!(OCCAM_VB_TABLE) as *const u8);
        assert_eq!([*t.add(0x10), *t.add(0x118), *t.add(0x24)], [7, 9, 5]);
    }
}

#[test]
fn a_field_through_a_register_and_its_copy() {
    let db = db();
    let t = db.resolve("OCCAM_VB_TABLE").unwrap();
    let f = |n: &str| db.resolve(n).unwrap();
    let at_10 = hits(&db, t + 0x10, None);
    assert!(
        at_10.contains(&hit(
            f("occam_vb_field"),
            "write",
            "&OCCAM_VB_TABLE+0x10",
            "field",
            None
        )),
        "{at_10:?}"
    );
    let at_24 = hits(&db, t + 0x24, None);
    assert_eq!(
        at_24,
        [hit(
            f("occam_vb_copy"),
            "write",
            "&OCCAM_VB_TABLE+0x24",
            "field",
            None
        )]
    );
}

#[test]
fn record_array_elements_through_either_register() {
    let db = db();
    let t = db.resolve("OCCAM_VB_TABLE").unwrap();
    let rows = db.resolve("occam_vb_rows").unwrap();
    // Field +0xc of rows 0 and 1, and of row 3 past the reach given the table as base:
    // `[rdx+r10+0xc]` with the table in the index register.
    for (row, base) in [(0, None), (1, None), (3, Some(t))] {
        let at = hits(&db, t + 0xc + row * 0x58, base);
        assert!(
            at.contains(&hit(
                rows,
                "read",
                "&OCCAM_VB_TABLE+0xc",
                "indexed",
                Some(0x58)
            )),
            "row {row}: {at:?}"
        );
    }
    // Field +0x10 through the row pointer `lea rdx, [r10+rdx+8]` computes.
    let at = hits(&db, t + 0x10 + 0x58, None);
    assert!(
        at.contains(&hit(
            rows,
            "write",
            "&OCCAM_VB_TABLE+0x10",
            "indexed",
            Some(0x58)
        )),
        "{at:?}"
    );
    // Between the fields of a row nothing is touched.
    let at = hits(&db, t + 0x58 + 0x20, None);
    assert!(at.iter().all(|h| h.0 != rows), "{at:?}");
}

#[test]
fn scaled_slots_and_a_stepped_pointer() {
    let db = db();
    let t = db.resolve("OCCAM_VB_TABLE").unwrap();
    let f = |n: &str| db.resolve(n).unwrap();
    let at = hits(&db, t + 0x118, Some(t));
    assert!(
        at.contains(&hit(
            f("occam_vb_slots"),
            "write",
            "&OCCAM_VB_TABLE+0x100",
            "indexed",
            Some(8)
        )),
        "{at:?}"
    );
    // The upper half of a slot.
    assert!(
        hits(&db, t + 0x11c, Some(t))
            .iter()
            .any(|h| h.0 == f("occam_vb_slots")),
    );
    let at = hits(&db, t + 0x30 + 2 * 0x58, None);
    assert!(
        at.contains(&hit(
            f("occam_vb_walk"),
            "write",
            "&OCCAM_VB_TABLE+0x30",
            "indexed",
            Some(0x58)
        )),
        "{at:?}"
    );
}

#[test]
fn reads_list_base_pointer_and_record_writes() {
    let db = db();
    let t = db.resolve("OCCAM_VB_TABLE").unwrap();
    let f = |n: &str| db.resolve(n).unwrap();
    // Within reach of the table's start: the field write, the row read and the row write.
    let r = db.reads(t + 0x10, 4, 50, None).unwrap();
    let writes: Vec<(u32, u32)> = r.writes.iter().map(|w| (w.func_rva, w.stride)).collect();
    assert!(writes.contains(&(f("occam_vb_field"), 0)), "{writes:?}");
    assert!(writes.contains(&(f("occam_vb_rows"), 0x58)), "{writes:?}");
    assert!(r.nearest_base.is_none());
    let r = db.reads(t + 0xc, 4, 50, None).unwrap();
    assert!(
        r.reads
            .iter()
            .any(|x| x.func_rva == f("occam_vb_rows") && x.stride == 0x58 && x.via.is_some()),
        "{:?}",
        r.reads
    );
    // Row 20 lies past the reach. The table's start is the nearest global below whose address
    // code takes: its elements of known stride count without `base` (the row write, and slot
    // 0xbe lying there too), not the cleared field +0x30, and the start is named as followed.
    let far = t + 0x10 + 20 * 0x58;
    let r = db.reads(far, 4, 50, None).unwrap();
    let writes: Vec<(u32, u32, Option<u64>)> = r
        .writes
        .iter()
        .map(|w| (w.func_rva, w.stride, w.element))
        .collect();
    let want = [
        (f("occam_vb_rows"), 0x58, Some(20)),
        (f("occam_vb_slots"), 8, Some(0xbe)),
    ];
    assert_eq!(writes, want, "{:?}", r.writes);
    let near = r.nearest_base.expect("the start followed");
    assert_eq!((near.rva, near.distance, near.followed), (t, far - t, 2));
    // Given as `base`, the same writes, and no implicit start.
    let r = db.reads(far, 4, 50, Some(t)).unwrap();
    let writes: Vec<(u32, u32, Option<u64>)> = r
        .writes
        .iter()
        .map(|w| (w.func_rva, w.stride, w.element))
        .collect();
    assert_eq!(writes, want, "{:?}", r.writes);
    assert!(r.nearest_base.is_none());
}
