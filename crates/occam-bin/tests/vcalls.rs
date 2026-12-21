//! `vcalls` filtered by the vtables a call's receiver can have, on this test binary's
//! hand-assembled fixtures: an RTTI hierarchy (`Derived` overrides slot 1 of `Base`; `Other` is
//! unrelated), and calls through slot 1 on `this` of a virtual method, on an object the caller
//! installs a vtable into, constructs, gets from a factory, loads from a global singleton, or
//! addresses as a global object, plus one whose object nothing traces.

use std::collections::BTreeSet;
use std::hint::black_box;
use std::path::PathBuf;
use std::sync::Once;

use occam_bin::{BinDb, OpenOptions, VcallsOptions, VcallsReport};

std::arch::global_asm!(
    // Virtual methods. `Base::m0` (also `Derived`'s) and `Other::m0` call slot 1 on `this`.
    ".globl occam_vc_b_m0",
    ".p2align 4",
    "occam_vc_b_m0:",
    "mov rax, qword ptr [rcx]",
    "jmp qword ptr [rax + 8]",
    ".globl occam_vc_b_m1",
    ".p2align 4",
    "occam_vc_b_m1:",
    "mov eax, 1",
    "ret",
    ".globl occam_vc_b_m2",
    ".p2align 4",
    "occam_vc_b_m2:",
    "mov eax, 2",
    "ret",
    ".globl occam_vc_d_m1",
    ".p2align 4",
    "occam_vc_d_m1:",
    "mov eax, 11",
    "ret",
    ".globl occam_vc_o_m0",
    ".p2align 4",
    "occam_vc_o_m0:",
    "mov rax, qword ptr [rcx]",
    "jmp qword ptr [rax + 8]",
    ".globl occam_vc_o_m1",
    ".p2align 4",
    "occam_vc_o_m1:",
    "mov eax, 21",
    "ret",
    ".globl occam_vc_o_m2",
    ".p2align 4",
    "occam_vc_o_m2:",
    "mov eax, 22",
    "ret",
    // Constructors: `Derived`'s calls `Base`'s, then installs its own vtable.
    ".globl occam_vc_base_ctor",
    ".p2align 4",
    "occam_vc_base_ctor:",
    "lea rax, [rip + occam_vc_vt_base]",
    "mov qword ptr [rcx], rax",
    "mov rax, rcx",
    "ret",
    ".globl occam_vc_der_ctor",
    ".p2align 4",
    "occam_vc_der_ctor:",
    "push rbx",
    "sub rsp, 0x20",
    "mov rbx, rcx",
    "call occam_vc_base_ctor",
    "lea rax, [rip + occam_vc_vt_der]",
    "mov qword ptr [rbx], rax",
    "mov rax, rbx",
    "add rsp, 0x20",
    "pop rbx",
    "ret",
    ".globl occam_vc_oth_ctor",
    ".p2align 4",
    "occam_vc_oth_ctor:",
    "lea rax, [rip + occam_vc_vt_oth]",
    "mov qword ptr [rcx], rax",
    "mov rax, rcx",
    "ret",
    // Installs `Other`'s vtable into the object it is given, then calls slot 1.
    ".globl occam_vc_local",
    ".p2align 4",
    "occam_vc_local:",
    "lea rax, [rip + occam_vc_vt_oth]",
    "mov qword ptr [rcx], rax",
    "mov rax, qword ptr [rcx]",
    "jmp qword ptr [rax + 8]",
    // Constructs a `Derived` in the buffer it is given, then calls slot 1.
    ".globl occam_vc_make_call",
    ".p2align 4",
    "occam_vc_make_call:",
    "push rbx",
    "sub rsp, 0x20",
    "mov rbx, rcx",
    "call occam_vc_der_ctor",
    "mov rax, qword ptr [rbx]",
    "mov rcx, rbx",
    "call qword ptr [rax + 8]",
    "add rsp, 0x20",
    "pop rbx",
    "ret",
    // A factory returning an `Other` it constructs in a global pool, and a caller.
    ".globl occam_vc_factory",
    ".p2align 4",
    "occam_vc_factory:",
    "sub rsp, 0x28",
    "lea rcx, [rip + OCCAM_VC_POOL]",
    "call occam_vc_oth_ctor",
    "add rsp, 0x28",
    "ret",
    ".globl occam_vc_use_factory",
    ".p2align 4",
    "occam_vc_use_factory:",
    "sub rsp, 0x28",
    "call occam_vc_factory",
    "mov rcx, rax",
    "mov rax, qword ptr [rax]",
    "call qword ptr [rax + 8]",
    "add rsp, 0x28",
    "ret",
    // A singleton: `init` stores a `Derived` it constructs, `use` calls slot 1 on it.
    ".globl occam_vc_init",
    ".p2align 4",
    "occam_vc_init:",
    "sub rsp, 0x28",
    "lea rcx, [rip + OCCAM_VC_POOL + 0x40]",
    "call occam_vc_der_ctor",
    "mov qword ptr [rip + OCCAM_VC_SINGLETON], rax",
    "add rsp, 0x28",
    "ret",
    ".globl occam_vc_use_singleton",
    ".p2align 4",
    "occam_vc_use_singleton:",
    "mov rcx, qword ptr [rip + OCCAM_VC_SINGLETON]",
    "mov rax, qword ptr [rcx]",
    "jmp qword ptr [rax + 8]",
    // A global `Base` object, its vtable installed by an initializer, and a call on it.
    ".globl occam_vc_global_init",
    ".p2align 4",
    "occam_vc_global_init:",
    "lea rax, [rip + occam_vc_vt_base]",
    "mov qword ptr [rip + OCCAM_VC_GOBJ], rax",
    "ret",
    ".globl occam_vc_global_use",
    ".p2align 4",
    "occam_vc_global_use:",
    "lea rcx, [rip + OCCAM_VC_GOBJ]",
    "mov rax, qword ptr [rcx]",
    "jmp qword ptr [rax + 8]",
    // An object passed in `rdx`: not traced.
    ".globl occam_vc_untyped",
    ".p2align 4",
    "occam_vc_untyped:",
    "mov rcx, rdx",
    "mov rax, qword ptr [rdx]",
    "jmp qword ptr [rax + 8]",
    // RTTI: type descriptors, class hierarchies (Derived : Base), locators, vtables.
    ".section .rdata,\"dr\"",
    ".p2align 3",
    "occam_vc_td_base:",
    ".quad 0",
    ".quad 0",
    ".asciz \".?AVOccamVcBase@@\"",
    ".p2align 3",
    "occam_vc_td_der:",
    ".quad 0",
    ".quad 0",
    ".asciz \".?AVOccamVcDerived@@\"",
    ".p2align 3",
    "occam_vc_td_oth:",
    ".quad 0",
    ".quad 0",
    ".asciz \".?AVOccamVcOther@@\"",
    ".p2align 2",
    "occam_vc_bcd_base:",
    ".rva occam_vc_td_base",
    ".long 0, 0, -1, 0, 0",
    "occam_vc_bcd_der:",
    ".rva occam_vc_td_der",
    ".long 1, 0, -1, 0, 0",
    "occam_vc_bcd_oth:",
    ".rva occam_vc_td_oth",
    ".long 0, 0, -1, 0, 0",
    "occam_vc_bca_base:",
    ".rva occam_vc_bcd_base",
    "occam_vc_bca_der:",
    ".rva occam_vc_bcd_der",
    ".rva occam_vc_bcd_base",
    "occam_vc_bca_oth:",
    ".rva occam_vc_bcd_oth",
    "occam_vc_chd_base:",
    ".long 0, 0, 1",
    ".rva occam_vc_bca_base",
    "occam_vc_chd_der:",
    ".long 0, 0, 2",
    ".rva occam_vc_bca_der",
    "occam_vc_chd_oth:",
    ".long 0, 0, 1",
    ".rva occam_vc_bca_oth",
    "occam_vc_col_base:",
    ".long 1, 0, 0",
    ".rva occam_vc_td_base",
    ".rva occam_vc_chd_base",
    ".rva occam_vc_col_base",
    "occam_vc_col_der:",
    ".long 1, 0, 0",
    ".rva occam_vc_td_der",
    ".rva occam_vc_chd_der",
    ".rva occam_vc_col_der",
    "occam_vc_col_oth:",
    ".long 1, 0, 0",
    ".rva occam_vc_td_oth",
    ".rva occam_vc_chd_oth",
    ".rva occam_vc_col_oth",
    ".p2align 3",
    ".quad occam_vc_col_base",
    ".globl occam_vc_vt_base",
    "occam_vc_vt_base:",
    ".quad occam_vc_b_m0",
    ".quad occam_vc_b_m1",
    ".quad occam_vc_b_m2",
    ".quad occam_vc_col_der",
    ".globl occam_vc_vt_der",
    "occam_vc_vt_der:",
    ".quad occam_vc_b_m0",
    ".quad occam_vc_d_m1",
    ".quad occam_vc_b_m2",
    ".quad occam_vc_col_oth",
    ".globl occam_vc_vt_oth",
    "occam_vc_vt_oth:",
    ".quad occam_vc_o_m0",
    ".quad occam_vc_o_m1",
    ".quad occam_vc_o_m2",
    ".quad 0",
    ".text",
);

#[unsafe(no_mangle)]
pub static mut OCCAM_VC_POOL: [u64; 16] = [0; 16];
#[unsafe(no_mangle)]
pub static mut OCCAM_VC_SINGLETON: u64 = 0;
#[unsafe(no_mangle)]
pub static mut OCCAM_VC_GOBJ: [u64; 2] = [0; 2];

unsafe extern "C" {
    fn occam_vc_b_m0(this: *mut u64) -> u32;
    fn occam_vc_o_m0(this: *mut u64) -> u32;
    fn occam_vc_local(this: *mut u64) -> u32;
    fn occam_vc_make_call(this: *mut u64) -> u32;
    fn occam_vc_use_factory() -> u32;
    fn occam_vc_init();
    fn occam_vc_use_singleton() -> u32;
    fn occam_vc_global_init();
    fn occam_vc_global_use() -> u32;
    fn occam_vc_untyped(_: u64, this: *mut u64) -> u32;
}

fn tmp() -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("occam-bin-vcalls")
}

static BUILD: Once = Once::new();

fn db() -> BinDb {
    black_box(occam_vc_b_m0 as unsafe extern "C" fn(*mut u64) -> u32);
    black_box(occam_vc_o_m0 as unsafe extern "C" fn(*mut u64) -> u32);
    black_box(occam_vc_local as unsafe extern "C" fn(*mut u64) -> u32);
    black_box(occam_vc_make_call as unsafe extern "C" fn(*mut u64) -> u32);
    black_box(occam_vc_use_factory as unsafe extern "C" fn() -> u32);
    black_box(occam_vc_init as unsafe extern "C" fn());
    black_box(occam_vc_use_singleton as unsafe extern "C" fn() -> u32);
    black_box(occam_vc_global_init as unsafe extern "C" fn());
    black_box(occam_vc_global_use as unsafe extern "C" fn() -> u32);
    black_box(occam_vc_untyped as unsafe extern "C" fn(u64, *mut u64) -> u32);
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
        let mut obj = [0u64; 2];
        assert_eq!(occam_vc_make_call(obj.as_mut_ptr()), 11);
        assert_eq!(occam_vc_b_m0(obj.as_mut_ptr()), 11);
        assert_eq!(occam_vc_local(obj.as_mut_ptr()), 21);
        assert_eq!(occam_vc_o_m0(obj.as_mut_ptr()), 21);
        assert_eq!(occam_vc_untyped(0, obj.as_mut_ptr()), 21);
        assert_eq!(occam_vc_use_factory(), 21);
        occam_vc_init();
        assert_eq!(occam_vc_use_singleton(), 11);
        occam_vc_global_init();
        assert_eq!(occam_vc_global_use(), 1);
    }
}

/// The functions holding the listed sites, by name.
fn funcs(db: &BinDb, r: &VcallsReport) -> BTreeSet<String> {
    r.sites
        .iter()
        .map(|s| db.func_label(s.site.func_rva))
        .collect()
}

fn names(v: &[&str]) -> BTreeSet<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn filtered(db: &BinDb, vtables: &[&str], func: Option<&str>, exact: bool) -> VcallsReport {
    db.vcalls(&VcallsOptions {
        offset: 8,
        vtables: vtables.iter().map(|v| db.resolve(v).unwrap()).collect(),
        func: func.map(|f| db.resolve(f).unwrap()),
        exact,
        untyped: false,
        limit: usize::MAX,
    })
    .unwrap()
}

#[test]
fn rtti_families_hold_derived_vtables() {
    let db = db();
    let v = |n: &str| db.resolve(n).unwrap();
    let (base, der, oth) = (
        v("occam_vc_vt_base"),
        v("occam_vc_vt_der"),
        v("occam_vc_vt_oth"),
    );
    assert_eq!(
        db.vtable_family(base, false).unwrap(),
        BTreeSet::from([base, der])
    );
    assert_eq!(
        db.vtable_family(base, true).unwrap(),
        BTreeSet::from([base])
    );
    assert_eq!(db.vtable_family(der, false).unwrap(), BTreeSet::from([der]));
    assert_eq!(db.vtable_family(oth, false).unwrap(), BTreeSet::from([oth]));
}

#[test]
fn receivers_say_how_their_vtables_are_known() {
    let db = db();
    let r = db
        .vcalls(&VcallsOptions {
            offset: 8,
            limit: usize::MAX,
            ..Default::default()
        })
        .unwrap();
    let v = |n: &str| db.resolve(n).unwrap();
    let how = |f: &str| {
        let s = r
            .sites
            .iter()
            .find(|s| s.site.func_rva == v(f))
            .unwrap_or_else(|| panic!("no site in {f}"));
        s.receiver.as_ref().map(|x| {
            (
                x.how.clone(),
                x.object.clone(),
                x.via.clone(),
                x.vtables.iter().map(|t| t.rva).collect::<BTreeSet<_>>(),
            )
        })
    };
    let set = |n: &[&str]| n.iter().map(|x| v(x)).collect::<BTreeSet<_>>();
    let base_der = set(&["occam_vc_vt_base", "occam_vc_vt_der"]);
    assert_eq!(
        how("occam_vc_b_m0"),
        Some((
            "this".into(),
            "this".into(),
            "occam_vc_b_m0".into(),
            base_der.clone()
        ))
    );
    assert_eq!(how("occam_vc_o_m0").unwrap().3, set(&["occam_vc_vt_oth"]));
    let local = how("occam_vc_local").unwrap();
    assert_eq!(
        (local.0.as_str(), local.2.as_str(), local.3),
        ("installed", "occam_vc_local+0x7", set(&["occam_vc_vt_oth"]))
    );
    assert_eq!(
        how("occam_vc_make_call"),
        Some((
            "constructed".into(),
            "rcx".into(),
            "occam_vc_der_ctor".into(),
            set(&["occam_vc_vt_der"])
        ))
    );
    assert_eq!(
        how("occam_vc_use_factory"),
        Some((
            "returned".into(),
            "object".into(),
            "occam_vc_factory".into(),
            set(&["occam_vc_vt_oth"])
        ))
    );
    assert_eq!(
        how("occam_vc_use_singleton"),
        Some((
            "stored".into(),
            "[OCCAM_VC_SINGLETON]".into(),
            "OCCAM_VC_SINGLETON".into(),
            set(&["occam_vc_vt_der"])
        ))
    );
    let g = how("occam_vc_global_use").unwrap();
    assert_eq!(
        (g.0.as_str(), g.1.as_str(), g.2.as_str(), g.3),
        (
            "global",
            "&OCCAM_VC_GOBJ",
            "occam_vc_global_init+0x7",
            set(&["occam_vc_vt_base"])
        )
    );
    assert_eq!(how("occam_vc_untyped"), None);
}

#[test]
fn a_vtable_filter_keeps_calls_on_its_family() {
    let db = db();
    let r = filtered(&db, &["occam_vc_vt_base"], None, false);
    assert_eq!(
        funcs(&db, &r),
        names(&[
            "occam_vc_b_m0",
            "occam_vc_make_call",
            "occam_vc_use_singleton",
            "occam_vc_global_use"
        ])
    );
    let f = r.filter.as_ref().unwrap();
    assert_eq!((f.matched, r.total), (4, 4));
    assert!(f.other >= 3, "{f:?}");
    assert!(f.untyped >= 1, "{f:?}");
    assert_eq!(f.accepted.len(), 2);
    assert!(r.sites.iter().all(|s| s.matched == Some(true)));
    // Targets: what the accepted vtables hold in the slot.
    let targets: BTreeSet<String> = r.targets.iter().map(|t| t.func.clone()).collect();
    assert_eq!(targets, names(&["occam_vc_b_m1", "occam_vc_d_m1"]));
    // `--exact`: Base's vtable only; `this` of Base::m0 can still be a Base.
    let r = filtered(&db, &["occam_vc_vt_base"], None, true);
    assert_eq!(
        funcs(&db, &r),
        names(&["occam_vc_b_m0", "occam_vc_global_use"])
    );
    let r = filtered(&db, &["occam_vc_vt_oth"], None, false);
    assert_eq!(
        funcs(&db, &r),
        names(&["occam_vc_o_m0", "occam_vc_local", "occam_vc_use_factory"])
    );
}

#[test]
fn a_func_filter_keeps_calls_that_can_reach_it() {
    let db = db();
    let r = filtered(&db, &[], Some("occam_vc_d_m1"), false);
    assert_eq!(
        funcs(&db, &r),
        names(&[
            "occam_vc_b_m0",
            "occam_vc_make_call",
            "occam_vc_use_singleton"
        ])
    );
    let r = filtered(&db, &[], Some("occam_vc_b_m1"), false);
    assert_eq!(
        funcs(&db, &r),
        names(&["occam_vc_b_m0", "occam_vc_global_use"])
    );
    // Untraced sites are listed after the matched ones when asked for.
    let r = db
        .vcalls(&VcallsOptions {
            offset: 8,
            func: Some(db.resolve("occam_vc_b_m1").unwrap()),
            untyped: true,
            limit: usize::MAX,
            ..Default::default()
        })
        .unwrap();
    let untyped = db.resolve("occam_vc_untyped").unwrap();
    let last = r
        .sites
        .iter()
        .position(|s| s.site.func_rva == untyped)
        .expect("listed");
    assert!(r.sites[..last].iter().all(|s| s.matched == Some(true)));
    assert!(r.sites[last].matched.is_none() && r.sites[last].receiver.is_none());
}
