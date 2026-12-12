//! `occam bin ir` on hand-assembled x86-64 fixtures and on a real PE (needs a Ghidra install
//! for `x86-64.sla`; skipped without one).

use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

use occam_decomp::ir::{IrFunction, IrOptions, Op, Term, Ty, lift_function, validate};
use occam_decomp::sleigh::Lifter;
use occam_decomp::{CType, DataSym, FuncInfo, GhidraInstall, Mapped, Program, x86_64_lifter};

const BASE: u64 = 0x1_4000_1000;

fn lifter() -> Option<&'static Lifter> {
    static L: OnceLock<Option<Lifter>> = OnceLock::new();
    L.get_or_init(|| {
        let g = GhidraInstall::discover(None).ok()?;
        Some(x86_64_lifter(&g).expect("load x86-64.sla"))
    })
    .as_ref()
}

/// Code at `BASE`, plus named functions and import slots elsewhere.
struct Raw {
    code: Vec<u8>,
    funcs: HashMap<u64, (&'static str, bool)>,
    imports: HashMap<u64, &'static str>,
}

impl Program for Raw {
    fn read(&self, va: u64, buf: &mut [u8]) -> usize {
        let Some(off) = va.checked_sub(BASE).map(|o| o as usize) else {
            return 0;
        };
        if off >= self.code.len() {
            return 0;
        }
        let n = buf.len().min(self.code.len() - off);
        buf[..n].copy_from_slice(&self.code[off..off + n]);
        n
    }
    fn mapped(&self, va: u64) -> Mapped {
        if let Some(n) = self.imports.get(&va) {
            return Mapped::Import {
                slot: va,
                name: n.to_string(),
                noreturn: false,
            };
        }
        Mapped::Hole {
            first: va,
            last: va,
            readonly: false,
        }
    }
    fn function_at(&self, va: u64) -> Option<FuncInfo> {
        self.funcs.get(&va).map(|&(name, noreturn)| FuncInfo {
            entry: va,
            size: 1,
            name: name.into(),
            prototype: None,
            noreturn,
        })
    }
    fn comments(&self, _: u64) -> Vec<(u64, String, bool)> {
        Vec::new()
    }
    fn type_named(&self, _: &str) -> Option<CType> {
        None
    }
}

#[allow(dead_code)]
fn unused(_: DataSym) {}

fn lift_raw(
    code: &[u8],
    funcs: &[(u64, &'static str, bool)],
    imports: &[(u64, &'static str)],
) -> Option<IrFunction> {
    let l = lifter().or_else(|| {
        eprintln!("skipping: no Ghidra install found");
        None
    })?;
    let raw = Raw {
        code: code.to_vec(),
        funcs: funcs.iter().map(|&(v, n, r)| (v, (n, r))).collect(),
        imports: imports.iter().copied().collect(),
    };
    let f = lift_function(
        l,
        &raw,
        "fixture",
        BASE,
        &[(BASE, BASE + code.len() as u64)],
        &IrOptions::default(),
    )
    .expect("lift");
    validate(&f).expect("valid SSA");
    Some(f)
}

fn ops(f: &IrFunction) -> impl Iterator<Item = &Op> {
    f.blocks.iter().flat_map(|b| b.ops.iter())
}

fn op_names(f: &IrFunction) -> BTreeSet<&'static str> {
    ops(f).map(|o| o.op).collect()
}

fn dump(f: &IrFunction) {
    eprintln!("IRJSON {}", serde_json::to_string(f).unwrap());
}

#[test]
fn branch_merges_with_a_phi() {
    // xor eax,eax; test ecx,ecx; je +5; mov eax,7; ret
    let code = [
        0x31, 0xc0, 0x85, 0xc9, 0x74, 0x05, 0xb8, 0x07, 0, 0, 0, 0xc3,
    ];
    let Some(f) = lift_raw(&code, &[], &[]) else {
        return;
    };
    dump(&f);
    assert_eq!(f.blocks.len(), 3);
    let Term::Branch { then, els, .. } = f.blocks[0].term else {
        panic!("expected branch")
    };
    assert_ne!(then, els);
    let ret = f
        .blocks
        .iter()
        .find(|b| matches!(b.term, Term::Return { .. }))
        .unwrap();
    let phi = ret
        .phis
        .iter()
        .find(|p| p.loc == "RAX")
        .expect("RAX phi at the join");
    assert_eq!(phi.incoming.len(), 2);
    let Term::Return { state, .. } = &ret.term else {
        unreachable!()
    };
    assert_eq!(state["RAX"], phi.id);
    assert!(f.loops.is_empty());
}

fn def_of(f: &IrFunction, id: u32) -> Option<&Op> {
    ops(f).find(|o| o.id == id)
}

fn input_id(f: &IrFunction, loc: &str) -> u32 {
    f.inputs
        .iter()
        .find(|i| i.loc == loc)
        .unwrap_or_else(|| panic!("no input {loc}"))
        .id
}

fn const_value(f: &IrFunction, id: u32) -> Option<&str> {
    f.consts
        .iter()
        .find(|c| c.id == id)
        .map(|c| c.value.as_str())
}

fn return_state(f: &IrFunction, loc: &str) -> u32 {
    f.blocks
        .iter()
        .find_map(|b| match &b.term {
            Term::Return { state, .. } => Some(state[loc]),
            _ => None,
        })
        .expect("a return")
}

#[test]
fn loop_back_edge_is_tagged() {
    // xor eax,eax; L: add eax,ecx; dec ecx; jnz L; ret
    let code = [0x31, 0xc0, 0x01, 0xc8, 0xff, 0xc9, 0x75, 0xfa, 0xc3];
    let Some(f) = lift_raw(&code, &[], &[]) else {
        return;
    };
    dump(&f);
    assert_eq!(f.loops.len(), 1);
    let lp = &f.loops[0];
    let header = &f.blocks[lp.header as usize];
    assert_eq!(header.start_va, BASE + 2);
    assert_eq!(lp.latches, vec![lp.header]);
    let back: Vec<_> = f
        .blocks
        .iter()
        .flat_map(|b| b.succs.iter())
        .filter(|e| e.back_edge)
        .collect();
    assert_eq!(back.len(), 1);
    assert_eq!(back[0].block, lp.header);
    let locs: BTreeSet<&str> = header.phis.iter().map(|p| p.loc.as_str()).collect();
    assert!(locs.contains("RAX") && locs.contains("RCX"), "{locs:?}");
}

#[test]
fn bit_packing_keeps_widths() {
    // mov eax,ecx; shl eax,4; and edx,0xf; or eax,edx; movzx eax,al; ret
    let code = [
        0x89, 0xc8, 0xc1, 0xe0, 0x04, 0x83, 0xe2, 0x0f, 0x09, 0xd0, 0x0f, 0xb6, 0xc0, 0xc3,
    ];
    let Some(f) = lift_raw(&code, &[], &[]) else {
        return;
    };
    dump(&f);
    let names = op_names(&f);
    for want in ["shl", "and", "or", "zext", "extract"] {
        assert!(names.contains(want), "missing {want} in {names:?}");
    }
    let and = ops(&f)
        .find(|o| o.op == "and" && o.args.iter().any(|&a| const_value(&f, a) == Some("0xf")))
        .expect("and with 0xf");
    assert_eq!(and.ty, Ty::Bv(32));
    assert_eq!(ops(&f).find(|o| o.op == "shl").unwrap().ty, Ty::Bv(32));
    // RAX at return = zext64(zext32(al)): an 8-bit value widened.
    let mut v = def_of(&f, return_state(&f, "RAX")).unwrap();
    while v.op == "zext" && def_of(&f, v.args[0]).is_some_and(|a| a.op == "zext") {
        v = def_of(&f, v.args[0]).unwrap();
    }
    assert_eq!(v.op, "zext");
    let inner = def_of(&f, v.args[0]).unwrap();
    assert_eq!((inner.op, inner.ty), ("extract", Ty::Bv(8)));
}

#[test]
fn struct_fields_are_explicit_loads_and_stores() {
    // mov eax,[rcx+0x10]; mov [rdx+8],eax; mov [rdx+0x18],rcx; ret
    let code = [
        0x8b, 0x41, 0x10, 0x89, 0x42, 0x08, 0x48, 0x89, 0x4a, 0x18, 0xc3,
    ];
    let Some(f) = lift_raw(&code, &[], &[]) else {
        return;
    };
    dump(&f);
    let (rcx, rdx, mem0) = (
        input_id(&f, "RCX"),
        input_id(&f, "RDX"),
        input_id(&f, "mem"),
    );
    let addr_is = |id: u32, base: u32, off: &str| {
        let a = def_of(&f, id).unwrap();
        a.op == "add" && a.args[0] == base && const_value(&f, a.args[1]) == Some(off)
    };
    let loads: Vec<&Op> = ops(&f).filter(|o| o.op == "load" && o.va == BASE).collect();
    assert_eq!(loads.len(), 1);
    let ld = loads[0];
    assert_eq!((ld.bytes, ld.args[0], ld.ty), (Some(4), mem0, Ty::Bv(32)));
    assert!(addr_is(ld.args[1], rcx, "0x10"));
    let stores: Vec<&Op> = ops(&f).filter(|o| o.op == "store").collect();
    assert_eq!(stores.len(), 2);
    assert_eq!(stores[0].bytes, Some(4));
    assert!(addr_is(stores[0].args[1], rdx, "0x8"));
    assert_eq!(stores[0].args[2], ld.id);
    assert_eq!(stores[1].bytes, Some(8));
    assert!(addr_is(stores[1].args[1], rdx, "0x18"));
    assert_eq!(stores[1].args[2], rcx);
    // Memory is threaded: the second store sees the first, the return sees the second.
    assert_eq!(stores[0].args[0], mem0);
    assert_eq!(stores[1].args[0], stores[0].id);
    assert_eq!(return_state(&f, "mem"), stores[1].id);
}

#[test]
fn unmodeled_ops_are_explicit() {
    // addss xmm0,xmm1; cpuid; call rax; ret
    let code = [0xf3, 0x0f, 0x58, 0xc1, 0x0f, 0xa2, 0xff, 0xd0, 0xc3];
    let Some(f) = lift_raw(&code, &[], &[]) else {
        return;
    };
    dump(&f);
    let kinds: Vec<(u64, &str)> = f.unsupported.iter().map(|u| (u.va, u.kind)).collect();
    assert!(kinds.contains(&(BASE, "float")), "{kinds:?}");
    assert!(kinds.contains(&(BASE + 4, "userop")), "{kinds:?}");
    assert!(kinds.contains(&(BASE + 6, "indirect_call")), "{kinds:?}");
    for u in &f.unsupported {
        assert!(!u.text.is_empty());
        let o = def_of(&f, u.value.expect("opaque value")).expect("unsupported value is emitted");
        assert!(matches!(o.op, "opaque" | "call_indirect"), "{}", o.op);
        assert_eq!(o.va, u.va);
    }
    assert!(ops(&f).any(|o| o.op == "opaque" && o.detail.as_deref() == Some("FLOAT_ADD")));
}

#[test]
fn undecodable_bytes_stop_the_block() {
    // nop; (0x06 is invalid in 64-bit mode)
    let code = [0x90, 0x06, 0xc3];
    let Some(f) = lift_raw(&code, &[], &[]) else {
        return;
    };
    dump(&f);
    let last = f.blocks.last().unwrap();
    assert!(matches!(last.term, Term::Unsupported { va, .. } if va == BASE + 1));
    assert!(
        f.unsupported
            .iter()
            .any(|u| u.kind == "undecodable" && u.va == BASE + 1)
    );
}

#[test]
fn cmov_is_a_select() {
    // test ecx,ecx; cmove eax,edx; ret
    let code = [0x85, 0xc9, 0x0f, 0x44, 0xc2, 0xc3];
    let Some(f) = lift_raw(&code, &[], &[]) else {
        return;
    };
    dump(&f);
    assert_eq!(f.blocks.len(), 1);
    let sel = ops(&f).find(|o| o.op == "select").expect("select");
    assert_eq!(sel.va, BASE + 2);
    assert_eq!(sel.loc.as_deref(), Some("RAX"));
}

#[test]
fn calls_resolve_targets_and_clobber() {
    let code = [
        0x48, 0x83, 0xec, 0x28, // sub rsp,0x28
        0xe8, 0xf7, 0x00, 0x00, 0x00, // call BASE+0x100
        0x48, 0x89, 0xc1, // mov rcx,rax
        0xff, 0x15, 0xee, 0x01, 0x00, 0x00, // call [rip -> BASE+0x200]
        0x48, 0x83, 0xc4, 0x28, // add rsp,0x28
        0xe9, 0xe5, 0x02, 0x00, 0x00, // jmp BASE+0x300
    ];
    let Some(f) = lift_raw(
        &code,
        &[
            (BASE + 0x100, "callee", false),
            (BASE + 0x300, "tail", false),
        ],
        &[(BASE + 0x200, "Imported")],
    ) else {
        return;
    };
    dump(&f);
    let call = ops(&f).find(|o| o.op == "call").unwrap();
    let t = call.target.as_ref().unwrap();
    assert_eq!(
        (t.kind, t.va, t.name.as_deref()),
        ("direct", Some(BASE + 0x100), Some("callee"))
    );
    let icall = ops(&f).find(|o| o.op == "call_indirect").unwrap();
    let t = icall.target.as_ref().unwrap();
    assert_eq!(
        (t.kind, t.va, t.name.as_deref()),
        ("import", Some(BASE + 0x200), Some("Imported"))
    );
    // The second call's RCX argument is the first call's (clobbered) RAX.
    let rax = ops(&f)
        .find(|o| o.op == "call_def" && o.args == vec![call.id] && o.loc.as_deref() == Some("RAX"))
        .expect("RAX clobbered by the call");
    assert!(icall.args.contains(&rax.id));
    // Memory: the first call, then the second call's pushed return address.
    let push = def_of(&f, icall.args[0]).unwrap();
    assert_eq!(
        (push.op, push.args[0], push.bytes),
        ("store", call.id, Some(8))
    );
    let Term::TailCall { target, state, .. } = &f.blocks.last().unwrap().term else {
        panic!("tail call")
    };
    assert_eq!(
        (target.va, target.name.as_deref()),
        (Some(BASE + 0x300), Some("tail"))
    );
    assert_eq!(state["mem"], icall.id);
    // Callee-saved registers survive both calls untouched.
    assert_eq!(state["RBX"], input_id(&f, "RBX"));
}

#[test]
fn noreturn_call_ends_the_function() {
    // call BASE+0x100 (noreturn); int3
    let code = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xcc];
    let Some(f) = lift_raw(&code, &[(BASE + 0x100, "abort", true)], &[]) else {
        return;
    };
    assert_eq!(f.stats.instructions, 1);
    assert!(matches!(f.blocks[0].term, Term::Noreturn { .. }));
}

#[test]
fn vtable_calls_name_the_slot() {
    // mov rax,[rcx]; call [rax+0x18]; ret
    let code = [0x48, 0x8b, 0x01, 0xff, 0x50, 0x18, 0xc3];
    let Some(f) = lift_raw(&code, &[], &[]) else {
        return;
    };
    dump(&f);
    let icall = ops(&f).find(|o| o.op == "call_indirect").unwrap();
    let t = icall.target.as_ref().unwrap();
    assert_eq!(
        (t.kind, t.slot, t.object),
        ("vtable", Some(3), Some(input_id(&f, "RCX")))
    );
    assert!(
        f.unsupported
            .iter()
            .any(|u| u.kind == "indirect_call" && u.value == Some(icall.id))
    );
}

/// Every key, type and op name a consumer may rely on (`docs/json-schemas.md`).
fn check_schema(f: &IrFunction) {
    use serde_json::Value;
    let v = serde_json::to_value(f).unwrap();
    let keys = |o: &Value| -> BTreeSet<String> { o.as_object().unwrap().keys().cloned().collect() };
    let set = |xs: &[&str]| -> BTreeSet<String> { xs.iter().map(|s| s.to_string()).collect() };
    assert_eq!(
        keys(&v),
        set(&[
            "schema",
            "schema_version",
            "function",
            "semantics",
            "abi",
            "inputs",
            "consts",
            "blocks",
            "loops",
            "unsupported",
            "stats",
        ])
    );
    assert_eq!(v["schema"], "occam.bin.ir");
    assert_eq!(v["schema_version"], 1);
    let ty_ok = |t: &Value| {
        let t = t.as_str().unwrap();
        t == "mem"
            || t == "none"
            || t.strip_prefix("bv")
                .is_some_and(|w| w.parse::<u32>().is_ok_and(|w| w > 0 && w % 8 == 0))
    };
    for b in v["blocks"].as_array().unwrap() {
        assert_eq!(
            keys(b),
            set(&[
                "id",
                "start_va",
                "instructions",
                "preds",
                "phis",
                "ops",
                "term",
                "succs"
            ])
        );
        for p in b["phis"].as_array().unwrap() {
            assert!(ty_ok(&p["ty"]));
        }
        for o in b["ops"].as_array().unwrap() {
            let op = o["op"].as_str().unwrap();
            assert!(OPS.contains(&op), "op {op}");
            assert!(ty_ok(&o["ty"]));
            assert!(o["va"].is_u64() && o["args"].is_array() && o["id"].is_u64());
            if matches!(op, "load" | "store") {
                assert!(o["bytes"].is_u64());
            }
            if matches!(op, "extract" | "insert") {
                assert!(o["lo"].is_u64());
            }
        }
        let kind = b["term"]["kind"].as_str().unwrap();
        assert!(
            [
                "jump",
                "branch",
                "return",
                "tail_call",
                "indirect",
                "noreturn",
                "unsupported"
            ]
            .contains(&kind),
            "{kind}"
        );
    }
    for c in v["consts"].as_array().unwrap() {
        assert!(c["value"].as_str().unwrap().starts_with("0x"));
    }
}

const OPS: &[&str] = &[
    "add",
    "sub",
    "mul",
    "udiv",
    "sdiv",
    "urem",
    "srem",
    "neg",
    "not",
    "and",
    "or",
    "xor",
    "shl",
    "lshr",
    "ashr",
    "eq",
    "ne",
    "ult",
    "ule",
    "slt",
    "sle",
    "carry",
    "scarry",
    "sborrow",
    "bool_not",
    "bool_and",
    "bool_or",
    "bool_xor",
    "zext",
    "sext",
    "extract",
    "insert",
    "concat",
    "popcount",
    "lzcount",
    "select",
    "load",
    "store",
    "call",
    "call_indirect",
    "call_def",
    "opaque",
    "opaque_out",
    "marker",
];

/// Lift the non-thunk functions of this test binary from its index: all must lift, validate
/// and match the schema; unmodeled operations are counted, never dropped.
#[test]
fn smoke_every_function_of_this_binary() {
    let Some(l) = lifter() else {
        eprintln!("skipping: no Ghidra install found");
        return;
    };
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("occam-ir-smoke");
    let _ = std::fs::remove_dir_all(&dir);
    let exe = std::env::current_exe().unwrap();
    let db = occam_bin::BinDb::open(
        &exe,
        &occam_bin::OpenOptions {
            db: Some(dir.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    let funcs: Vec<u32> = db
        .conn
        .prepare("SELECT rva FROM functions WHERE kind <> 'thunk' ORDER BY rva")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .flatten()
        // Debug builds lift every 8th function to keep `cargo test` quick; release lifts all.
        .step_by(if cfg!(debug_assertions) { 8 } else { 1 })
        .collect();
    let t = std::time::Instant::now();
    let (mut insns, mut blocks, mut loops) = (0usize, 0usize, 0usize);
    let mut kinds: std::collections::BTreeMap<&str, usize> = Default::default();
    let mut errors = Vec::new();
    let program = occam_decomp::BinProgram::new(&db);
    let mut builder = occam_decomp::ir::Builder::new(l, &program).unwrap();
    let mut slowest = (0u128, String::new());
    let mut lift_ms = 0f64;
    for &rva in &funcs {
        let tf = std::time::Instant::now();
        let r = builder.build_indexed(&db, rva, &IrOptions::default());
        lift_ms += tf.elapsed().as_secs_f64() * 1e3;
        if tf.elapsed().as_millis() > slowest.0 {
            slowest = (tf.elapsed().as_millis(), db.func_label(rva));
        }
        match r {
            Ok(f) => {
                if let Err(e) = validate(&f) {
                    panic!("{}: {e:#}", f.function.name);
                }
                check_schema(&f);
                insns += f.stats.instructions;
                blocks += f.stats.blocks;
                loops += f.loops.len();
                for u in &f.unsupported {
                    *kinds.entry(u.kind).or_default() += 1;
                }
            }
            Err(e) => errors.push(format!("{}: {e:#}", db.func_label(rva))),
        }
    }
    eprintln!(
        "lifted {} functions ({insns} instructions, {blocks} blocks, {loops} loops) in {} ms; unsupported {kinds:?}; errors {}",
        funcs.len() - errors.len(),
        t.elapsed().as_millis(),
        errors.len()
    );
    eprintln!(
        "lifting {lift_ms:.0} ms; slowest: {} ms {}",
        slowest.0, slowest.1
    );
    for e in errors.iter().take(10) {
        eprintln!("  {e}");
    }
    drop(builder);
    drop(program);
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(funcs.len() > 1000 / if cfg!(debug_assertions) { 8 } else { 1 });
    assert!(errors.is_empty());
}

#[test]
fn schema_is_stable() {
    let code = [
        0x31, 0xc0, 0x85, 0xc9, 0x74, 0x05, 0xb8, 0x07, 0, 0, 0, 0xc3,
    ];
    let Some(f) = lift_raw(&code, &[], &[]) else {
        return;
    };
    check_schema(&f);
}
