//! `occam bin ir` on hand-assembled x86-64 fixtures and on a real PE (needs a Ghidra install
//! for `x86-64.sla`; skipped without one).

use std::collections::BTreeSet;

use occam_decomp::ir::{
    Criterion, IrFunction, IrOptions, Op, Term, Ty, lift_function, slice, validate,
};

mod common;
use common::{BASE, Raw, lifter};

fn lift_raw(
    code: &[u8],
    funcs: &[(u64, &'static str, bool)],
    imports: &[(u64, &'static str)],
) -> Option<IrFunction> {
    let funcs: Vec<_> = funcs.iter().map(|&(v, n, r)| (v, n, r, 1)).collect();
    lift_with(
        code,
        code.len() as u64,
        &funcs,
        imports,
        &IrOptions::default(),
    )
}

/// Lift the function at `BASE` (`size` bytes) of a program with sized functions.
fn lift_with(
    code: &[u8],
    size: u64,
    funcs: &[(u64, &'static str, bool, u64)],
    imports: &[(u64, &'static str)],
    opts: &IrOptions,
) -> Option<IrFunction> {
    let l = lifter().or_else(|| {
        eprintln!("skipping: no Ghidra install found");
        None
    })?;
    let raw = Raw {
        code: code.to_vec(),
        funcs: funcs.iter().map(|&(v, n, r, z)| (v, (n, r, z))).collect(),
        imports: imports.iter().copied().collect(),
    };
    let f = lift_function(l, &raw, "fixture", BASE, &[(BASE, BASE + size)], opts).expect("lift");
    validate(&f).expect("valid SSA");
    check_schema(&f);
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
    // fld dword [rcx] (x87); cpuid; call rax; ret
    let code = [0xd9, 0x01, 0x0f, 0xa2, 0xff, 0xd0, 0xc3];
    let Some(f) = lift_raw(&code, &[], &[]) else {
        return;
    };
    dump(&f);
    let kinds: Vec<(u64, &str)> = f.unsupported.iter().map(|u| (u.va, u.kind)).collect();
    assert!(kinds.contains(&(BASE, "float")), "{kinds:?}");
    assert!(kinds.contains(&(BASE + 2, "userop")), "{kinds:?}");
    assert!(kinds.contains(&(BASE + 4, "indirect_call")), "{kinds:?}");
    for u in &f.unsupported {
        assert!(!u.text.is_empty());
        let o = def_of(&f, u.value.expect("opaque value")).expect("unsupported value is emitted");
        assert!(matches!(o.op, "opaque" | "call_indirect"), "{}", o.op);
        assert_eq!(o.va, u.va);
    }
    assert!(ops(&f).any(|o| o.op == "opaque" && o.detail.as_deref() == Some("FLOAT_FLOAT2FLOAT")));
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
    let mut top = set(&[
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
        "inlining",
        "stats",
    ]);
    if f.slice.is_some() {
        top.insert("slice".into());
    }
    if let Some(u) = &f.unrolling {
        top.insert("unrolling".into());
        assert_eq!(keys(&v["unrolling"]), set(&["bound", "loops", "exits"]));
        for l in v["unrolling"]["loops"].as_array().unwrap() {
            assert_eq!(keys(l), set(&["ctx", "header_va", "depth"]));
        }
        assert!(u.bound > 0);
    }
    assert_eq!(keys(&v), top);
    assert_eq!(
        keys(&v["inlining"]),
        set(&["depth", "contexts", "not_inlined"])
    );
    for n in v["inlining"]["not_inlined"].as_array().unwrap() {
        assert!(
            [
                "depth_limit",
                "recursive",
                "indirect",
                "import",
                "noreturn",
                "unknown_target",
                "insn_budget",
                "tail_call"
            ]
            .contains(&n["reason"].as_str().unwrap())
        );
    }
    assert_eq!(v["schema"], "occam.bin.ir");
    let sha = v["semantics"]["sla_sha256"].as_str().unwrap();
    assert!(
        sha.len() == 64 && sha.bytes().all(|c| c.is_ascii_hexdigit()),
        "{sha}"
    );
    assert_eq!(v["schema_version"], 3);
    let ty_ok = |t: &Value| {
        let t = t.as_str().unwrap();
        matches!(t, "mem" | "f16" | "f32" | "f64")
            || t == "none"
            || t.strip_prefix("bv")
                .is_some_and(|w| w.parse::<u32>().is_ok_and(|w| w > 0 && w % 8 == 0))
    };
    for b in v["blocks"].as_array().unwrap() {
        let mut want = set(&[
            "id",
            "ctx",
            "start_va",
            "instructions",
            "preds",
            "phis",
            "ops",
            "term",
            "succs",
        ]);
        if b.get("iteration").is_some() {
            assert!(f.unrolling.is_some());
            want.insert("iteration".into());
        }
        assert_eq!(keys(b), want);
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
                "choice",
                "return",
                "tail_call",
                "indirect",
                "switch",
                "noreturn",
                "unsupported",
                "loop_bound_exceeded"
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
    "bitcast",
    "fadd",
    "fsub",
    "fmul",
    "fdiv",
    "fneg",
    "fabs",
    "fsqrt",
    "fcmp",
    "sitofp",
    "fptosi",
    "fpext",
    "fptrunc",
    "fceil",
    "ffloor",
    "ftrunc",
    "froundeven",
    "fround",
    "fma",
    "frsqrte",
    "frcpe",
    "aesenc",
    "aesenclast",
    "aesdec",
    "aesdeclast",
    "aesimc",
    "aeskeygenassist",
];

#[test]
fn sse_f32_math_and_compares_are_typed() {
    let code = [
        0xf3, 0x0f, 0x58, 0xc1, // addss xmm0,xmm1
        0xf3, 0x0f, 0x51, 0xc0, // sqrtss xmm0,xmm0
        0x0f, 0x2e, 0xc1, // ucomiss xmm0,xmm1
        0x7a, 0x07, // jp +7 (unordered)
        0x76, 0x05, // jbe +5
        0xf3, 0x0f, 0x2c, 0xc0, // cvttss2si eax,xmm0
        0xc3, // ret
        0xf3, 0x0f, 0x5d, 0xc1, // minss xmm0,xmm1
        0xf3, 0x0f, 0x5a, 0xc0, // cvtss2sd xmm0,xmm0
        0xc3, // ret
    ];
    let Some(f) = lift_raw(&code, &[], &[]) else {
        return;
    };
    dump(&f);
    check_schema(&f);
    assert!(f.unsupported.is_empty(), "{:?}", f.unsupported);
    let fadd = ops(&f).find(|o| o.op == "fadd").unwrap();
    assert_eq!(fadd.ty, Ty::F32);
    for &a in &fadd.args {
        let b = def_of(&f, a).unwrap();
        assert_eq!((b.op, b.ty), ("bitcast", Ty::F32));
    }
    // The sum flows into sqrt without bit surgery: bitcast(bitcast(x)) folds to x.
    let sqrt = ops(&f).find(|o| o.op == "fsqrt").unwrap();
    assert_eq!((sqrt.ty, sqrt.args.clone()), (Ty::F32, vec![fadd.id]));
    let preds: BTreeSet<&str> = ops(&f)
        .filter(|o| o.op == "fcmp")
        .filter_map(|o| o.pred)
        .collect();
    assert!(
        preds.contains("uno") && preds.contains("oeq") && preds.contains("olt"),
        "{preds:?}"
    );
    let jp = &f.blocks[0];
    let Term::Branch { cond, .. } = jp.term else {
        panic!()
    };
    let c = def_of(&f, cond).unwrap();
    // jp: PF = isnan(a) || isnan(b).
    assert_eq!(c.op, "bool_or");
    for &a in &c.args {
        let u = def_of(&f, a).unwrap();
        assert_eq!((u.op, u.pred), ("fcmp", Some("uno")));
    }
    let cvt = ops(&f).find(|o| o.op == "fptosi").unwrap();
    assert_eq!(cvt.ty, Ty::Bv(32));
    // minss: x86 semantics `a < b ? a : b`, a select on an ordered less-than.
    let sel = ops(&f).find(|o| o.op == "select").expect("minss select");
    let c = def_of(&f, sel.args[0]).unwrap();
    assert_eq!((c.op, c.pred), ("fcmp", Some("olt")));
    assert_eq!(ops(&f).find(|o| o.op == "fpext").unwrap().ty, Ty::F64);
}

#[test]
fn sse_f64_conversions_and_unmodeled_fp() {
    let code = [
        0xf2, 0x48, 0x0f, 0x2a, 0xc1, // cvtsi2sd xmm0,rcx
        0xf2, 0x0f, 0x5e, 0xc1, // divsd xmm0,xmm1
        0xf2, 0x48, 0x0f, 0x2d, 0xc0, // cvtsd2si rax,xmm0
        0x0f, 0x58, 0xc3, // addps xmm0,xmm3 (four exact f32 lanes)
        0x66, 0x0f, 0xae, 0x31, 0x90, 0x90, // clwb [rcx] (userop); nop x2
        0xd9, 0x01, // fld dword [rcx] (x87)
        0xc3,
    ];
    let Some(f) = lift_raw(&code, &[], &[]) else {
        return;
    };
    dump(&f);
    check_schema(&f);
    let sitofp = ops(&f).find(|o| o.op == "sitofp").unwrap();
    assert_eq!(sitofp.ty, Ty::F64);
    assert_eq!(
        def_of(&f, sitofp.args[0]).map(|o| o.ty),
        None,
        "the integer is the RCX input"
    );
    assert_eq!(sitofp.args[0], input_id(&f, "RCX"));
    let div = ops(&f).find(|o| o.op == "fdiv").unwrap();
    assert_eq!((div.ty, div.args[0]), (Ty::F64, sitofp.id));
    assert_eq!(
        ops(&f)
            .filter(|o| o.op == "fadd" && o.ty == Ty::F32)
            .count(),
        4
    );
    let kinds: Vec<(u64, &str)> = f.unsupported.iter().map(|u| (u.va, u.kind)).collect();
    assert!(!kinds.iter().any(|k| k.1 == "fp_rounding"), "{kinds:?}");
    assert!(kinds.contains(&(BASE + 17, "userop")), "{kinds:?}");
    assert!(
        kinds.contains(&(BASE + 23, "float")),
        "x87 stays opaque: {kinds:?}"
    );
    // cvtsd2si rounds by MXCSR: to nearest even, then the conversion is exact.
    let rax = def_of(&f, return_state(&f, "RAX")).unwrap();
    assert_eq!((rax.op, rax.ty), ("fptosi", Ty::Bv(64)));
    let round = def_of(&f, rax.args[0]).unwrap();
    assert_eq!((round.op, round.ty), ("froundeven", Ty::F64));
}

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
    let mut looped = Vec::new();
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
                if !f.loops.is_empty() {
                    looped.push(rva);
                }
                for u in &f.unsupported {
                    *kinds.entry(u.kind).or_default() += 1;
                }
            }
            Err(e) => errors.push(format!("{}: {e:#}", db.func_label(rva))),
        }
    }
    // Inlining two levels deep, then both slice criteria, on every 4th of those functions.
    let (mut contexts, mut sliced) = (0usize, 0usize);
    let deep = IrOptions {
        inline_depth: 2,
        max_insns: 20_000,
        ..Default::default()
    };
    let (mut t_lift, mut t_slice) = (0f64, 0f64);
    for &rva in funcs.iter().step_by(4) {
        let tl = std::time::Instant::now();
        let r = builder.build_indexed(&db, rva, &deep);
        t_lift += tl.elapsed().as_secs_f64();
        let f = match r {
            Ok(f) => f,
            Err(e) => {
                errors.push(format!("{} (inlined): {e:#}", db.func_label(rva)));
                continue;
            }
        };
        validate(&f).unwrap_or_else(|e| panic!("{} (inlined): {e:#}", f.function.name));
        check_schema(&f);
        contexts += f.inlining.contexts.len() - 1;
        let first_store = ops(&f).find(|o| o.op == "store").map(|o| o.va);
        let mut crits = vec![
            Criterion::Ret,
            Criterion::Store {
                addr: 0x1000,
                bytes: 8,
            },
        ];
        crits.extend(first_store.map(|addr| Criterion::Store { addr, bytes: 8 }));
        for crit in &crits {
            let ts = std::time::Instant::now();
            let r = slice(&f, crit);
            t_slice += ts.elapsed().as_secs_f64();
            match r {
                Ok(s) => {
                    check_slice(&s);
                    sliced += 1;
                }
                Err(e) => panic!("{}: slice {crit:?}: {e:#}", f.function.name),
            }
        }
    }
    eprintln!(
        "inlined {contexts} callee contexts in {t_lift:.1} s; {sliced} slices in {t_slice:.1} s"
    );
    // Every function with a loop, unrolled three deep and sliced.
    let unroll = IrOptions {
        unroll_loops: 3,
        max_insns: 20_000,
        ..Default::default()
    };
    let (mut unrolled, mut over_budget, mut exits) = (0usize, 0usize, 0u32);
    for &rva in &looped {
        let f = match builder.build_indexed(&db, rva, &unroll) {
            Ok(f) => f,
            Err(e) if format!("{e:#}").contains("--unroll-loops") => {
                over_budget += 1;
                continue;
            }
            Err(e) => {
                errors.push(format!("{} (unrolled): {e:#}", db.func_label(rva)));
                continue;
            }
        };
        validate(&f).unwrap_or_else(|e| panic!("{} (unrolled): {e:#}", f.function.name));
        check_schema(&f);
        let u = f.unrolling.as_ref().unwrap();
        assert!(
            !u.loops.is_empty() && f.loops.is_empty(),
            "{}",
            f.function.name
        );
        assert!(
            f.blocks.iter().flat_map(|b| &b.succs).all(|e| !e.back_edge),
            "{}",
            f.function.name
        );
        exits += u.exits;
        check_slice(&slice(&f, &Criterion::Ret).unwrap());
        unrolled += 1;
    }
    eprintln!(
        "unrolled {unrolled} of {} looping functions ({exits} bound exits; {over_budget} over --max-insns)",
        looped.len()
    );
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

/// `rel32` from the end of an instruction at `BASE + end` to `BASE + to`.
fn rel(end: u64, to: u64) -> [u8; 4] {
    ((to as i64 - end as i64) as i32).to_le_bytes()
}

/// Assemble `(offset, bytes)` pieces into one code buffer.
fn place(parts: &[(u64, &[u8])]) -> Vec<u8> {
    let len = parts
        .iter()
        .map(|(o, b)| *o as usize + b.len())
        .max()
        .unwrap();
    let mut code = vec![0xccu8; len];
    for (o, b) in parts {
        code[*o as usize..*o as usize + b.len()].copy_from_slice(b);
    }
    code
}

fn depth(n: u32) -> IrOptions {
    IrOptions {
        inline_depth: n,
        ..Default::default()
    }
}

fn not_inlined(f: &IrFunction) -> Vec<(u32, u64, &'static str, Option<&str>)> {
    f.inlining
        .not_inlined
        .iter()
        .map(|n| (n.ctx, n.va - BASE, n.reason, n.target.name.as_deref()))
        .collect()
}

#[test]
fn inlining_folds_through_two_levels_and_notes_the_bound() {
    let code = place(&[
        // main: mov ecx,5; call f1; add eax,1; ret
        (0, &[0xb9, 5, 0, 0, 0, 0xe8]),
        (6, &rel(10, 0x20)),
        (10, &[0x83, 0xc0, 0x01, 0xc3]),
        // f1: lea eax,[rcx+rcx]; call f2; ret
        (0x20, &[0x8d, 0x04, 0x09, 0xe8]),
        (0x24, &rel(0x28, 0x40)),
        (0x28, &[0xc3]),
        // f2: add eax,3; ret
        (0x40, &[0x83, 0xc0, 0x03, 0xc3]),
    ]);
    let funcs = [
        (BASE, "main", false, 14),
        (BASE + 0x20, "f1", false, 9),
        (BASE + 0x40, "f2", false, 4),
    ];
    let Some(f) = lift_with(&code, 14, &funcs, &[], &depth(2)) else {
        return;
    };
    dump(&f);
    let ctxs: Vec<_> = f
        .inlining
        .contexts
        .iter()
        .map(|c| {
            (
                c.id,
                c.function.as_str(),
                c.parent,
                c.call_va.map(|v| v - BASE),
                c.depth,
            )
        })
        .collect();
    assert_eq!(
        ctxs,
        [
            (0, "fixture", None, None, 0),
            (1, "f1", Some(0), Some(5), 1),
            (2, "f2", Some(1), Some(0x23), 2)
        ]
    );
    assert!(not_inlined(&f).is_empty());
    assert!(!op_names(&f).contains("call"));
    // ((5 + 5) + 3) + 1, folded across both inlined bodies.
    assert_eq!(const_value(&f, return_state(&f, "RAX")), Some("0xe"));
    assert!(f.blocks.iter().any(|b| b.ctx == 2));

    let Some(f1) = lift_with(&code, 14, &funcs, &[], &depth(1)) else {
        return;
    };
    assert_eq!(not_inlined(&f1), [(1, 0x23, "depth_limit", Some("f2"))]);
    let call = ops(&f1).find(|o| o.op == "call").unwrap();
    assert_eq!(f1.inlining.not_inlined[0].value, Some(call.id));

    let Some(f0) = lift_with(&code, 14, &funcs, &[], &IrOptions::default()) else {
        return;
    };
    assert_eq!(not_inlined(&f0), [(0, 5, "depth_limit", Some("f1"))]);
    assert_eq!(f0.inlining.contexts.len(), 1);

    // f1 needs 3 more instructions than main's 4.
    let tight = IrOptions {
        max_insns: 6,
        ..depth(2)
    };
    let Some(fb) = lift_with(&code, 14, &funcs, &[], &tight) else {
        return;
    };
    assert_eq!(not_inlined(&fb), [(0, 5, "insn_budget", Some("f1"))]);
}

#[test]
fn recursive_import_and_indirect_calls_are_not_inlined() {
    let code = place(&[
        // main: call main; call thunk; call rax; call jthunk; ret
        (0, &[0xe8]),
        (1, &rel(5, 0)),
        (5, &[0xe8]),
        (6, &rel(10, 0x20)),
        (10, &[0xff, 0xd0, 0xe8]),
        (13, &rel(17, 0x30)),
        (17, &[0xc3]),
        // thunk: jmp [rip -> import slot]
        (0x20, &[0xff, 0x25]),
        (0x22, &rel(0x26, 0x100)),
        // jthunk: jmp f
        (0x30, &[0xe9]),
        (0x31, &rel(0x35, 0x40)),
        // f: mov eax,9; ret
        (0x40, &[0xb8, 9, 0, 0, 0, 0xc3]),
        (0x100, &[0; 8]),
    ]);
    let funcs = [
        (BASE, "main", false, 18),
        (BASE + 0x20, "thunk", false, 6),
        (BASE + 0x30, "jthunk", false, 5),
        (BASE + 0x40, "f", false, 6),
    ];
    let imports = [(BASE + 0x100, "ext_fn")];
    let Some(f) = lift_with(&code, 18, &funcs, &imports, &depth(3)) else {
        return;
    };
    dump(&f);
    let reasons: Vec<_> = not_inlined(&f).iter().map(|n| (n.0, n.1, n.2)).collect();
    assert_eq!(
        reasons,
        [(0, 0, "recursive"), (0, 5, "import"), (0, 10, "indirect")]
    );
    // The `jmp` thunk is followed: its target is the inlined body.
    let c = &f.inlining.contexts[1];
    assert_eq!(
        (c.function.as_str(), c.entry_va, c.call_va),
        ("f", BASE + 0x40, Some(BASE + 12))
    );
    assert_eq!(const_value(&f, return_state(&f, "RAX")), Some("0x9"));
    assert!(f.unsupported.iter().any(|u| u.kind == "indirect_call"));
}

#[test]
fn tail_jumps_out_of_an_inlined_callee_become_calls() {
    let code = place(&[
        // main: call g; ret
        (0, &[0xe8]),
        (1, &rel(5, 0x20)),
        (5, &[0xc3]),
        // g: test ecx,ecx; je h; jmp k
        (0x20, &[0x85, 0xc9, 0x74, 0x3c, 0xe9]),
        (0x25, &rel(0x29, 0x70)),
        (0x60, &[0xc3]),
        (0x70, &[0xc3]),
    ]);
    let funcs = [
        (BASE, "main", false, 6),
        (BASE + 0x20, "g", false, 9),
        (BASE + 0x60, "h", false, 1),
        (BASE + 0x70, "k", false, 1),
    ];
    let Some(f) = lift_with(&code, 6, &funcs, &[], &depth(1)) else {
        return;
    };
    dump(&f);
    assert_eq!(
        not_inlined(&f),
        [
            (1, 0x22, "tail_call", Some("h")),
            (1, 0x24, "tail_call", Some("k"))
        ]
    );
    for n in &f.inlining.not_inlined {
        assert_eq!(def_of(&f, n.value.unwrap()).unwrap().op, "call");
    }
    let ret = f
        .blocks
        .iter()
        .find(|b| matches!(b.term, Term::Return { .. }))
        .unwrap();
    assert_eq!((ret.ctx, ret.preds.len()), (0, 2));
    assert!(
        f.blocks
            .iter()
            .all(|b| !matches!(b.term, Term::TailCall { .. }))
    );
}

/// A slice validates, matches the schema and keeps every unsupported value.
fn check_slice(f: &IrFunction) {
    validate(f).unwrap();
    check_schema(f);
    for u in &f.unsupported {
        if let Some(v) = u.value {
            assert!(def_of(f, v).is_some(), "unsupported value {v} sliced away");
        }
    }
}

fn slicing_fixture() -> Vec<u8> {
    place(&[
        (0, &[0x89, 0xc8]), // mov eax,ecx
        (2, &[0x89, 0x15]), // mov [rip -> G],edx
        (4, &rel(8, 0x100)),
        (8, &[0x45, 0x85, 0xc0]),  // test r8d,r8d
        (11, &[0x74, 0x03]),       // je 16
        (13, &[0x83, 0xc0, 0x07]), // add eax,7
        (16, &[0x45, 0x85, 0xc9]), // test r9d,r9d
        (19, &[0x74, 0x06]),       // je 27
        (21, &[0x89, 0x15]),       // mov [rip -> H],edx
        (23, &rel(27, 0x108)),
        (27, &[0xc3]),
    ])
}

fn choices(f: &IrFunction) -> Vec<u64> {
    let mut v: Vec<u64> = f
        .blocks
        .iter()
        .filter_map(|b| match b.term {
            Term::Choice { va, .. } => Some(va - BASE),
            _ => None,
        })
        .collect();
    v.sort();
    v
}

fn ret_state(f: &IrFunction) -> &std::collections::BTreeMap<String, u32> {
    f.blocks
        .iter()
        .find_map(|b| match &b.term {
            Term::Return { state, .. } => Some(state),
            _ => None,
        })
        .unwrap()
}

#[test]
fn slice_ret_drops_stores_and_unrelated_branches() {
    let code = slicing_fixture();
    let Some(f) = lift_with(&code, 28, &[], &[], &IrOptions::default()) else {
        return;
    };
    let s = slice(&f, &Criterion::Ret).unwrap();
    dump(&s);
    check_slice(&s);
    assert_eq!(s.blocks.len(), f.blocks.len());
    assert!(!op_names(&s).contains("store"));
    assert_eq!(choices(&s), [19]);
    assert!(s.inputs.iter().all(|i| i.loc != "RDX" && i.loc != "R9"));
    let info = s.slice.as_ref().unwrap();
    assert_eq!(
        (info.criterion, info.choices, info.control_dependence),
        ("ret", 1, true)
    );
    let state = ret_state(&s);
    assert!(state.keys().all(|k| k == "RAX" || k == "ZMM0"));
    // RAX is the phi of ecx and ecx+7, selected by the kept r8d branch.
    assert!(
        s.blocks
            .iter()
            .any(|b| b.phis.iter().any(|p| p.id == state["RAX"]))
    );
}

#[test]
fn slice_store_by_address_and_by_instruction() {
    let code = slicing_fixture();
    let Some(f) = lift_with(&code, 28, &[], &[], &IrOptions::default()) else {
        return;
    };
    let g = slice(
        &f,
        &Criterion::Store {
            addr: BASE + 0x100,
            bytes: 4,
        },
    )
    .unwrap();
    dump(&g);
    check_slice(&g);
    let stores: Vec<&Op> = ops(&g).filter(|o| o.op == "store").collect();
    assert_eq!(stores.len(), 1);
    assert_eq!(stores[0].va, BASE + 2);
    // The store to H is disjoint, so neither branch matters.
    assert_eq!(choices(&g), [11, 19]);
    let state = ret_state(&g);
    assert_eq!(state.keys().collect::<Vec<_>>(), ["mem"]);
    assert_eq!(state["mem"], stores[0].id);
    assert_eq!(
        g.slice.as_ref().unwrap().range,
        Some([BASE + 0x100, BASE + 0x104])
    );

    let h = slice(
        &f,
        &Criterion::Store {
            addr: BASE + 21,
            bytes: 8,
        },
    )
    .unwrap();
    dump(&h);
    check_slice(&h);
    let stores: Vec<u64> = ops(&h)
        .filter(|o| o.op == "store")
        .map(|o| o.va - BASE)
        .collect();
    assert_eq!(stores, [21]);
    // Whether the store runs depends on r9d only.
    assert_eq!(choices(&h), [11]);
    assert_eq!(h.slice.as_ref().unwrap().store_va, Some(BASE + 21));

    // A store through an unknown pointer may alias the range: it stays.
    let code = place(&[
        (0, &[0x89, 0x15]), // mov [rip -> G],edx
        (2, &rel(6, 0x100)),
        (6, &[0x89, 0x11, 0xc3]), // mov [rcx],edx; ret
    ]);
    let Some(f) = lift_with(&code, 9, &[], &[], &IrOptions::default()) else {
        return;
    };
    let a = slice(
        &f,
        &Criterion::Store {
            addr: BASE + 0x100,
            bytes: 4,
        },
    )
    .unwrap();
    check_slice(&a);
    let stores: Vec<u64> = ops(&a)
        .filter(|o| o.op == "store")
        .map(|o| o.va - BASE)
        .collect();
    assert_eq!(stores, [0, 6]);
}

#[test]
fn slices_keep_unsupported_ops() {
    // rdtsc (userop) and fld (x87) feed nothing either criterion reads; both stay.
    let code = [
        0x0f, 0x31, // rdtsc
        0xd9, 0x01, // fld dword [rcx]
        0x31, 0xc0, // xor eax,eax
        0xc3,
    ];
    let Some(f) = lift_raw(&code, &[], &[]) else {
        return;
    };
    for crit in [
        Criterion::Ret,
        Criterion::Store {
            addr: BASE + 0x100,
            bytes: 4,
        },
    ] {
        let s = slice(&f, &crit).unwrap();
        check_slice(&s);
        assert_eq!(ops(&s).filter(|o| o.op == "opaque").count(), 2, "{crit:?}");
    }
}

#[test]
fn slice_ret_drops_stores_only_a_noreturn_call_sees() {
    let code = place(&[
        (0, &[0x89, 0x0d]), // mov [rip -> G],ecx
        (2, &rel(6, 0x100)),
        (6, &[0x85, 0xd2, 0x74, 0x05, 0xe8]), // test edx,edx; je 15; call abort
        (11, &rel(15, 0x40)),
        (15, &[0xb8, 0, 0, 0, 0, 0xc3]), // mov eax,0; ret
        (0x40, &[0xc3]),
    ]);
    let Some(f) = lift_with(
        &code,
        21,
        &[(BASE + 0x40, "abort", true, 1)],
        &[],
        &IrOptions::default(),
    ) else {
        return;
    };
    assert!(op_names(&f).contains("store"));
    let s = slice(&f, &Criterion::Ret).unwrap();
    dump(&s);
    check_slice(&s);
    assert!(!op_names(&s).contains("store"));
    assert!(ops(&s).any(|o| o.op == "call"));
    assert_eq!(const_value(&s, ret_state(&s)["RAX"]), Some("0x0"));
}

#[test]
fn fma_is_one_fused_op() {
    // Chained through xmm0 so every result is live.
    let code = [
        0xc4, 0xe2, 0x71, 0x99, 0xc2, // vfmadd132ss xmm0,xmm1,xmm2: x0*x2 + x1
        0xc4, 0xe2, 0xf1, 0xab, 0xc2, // vfmsub213sd xmm0,xmm1,xmm2: x1*x0 - x2
        0xc4, 0xe2, 0x71, 0xbc, 0xc2, // vfnmadd231ps xmm0,xmm1,xmm2: -(x1*x2) + x0
        0xc3,
    ];
    let Some(f) = lift_raw(&code, &[], &[]) else {
        return;
    };
    dump(&f);
    assert!(f.unsupported.is_empty());
    let names = op_names(&f);
    for split in ["fmul", "fadd", "fsub"] {
        assert!(!names.contains(split), "{split} left over");
    }
    let fmas: Vec<&Op> = ops(&f).filter(|o| o.op == "fma").collect();
    let tys: Vec<Ty> = fmas.iter().map(|o| o.ty).collect();
    assert_eq!(tys, [Ty::F32, Ty::F64, Ty::F32, Ty::F32, Ty::F32, Ty::F32]);
    // The low lane of an entry register, through bitcast.
    let lane = |v: u32| -> (String, u32) {
        let b = def_of(&f, v).unwrap();
        assert_eq!(b.op, "bitcast");
        let x = def_of(&f, b.args[0]).unwrap();
        assert_eq!(x.op, "extract");
        let src = f.inputs.iter().find(|i| i.id == x.args[0]).unwrap();
        (src.loc.clone(), x.lo.unwrap())
    };
    assert_eq!(
        fmas[0].args.iter().map(|&a| lane(a)).collect::<Vec<_>>(),
        [("ZMM0".into(), 0), ("ZMM2".into(), 0), ("ZMM1".into(), 0)]
    );
    // x1*x0 - x2 = fma(x1, x0, -x2).
    assert_eq!(lane(fmas[1].args[0]), ("ZMM1".into(), 0));
    let neg = def_of(&f, fmas[1].args[2]).unwrap();
    assert_eq!(neg.op, "fneg");
    assert_eq!(lane(neg.args[0]), ("ZMM2".into(), 0));
    // -(x1*x2) + x0 = fma(-x1, x2, x0), per lane.
    for (k, m) in fmas[2..].iter().enumerate() {
        let n = def_of(&f, m.args[0]).unwrap();
        assert_eq!(n.op, "fneg");
        assert_eq!(lane(n.args[0]), ("ZMM1".into(), 32 * k as u32));
        assert_eq!(lane(m.args[1]), ("ZMM2".into(), 32 * k as u32));
    }
}

#[test]
fn avx_min_cmp_blend_round_are_typed() {
    let code = [
        0xc5, 0xe2, 0x5d, 0xc1, // vminss xmm0,xmm3,xmm1
        0xc5, 0xe3, 0x5f, 0xe9, // vmaxsd xmm5,xmm3,xmm1
        0xc5, 0xe0, 0x5d, 0xf9, // vminps xmm7,xmm3,xmm1
        0xc5, 0xf2, 0xc2, 0xcc, 0x01, // vcmpltss xmm1,xmm1,xmm4
        0xc5, 0xea, 0xc2, 0xd4, 0x0d, // vcmpgess xmm2,xmm2,xmm4
        0xc4, 0xe3, 0x79, 0x4a, 0xc4, 0x10, // vblendvps xmm0,xmm0,xmm4,xmm1
        0xc4, 0xe3, 0x71, 0x0a, 0xd9, 0x0b, // vroundss xmm3,xmm1,xmm1,0xb (truncate)
        0x66, 0x0f, 0x3a, 0x0b, 0xf2, 0x09, // roundsd xmm6,xmm2,9 (floor)
        0xc3,
    ];
    // Only ZMM0 is returned: keep the other results.
    let opts = IrOptions {
        keep_dead: true,
        ..Default::default()
    };
    let Some(f) = lift_with(&code, code.len() as u64, &[], &[], &opts) else {
        return;
    };
    dump(&f);
    assert!(f.unsupported.is_empty(), "{:?}", f.unsupported);
    // An input register's lane `(loc, lo)`, read directly or through `bitcast`.
    let try_lane = |v: u32| -> Option<(String, u32)> {
        let mut x = def_of(&f, v)?;
        if x.op == "bitcast" {
            x = def_of(&f, x.args[0])?;
        }
        let src = f.inputs.iter().find(|i| i.id == x.args[0])?;
        (x.op == "extract").then(|| (src.loc.clone(), x.lo.unwrap()))
    };
    let lane = |v: u32| try_lane(v).unwrap_or_else(|| panic!("{:?}", def_of(&f, v)));
    let l = |r: &str, lo: u32| (r.to_string(), lo);
    let fcmps = |pred: &str, ty: Ty| -> Vec<(String, u32, String, u32)> {
        ops(&f)
            .filter(|o| o.op == "fcmp" && o.pred == Some(pred))
            .filter(|o| def_of(&f, o.args[0]).is_some_and(|b| b.ty == ty))
            .map(|o| {
                let (a, b) = (lane(o.args[0]), lane(o.args[1]));
                (a.0, a.1, b.0, b.1)
            })
            .collect()
    };
    let olt32 = fcmps("olt", Ty::F32);
    // vminss: ZMM3 < ZMM1 ? ZMM3 : ZMM1.
    assert!(olt32.contains(&("ZMM3".into(), 0, "ZMM1".into(), 0)));
    let min = ops(&f)
        .find(|o| {
            o.op == "select"
                && o.ty == Ty::Bv(32)
                && def_of(&f, o.args[0]).is_some_and(|c| c.op == "fcmp")
                && try_lane(o.args[1]) == Some(l("ZMM3", 0))
        })
        .expect("vminss select");
    assert_eq!(lane(min.args[2]), l("ZMM1", 0));
    // vmaxsd: ZMM1 < ZMM3, as f64.
    assert_eq!(
        fcmps("olt", Ty::F64),
        [("ZMM1".into(), 0, "ZMM3".into(), 0)]
    );
    // vcmpltss: ZMM1 < ZMM4; vcmpgess: ZMM4 <= ZMM2.
    assert!(olt32.contains(&("ZMM1".into(), 0, "ZMM4".into(), 0)));
    assert_eq!(
        fcmps("ole", Ty::F32),
        [("ZMM4".into(), 0, "ZMM2".into(), 0)]
    );
    // vminps: one compare per lane.
    for lo in [0, 32, 64, 96] {
        assert!(
            olt32.contains(&("ZMM3".into(), lo, "ZMM1".into(), lo)),
            "lane {lo}"
        );
    }
    // vblendvps: select by each lane's sign bit. Lane 1 of its inputs is the upper lanes the
    // scalar vminss (from ZMM3) and vcmpltss (from ZMM1) pass through.
    let slts: Vec<&Op> = ops(&f).filter(|o| o.op == "slt").collect();
    assert_eq!(slts.len(), 4);
    let blend = ops(&f)
        .find(|o| {
            o.op == "select"
                && def_of(&f, o.args[0])
                    .is_some_and(|c| c.op == "slt" && try_lane(c.args[0]) == Some(l("ZMM1", 32)))
        })
        .expect("blend lane 1");
    assert_eq!(
        (lane(blend.args[1]), lane(blend.args[2])),
        (l("ZMM4", 32), l("ZMM3", 32))
    );
    let rounds: Vec<(&str, Ty)> = ops(&f)
        .filter(|o| ["froundeven", "ffloor", "fceil", "ftrunc"].contains(&o.op))
        .map(|o| (o.op, o.ty))
        .collect();
    assert_eq!(rounds, [("ftrunc", Ty::F32), ("ffloor", Ty::F64)]);
    // The SSE, packed and 256-bit forms, each into xmm0/ymm0: (insn, lane selects).
    let forms: &[(&[u8], usize)] = &[
        (&[0x0f, 0x5d, 0xc1], 4),                   // minps xmm0,xmm1
        (&[0x66, 0x0f, 0x5f, 0xc1], 2),             // maxpd xmm0,xmm1
        (&[0x0f, 0xc2, 0xc1, 0x05], 0),             // cmpnltps xmm0,xmm1 (SLEIGH lifts it inline)
        (&[0x66, 0x0f, 0x38, 0x15, 0xc1], 2),       // blendvpd xmm0,xmm1,xmm0
        (&[0x66, 0x0f, 0x3a, 0x08, 0xc1, 0x02], 0), // roundps xmm0,xmm1,2 (ceil)
        (&[0xc5, 0xe4, 0x5d, 0xc1], 8),             // vminps ymm0,ymm3,ymm1
        (&[0xc5, 0xf5, 0xc2, 0xc2, 0x0c], 4),       // vcmpneq_oqpd ymm0,ymm1,ymm2
        (&[0xc4, 0xe3, 0x7d, 0x4a, 0xc4, 0x10], 8), // vblendvps ymm0,ymm0,ymm4,ymm1
        (&[0xc4, 0xe3, 0x7d, 0x09, 0xc1, 0x04], 0), // vroundpd ymm0,ymm1,4 (MXCSR)
    ];
    for &(insn, selects) in forms {
        let code = [insn, &[0xc3]].concat();
        let f = lift_raw(&code, &[], &[]).unwrap();
        assert!(f.unsupported.is_empty(), "{insn:02x?}: {:?}", f.unsupported);
        assert_eq!(
            ops(&f).filter(|o| o.op == "select").count(),
            selects,
            "{insn:02x?}"
        );
    }
}

fn unrolled(code: &[u8], n: u32) -> Option<IrFunction> {
    lift_with(
        code,
        code.len() as u64,
        &[],
        &[],
        &IrOptions {
            unroll_loops: n,
            ..IrOptions::default()
        },
    )
}

/// The `loop_bound_exceeded` exits as (header va, iteration of the latch block).
fn bound_exits(f: &IrFunction) -> Vec<(u64, Vec<u32>)> {
    f.blocks
        .iter()
        .filter_map(|b| match b.term {
            Term::LoopBoundExceeded { header_va, .. } => Some((header_va, b.iteration.clone())),
            _ => None,
        })
        .collect()
}

#[test]
fn unrolled_counted_loop_has_no_back_edge_and_one_bound_exit() {
    // xor eax,eax; L: add eax,ecx; dec ecx; jnz L; ret
    let code = [0x31, 0xc0, 0x01, 0xc8, 0xff, 0xc9, 0x75, 0xfa, 0xc3];
    let Some(f) = unrolled(&code, 3) else {
        return;
    };
    dump(&f);
    assert!(f.loops.is_empty());
    assert!(f.blocks.iter().flat_map(|b| &b.succs).all(|e| !e.back_edge));
    let copies: Vec<&Vec<u32>> = f
        .blocks
        .iter()
        .filter(|b| b.start_va == BASE + 2 && !b.instructions.is_empty())
        .map(|b| &b.iteration)
        .collect();
    assert_eq!(copies, [&vec![0], &vec![1], &vec![2]]);
    assert_eq!(bound_exits(&f), [(BASE + 2, vec![2])]);
    let u = f.unrolling.as_ref().unwrap();
    assert_eq!((u.bound, u.exits, u.loops.len()), (3, 1, 1));
    assert_eq!(u.loops[0].header_va, BASE + 2);
    // Each copy's add reads the previous copy's: three adds, and RAX at the return is
    // one of them per exit iteration.
    let adds = ops(&f)
        .filter(|o| o.op == "add" && o.ty == Ty::Bv(32))
        .count();
    assert_eq!(adds, 3);
    let rax = return_state(&f, "RAX");
    let phi = f
        .blocks
        .iter()
        .flat_map(|b| &b.phis)
        .find(|p| p.id == rax)
        .expect("RAX merges the three exits");
    assert_eq!(phi.incoming.len(), 3);
}

#[test]
fn unroll_bound_one_keeps_a_single_iteration() {
    let code = [0x31, 0xc0, 0x01, 0xc8, 0xff, 0xc9, 0x75, 0xfa, 0xc3];
    let Some(f) = unrolled(&code, 1) else {
        return;
    };
    assert!(f.loops.is_empty());
    assert_eq!(bound_exits(&f), [(BASE + 2, vec![0])]);
}

#[test]
fn unrolled_nested_loops_bound_each_entry() {
    // xor eax,eax; L1: mov r8d,edx; L2: add eax,r8d; dec r8d; jnz L2; dec ecx; jnz L1; ret
    let code = [
        0x31, 0xc0, 0x41, 0x89, 0xd0, 0x44, 0x01, 0xc0, 0x41, 0xff, 0xc8, 0x75, 0xf8, 0xff, 0xc9,
        0x75, 0xf1, 0xc3,
    ];
    let Some(f) = unrolled(&code, 2) else {
        return;
    };
    dump(&f);
    assert!(f.loops.is_empty());
    let mut inner: Vec<&Vec<u32>> = f
        .blocks
        .iter()
        .filter(|b| b.start_va == BASE + 5 && !b.instructions.is_empty())
        .map(|b| &b.iteration)
        .collect();
    inner.sort();
    assert_eq!(inner, [&vec![0, 0], &vec![0, 1], &vec![1, 0], &vec![1, 1]]);
    let mut exits = bound_exits(&f);
    exits.sort();
    assert_eq!(
        exits,
        [
            (BASE + 2, vec![1]),
            (BASE + 5, vec![0, 1]),
            (BASE + 5, vec![1, 1])
        ]
    );
    let u = f.unrolling.as_ref().unwrap();
    let depths: Vec<(u64, u32)> = u.loops.iter().map(|l| (l.header_va, l.depth)).collect();
    assert_eq!(depths, [(BASE + 2, 0), (BASE + 5, 1)]);
}

#[test]
fn unroll_keeps_irreducible_cycles() {
    // test ecx,ecx; jz B; A: inc eax; B: dec edx; jnz A; ret
    let code = [
        0x85, 0xc9, 0x74, 0x02, 0xff, 0xc0, 0xff, 0xca, 0x75, 0xfa, 0xc3,
    ];
    let Some(f) = unrolled(&code, 3) else {
        return;
    };
    let u = f.unrolling.as_ref().unwrap();
    assert!(u.loops.is_empty() && u.exits == 0);
    assert!(bound_exits(&f).is_empty());
    assert!(
        f.blocks
            .iter()
            .flat_map(|b| &b.succs)
            .any(|e| e.irreducible)
    );
}

#[test]
fn loop_to_the_first_instruction_gets_an_entry_block() {
    // L: add rax,rcx; dec rcx; jnz L; ret
    let code = [0x48, 0x01, 0xc8, 0x48, 0xff, 0xc9, 0x75, 0xf8, 0xc3];
    let Some(f) = lift_raw(&code, &[], &[]) else {
        return;
    };
    dump(&f);
    assert!(f.blocks[0].preds.is_empty() && f.blocks[0].instructions.is_empty());
    assert_eq!(f.loops.len(), 1);
    assert_eq!(f.blocks[f.loops[0].header as usize].start_va, BASE);
    // RAX at the return is the loop's sum, not the input.
    let rax = return_state(&f, "RAX");
    assert_ne!(rax, input_id(&f, "RAX"));
    let header = &f.blocks[f.loops[0].header as usize];
    let locs: BTreeSet<&str> = header.phis.iter().map(|p| p.loc.as_str()).collect();
    assert!(locs.contains("RAX") && locs.contains("RCX"), "{locs:?}");

    // rep stosb; ret: the string loop branches back to the instruction itself.
    let Some(f) = lift_raw(&[0xf3, 0xaa, 0xc3], &[], &[]) else {
        return;
    };
    dump(&f);
    assert!(f.blocks[0].preds.is_empty());
    assert!(op_names(&f).contains("store"));
    assert_ne!(return_state(&f, "mem"), input_id(&f, "mem"));
}

#[test]
fn address_size_prefix_zero_extends_the_address() {
    // mov eax, [ebx+0x40]; ret
    let Some(f) = lift_raw(&[0x67, 0x8b, 0x43, 0x40, 0xc3], &[], &[]) else {
        return;
    };
    dump(&f);
    let load = ops(&f).find(|o| o.op == "load").expect("a load");
    let addr = def_of(&f, load.args[1]).expect("a computed address");
    assert_eq!(addr.op, "zext", "{addr:?}");
}

#[test]
fn approximations_name_their_ops() {
    // rsqrtps xmm0, xmm1; ret
    let Some(f) = lift_raw(&[0x0f, 0x52, 0xc1, 0xc3], &[], &[]) else {
        return;
    };
    let approx: Vec<u32> = f
        .unsupported
        .iter()
        .filter(|u| u.kind == "fp_approx")
        .map(|u| u.value.expect("the estimate op"))
        .collect();
    assert_eq!(approx.len(), 4);
    for v in approx {
        assert_eq!(def_of(&f, v).map(|o| o.op), Some("frsqrte"));
    }
}
