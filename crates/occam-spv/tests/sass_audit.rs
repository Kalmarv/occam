//! SM120 SASS pattern audit on real SM120a listings.
//!
//! `tests/fixtures/sm120/*.sass` come from the `.cu` files beside them, built with CUDA 12.8
//! (`nvcc -cubin -arch=sm_120a`, `spill.cu` with `-maxrregcount=32`) and dumped with
//! `cuobjdump -sass` (encodings + scheduling annotations) and, for `mma`, `nvdisasm`
//! without `-hex` (labels + annotations only). Runs of blanks are squeezed to one space.

use occam_spv::sass::{
    AuditOptions, Finding, FunctionAudit, PATTERNS, SassAudit, Signal, audit_json, audit_text,
    format_audit_text, parse_sass,
};
use std::collections::BTreeSet;

fn fixture(name: &str) -> String {
    let p = format!("{}/tests/fixtures/sm120/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {p}: {e}"))
}

fn audit(name: &str) -> SassAudit {
    audit_text(&fixture(name), name, &AuditOptions::default())
}

fn func<'a>(a: &'a SassAudit, name: &str) -> &'a FunctionAudit {
    a.functions
        .iter()
        .find(|f| f.name == name)
        .unwrap_or_else(|| panic!("no function {name}"))
}

fn find<'a>(a: &'a SassAudit, fname: &str, id: u8) -> &'a Finding {
    func(a, fname)
        .findings
        .iter()
        .find(|f| f.pattern == id)
        .unwrap_or_else(|| panic!("{fname}: no PATTERN-{id:02}"))
}

fn has(a: &SassAudit, fname: &str, id: u8) -> bool {
    func(a, fname).findings.iter().any(|f| f.pattern == id)
}

fn m(f: &Finding, k: &str) -> u64 {
    *f.metrics
        .get(k)
        .unwrap_or_else(|| panic!("P{} has no metric {k}: {:?}", f.pattern, f.metrics))
}

#[test]
fn every_pattern_is_detected_on_the_fixtures() {
    let mut seen = BTreeSet::new();
    for n in ["basics.sass", "spill.sass", "mma.sass"] {
        let a = audit(n);
        assert!(a.warnings.is_empty(), "{n}: {:?}", a.warnings);
        for f in a
            .functions
            .iter()
            .flat_map(|f| &f.findings)
            .chain(&a.listing_findings)
        {
            seen.insert(f.pattern);
        }
    }
    assert_eq!(seen, (1..=29).collect::<BTreeSet<u8>>());
    assert_eq!(PATTERNS.len(), 29);
}

#[test]
fn parses_functions_arch_and_control() {
    let l = parse_sass(&fixture("basics.sass"));
    assert_eq!(l.functions.len(), 12);
    for f in &l.functions {
        assert_eq!(f.arch.as_deref(), Some("sm_120a"), "{}", f.name);
        assert!(f.instructions.iter().all(|i| i.control.is_some()));
    }
    let fma3 = l.functions.iter().find(|f| f.name == "fma3").unwrap();
    assert_eq!(fma3.instructions.len(), 24 + 8);
    let ffma = fma3.instructions.iter().find(|i| i.is("FFMA")).unwrap();
    assert_eq!(ffma.operands, ["R11", "R2", "R5", "R7"]);
    // FFMA waits on SB4, where the three LDG.E producers wrote.
    assert_eq!(ffma.control.unwrap().wait_mask, 1 << 4);
}

#[test]
fn spill_and_local_array() {
    let a = audit("spill.sass");
    let s = find(&a, "spill32", 9);
    assert_eq!(s.signal, Signal::Cost);
    assert!(s.summary.starts_with("register spill:"), "{}", s.summary);
    assert_eq!(m(s, "frame_bytes"), 0x40);
    assert_eq!((m(s, "stl"), m(s, "ldl"), m(s, "ldl_lu")), (39, 45, 38));
    assert_eq!(m(s, "indexed_local"), 0);

    let l = find(&a, "local_array", 9);
    assert!(
        l.summary.starts_with("runtime-indexed local array:"),
        "{}",
        l.summary
    );
    assert_eq!(m(l, "frame_bytes"), 0x100);
    assert_eq!(m(l, "vector_local"), 1); // STL.128 initialisation
    assert_eq!(m(l, "indexed_local"), 2);
    assert!(
        l.evidence[0]
            .text
            .starts_with("IADD3 R1, PT, PT, R1, -0x100")
    );

    // Payne-Hanek sinf reduction in the noinline helper: indexed local array, no spill.
    let b = audit("basics.sass");
    let d = find(&b, "divergent_call", 9);
    assert!(
        d.summary.starts_with("runtime-indexed local array:"),
        "{}",
        d.summary
    );
    assert!(!has(&b, "fma3", 9));
}

#[test]
fn scoreboard_grouping() {
    let a = audit("basics.sass");
    let f = find(&a, "fma3", 18);
    // Three LDG.E on one scoreboard retired by the FFMA consumer.
    assert_eq!(m(f, "max_group"), 3);
    assert_eq!(m(f, "producer.LDG"), 3);
    assert!(f.summary.contains("3 x LDG -> FFMA"), "{}", f.summary);
    // Evidence: the three producers, then the consumer (cut at the default 3 lines).
    assert_eq!(f.evidence_total, 4);
    assert!(f.evidence.iter().all(|e| e.text.starts_with("LDG.E ")));
    let s = audit("spill.sass");
    assert_eq!(m(find(&s, "spill32", 18), "producer.LDL"), 45);
}

#[test]
fn slowpath_mufu_and_calls() {
    let a = audit("basics.sass");
    let f = find(&a, "math_slow", 12);
    assert_eq!(f.signal, Signal::Cost);
    for (k, v) in [
        ("mufu.RCP", 3),
        ("mufu.RSQ", 3),
        ("mufu.EX2", 1),
        ("mufu.LG2", 1),
        ("subnormal_guards", 2),
        ("int_div_skeletons", 2),
        ("local_slowpath_calls", 2),
        ("fp64", 5),
    ] {
        assert_eq!(m(f, k), v, "{k}");
    }
    let c = find(&a, "math_slow", 26);
    assert_eq!((m(c, "calls"), m(c, "rets")), (2, 2));
    assert_eq!(m(c, "return_address_setups"), 2);
    assert_eq!(m(c, "divergent_calls"), 2);
}

#[test]
fn uniform_transfers_and_constants() {
    let a = audit("basics.sass");
    let u = find(&a, "warp_reduce", 19);
    assert_eq!(m(u, "ur_to_r"), 1); // MOV R15, UR6 after REDUX
    assert_eq!(m(u, "r2ur"), 0);
    let s = find(&a, "smem_stage", 19);
    assert_eq!(m(s, "op.ULEA"), 2);

    let c = find(&a, "fixed_loop", 24);
    assert_eq!(m(c, "hfma2_packed"), 1); // HFMA2 R9, -RZ, RZ, 1.875, 0.0093 = 1.001f
    assert_eq!(m(c, "inline_immediate_ops"), 8); // FFMA .., 0.5 addend slot
    assert!(c.evidence[0].text.contains("1.875, 0.00931549072265625"));
    // Return-address MOVs feed RET, not arithmetic.
    let d = find(&a, "math_slow", 24);
    assert!(d.evidence.iter().all(|e| !e.text.starts_with("MOV R8,")));
}

#[test]
fn control_flow_patterns() {
    let a = audit("basics.sass");
    let d = find(&a, "divergent_call", 8);
    assert_eq!(d.signal, Signal::Cost);
    assert_eq!(m(d, "bssy"), 2);
    let l = find(&a, "dyn_loop", 14);
    assert_eq!(m(l, "back_edges"), 1);
    assert_eq!(m(l, "terminal_self_branches"), 1);
    assert!(
        !has(&a, "fixed_loop", 14),
        "fully unrolled loop has no back-edge"
    );
    let e = find(&a, "fma3", 16);
    assert_eq!(m(e, "compare_guarded_exits"), 1);
    let t = find(&a, "atomics_trap", 29);
    assert_eq!((m(t, "traps"), m(t, "branch_guarded")), (1, 1));
    let r = find(&a, "atomics_trap", 28);
    assert_eq!(m(r, "op.REDG.E.ADD.F32.FTZ.RN.STRONG.GPU"), 1);
}

#[test]
fn collectives_and_memory() {
    let a = audit("basics.sass");
    let w = find(&a, "warp_reduce", 1);
    assert_eq!((m(w, "butterfly_stages"), m(w, "butterfly_masks")), (5, 5));
    assert_eq!(m(w, "redux"), 1);
    let p = find(&a, "warp_reduce", 25);
    for k in [
        "op.SHFL.IDX",
        "op.SHFL.UP",
        "op.SHFL.DOWN",
        "op.VOTE.ANY",
        "op.MATCH.ANY",
    ] {
        assert_eq!(m(p, k), 1, "{k}");
    }
    let s = find(&a, "smem_stage", 17);
    assert_eq!(m(s, "staging_sequences"), 1);
    assert_eq!(m(s, "cga_shared_base"), 1);
    let v = find(&a, "vec4", 11);
    assert_eq!((m(v, "ldg.w128"), m(v, "stg.w128")), (1, 1));
    assert_eq!(v.signal, Signal::Structure);
    let s = audit("spill.sass");
    let q = find(&s, "spill32", 11);
    assert_eq!(q.signal, Signal::Cost);
    assert_eq!(m(q, "vectorizable_quads"), 7);
    let r = find(&a, "fma3", 20);
    assert_eq!(m(r, "stride.0x4"), 4);
    assert_eq!(m(r, "stack_pointer_loads"), 1);
    let c = find(&a, "dyn_loop", 27);
    assert_eq!(m(c, "ldg_constant"), 1);
    let f = find(&a, "fma3", 22);
    assert_eq!(m(f, "ffma"), 1);
    let g = find(&a, "fma3", 23);
    assert_eq!(m(g, "highest_written"), 11);
}

#[test]
fn tensor_core_patterns() {
    let a = audit("mma.sass");
    let h = find(&a, "hmma_chain", 2);
    assert_eq!((m(h, "instructions"), m(h, "longest_chain")), (4, 4));
    assert_eq!(m(h, "in_place"), 3);
    let q = find(&a, "qmma_chain", 3);
    assert_eq!((m(q, "chains"), m(q, "longest_chain")), (1, 3));
    let o = find(&a, "omma_sparse", 4);
    assert_eq!(m(o, "op.OMMA.SF.16864.F32.E2M1.E2M1.UE4M3.4X"), 1);
    let sp = find(&a, "omma_sparse", 10);
    assert_eq!(m(sp, "op.QMMA.SP.16864.F32.E4M3.E4M3"), 1);
    assert_eq!(m(sp, "metadata_from.global_load"), 1);
    let n = find(&a, "omma_sparse", 21);
    assert_eq!((m(n, "block_scaled"), m(n, "scale_from_loads")), (1, 2));
    assert_eq!(m(find(&a, "qmma_chain", 21), "narrow_mma"), 1);

    let f = "async_ldsm_hmma_stsm";
    let l = find(&a, f, 5);
    assert_eq!(m(l, "fed_to_mma"), 2);
    let p = find(&a, f, 6);
    assert_eq!(
        (m(p, "commit_groups"), m(p, "wait_le_1"), m(p, "wait_le_0")),
        (2, 1, 1)
    );
    let s = find(&a, f, 7);
    assert_eq!(
        (m(s, "barrier_storeback"), m(s, "lds_without_barrier")),
        (1, 0)
    );
    let seg = find(&a, f, 13);
    assert!(
        seg.summary.starts_with("g2s_copy[") && seg.summary.contains("-> shared_matrix_load["),
        "{}",
        seg.summary
    );
    assert_eq!(m(seg, "segment.tensor_compute"), 1);
}

#[test]
fn template_instantiations_are_separated() {
    let a = audit("basics.sass");
    let f = &a.listing_findings[0];
    assert_eq!(f.pattern, 15);
    assert_eq!(m(f, "template_groups"), 1);
    assert!(
        f.summary
            .contains("template tmpl has 2 instantiations (40 / 32 instructions)"),
        "{}",
        f.summary
    );
}

/// One line per finding: function, pattern, metrics, and evidence offsets.
fn signature(a: &SassAudit) -> Vec<String> {
    a.functions
        .iter()
        .flat_map(|fa| {
            fa.findings.iter().map(|f| {
                let offs: Vec<u32> = f.evidence.iter().map(|e| e.offset).collect();
                format!("{} P{} {:?} {offs:?}", fa.name, f.pattern, f.metrics)
            })
        })
        .collect()
}

#[test]
fn nvdisasm_labels_match_cuobjdump_offsets() {
    let c = audit("mma.sass");
    let n = audit("mma.nvdisasm.sass");
    assert_eq!(signature(&c), signature(&n));
    assert!(n.functions.iter().all(|f| f.control));
}

#[test]
fn encoded_control_matches_annotations() {
    // CUDA 13.x cuobjdump prints encodings without `&req=`/`?trans` annotations.
    let text = fixture("basics.sass");
    let stripped: String = text
        .lines()
        .map(|l| {
            l.split(' ')
                .filter(|t| !t.starts_with('&') && !t.starts_with('?'))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert_ne!(stripped, text);
    let opts = AuditOptions::default();
    assert_eq!(
        signature(&audit_text(&text, "a", &opts)),
        signature(&audit_text(&stripped, "b", &opts))
    );
}

#[test]
fn sass_king_cuda13_variants() {
    // Forms quoted in the SASS King pattern pages (CUDA 13.2), not emitted by CUDA 12.8.
    let text = "\
\tcode for sm_120a
\t\tFunction : k
        /*0000*/ LDC R1, c[0x0][0x37c] ;
        /*0010*/ IADD R1, R1, -0x128 ;
        /*0020*/ R2UR UR7, R1 ;
        /*0030*/ LDL R24, [R37+UR7] ;
        /*0040*/ LDG.E.ENL2.256 R8, R12, desc[UR4][R2.64] ;
        /*0050*/ MOV R7, 0x80 ;
        /*0060*/ CALL.REL.NOINC __cuda_sm20_rem_u16 ;
        /*0070*/ QMMA.SF.SP.16864.F32.E3M2.E2M1.E8 R12, R4, R8, RZ, R20, R19, URZ, 0x0 ;
        /*0080*/ EXIT ;
";
    let a = audit_text(text, "k", &AuditOptions::default());
    assert!(
        a.warnings
            .iter()
            .any(|w| w.contains("no scheduling control"))
    );
    let f = &a.functions[0];
    assert_eq!(f.arch.as_deref(), Some("sm_120a"));
    let get = |id: u8| f.findings.iter().find(|x| x.pattern == id).unwrap();
    let s = get(9);
    assert_eq!(m(s, "frame_bytes"), 0x128);
    assert_eq!((m(s, "indexed_local"), m(s, "r2ur_stack_pointer")), (1, 1));
    assert_eq!(m(get(11), "ldg.w256"), 1);
    assert_eq!(m(get(12), "helper_calls"), 1);
    assert_eq!(m(get(26), "named_calls"), 1);
    assert_eq!(m(get(19), "r2ur"), 1);
    assert_eq!(get(19).signal, Signal::Cost);
    assert_eq!(m(get(10), "op.QMMA.SF.SP.16864.F32.E3M2.E2M1.E8"), 1);
    assert_eq!(m(get(21), "block_scaled"), 1);
    assert!(!f.findings.iter().any(|x| x.pattern == 18));
}

#[test]
fn options_json_and_text() {
    let text = fixture("spill.sass");
    let only = AuditOptions {
        only: vec![9],
        evidence: 1,
        ..AuditOptions::default()
    };
    let a = audit_text(&text, "spill.sass", &only);
    assert!(a.listing_findings.is_empty());
    for f in &a.functions {
        assert!(f.findings.iter().all(|x| x.pattern == 9));
        assert!(f.findings.iter().all(|x| x.evidence.len() <= 1));
    }
    let cost = AuditOptions {
        cost_only: true,
        ..AuditOptions::default()
    };
    let c = audit_text(&fixture("basics.sass"), "basics", &cost);
    assert!(c.finding_count() > 0);
    assert!(
        c.functions
            .iter()
            .flat_map(|f| &f.findings)
            .all(|f| f.signal == Signal::Cost)
    );

    let j = audit_json(std::slice::from_ref(&a));
    assert_eq!(j["schema"], "occam.spv.sass-audit");
    assert_eq!(j["schema_version"], 1);
    assert_eq!(j["patterns"].as_array().unwrap().len(), 29);
    assert_eq!(j["patterns"][8]["slug"], "register-spill");
    let f0 = &j["listings"][0]["functions"][0];
    assert_eq!(f0["findings"][0]["pattern"], 9);
    assert_eq!(f0["findings"][0]["signal"], "cost");

    let t = format_audit_text(&a);
    assert!(
        t.starts_with("SASS AUDIT | spill.sass | 2 function(s)"),
        "{t}"
    );
    assert!(
        t.contains("[P09 register-spill] cost: register spill: 0x40 B local frame"),
        "{t}"
    );
}

#[test]
fn warns_on_other_arch_and_empty_input() {
    let a = audit_text(
        "\tcode for sm_89\n\t\tFunction : k\n /*0000*/ EXIT ;\n",
        "x",
        &AuditOptions::default(),
    );
    assert!(
        a.warnings.iter().any(|w| w.contains("sm_89")),
        "{:?}",
        a.warnings
    );
    let e = audit_text("not sass", "y", &AuditOptions::default());
    assert!(e.functions.is_empty());
    assert!(e.warnings[0].starts_with("no SASS instructions"));
}
