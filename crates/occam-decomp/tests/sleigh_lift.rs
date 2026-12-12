//! Cross-checks the pure-Rust SLEIGH runtime against iced-x86 on a real PE.

use std::path::PathBuf;
use std::time::Instant;

use occam_decomp::sla::Sla;
use occam_decomp::sleigh::Lifter;

fn x86_64_sla() -> Option<PathBuf> {
    occam_decomp::ghidra::GhidraInstall::discover(None)
        .ok()
        .map(|g| g.languages_dir("x86").join("x86-64.sla"))
}

#[test]
fn sleigh_lengths_match_iced_on_self() {
    let Some(sla_path) = x86_64_sla() else {
        eprintln!("skipping: no Ghidra install found");
        return;
    };
    let t0 = Instant::now();
    let sla = Sla::load(&sla_path).unwrap();
    let load_ms = t0.elapsed().as_millis();
    let lifter = Lifter::new(
        sla,
        &[
            ("addrsize".into(), 2),
            ("opsize".into(), 1),
            ("rexprefix".into(), 0),
            ("longMode".into(), 1),
        ],
    );
    let exe = std::env::current_exe().unwrap();
    let pe = occam_bin::PeBinary::load(&exe).unwrap();
    let (mut total, mut mismatch, mut errors, mut ops) = (0usize, 0usize, 0usize, 0usize);
    let mut first_bad = Vec::new();
    let t1 = Instant::now();
    for f in pe.pdata.iter().take(4000) {
        let Some(bytes) = pe.slice_at_rva(f.begin_rva, (f.end_rva - f.begin_rva) as usize) else {
            continue;
        };
        let va = pe.image_base + f.begin_rva as u64;
        let mut dec = iced_x86::Decoder::with_ip(64, bytes, va, iced_x86::DecoderOptions::NONE);
        while dec.can_decode() {
            let pos = dec.position();
            let ins = dec.decode();
            if ins.is_invalid() {
                break;
            }
            total += 1;
            match lifter.lift(ins.ip(), &bytes[pos..]) {
                Ok(l) => {
                    ops += l.ops.len();
                    if l.length as usize != ins.len() {
                        mismatch += 1;
                        if first_bad.len() < 10 {
                            first_bad.push(format!(
                                "{:x} {} iced={} sleigh={}",
                                ins.ip(),
                                ins,
                                ins.len(),
                                l.length
                            ));
                        }
                    }
                }
                Err(e) => {
                    errors += 1;
                    if first_bad.len() < 10 {
                        first_bad.push(format!("{:x} {} err={e:#}", ins.ip(), ins));
                    }
                }
            }
        }
    }
    eprintln!(
        "sla load {load_ms} ms; lifted {total} insns ({ops} ops) in {} ms; mismatches={mismatch} errors={errors}",
        t1.elapsed().as_millis()
    );
    for b in &first_bad {
        eprintln!("  {b}");
    }
    assert!(total > 1000);
    assert_eq!(mismatch, 0);
    assert!(
        errors * 1000 <= total,
        "too many lift errors: {errors}/{total}"
    );
}
