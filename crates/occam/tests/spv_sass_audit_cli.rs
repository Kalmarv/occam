//! `occam spv sass-audit` on the occam-spv SM120 fixtures: directory input with `--json`,
//! stdin (`-`), `--only` / `--cost-only` text, and `stats --audit` in help.

use std::io::Write;
use std::process::{Command, Stdio};

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../occam-spv/tests/fixtures/sm120"
);

fn occam(args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_occam"))
        .args(args)
        .output()
        .expect("run occam");
    assert!(
        out.status.success(),
        "occam {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn audits_a_directory_as_json() {
    let v: serde_json::Value =
        serde_json::from_str(&occam(&["spv", "sass-audit", FIXTURES, "--json"])).unwrap();
    assert_eq!(v["schema"], "occam.spv.sass-audit");
    assert_eq!(v["schema_version"], 1);
    let listings = v["listings"].as_array().unwrap();
    // basics.sass, mma.nvdisasm.sass, mma.sass, spill.sass (the .cu sources are skipped).
    assert_eq!(listings.len(), 4);
    let spill = listings
        .iter()
        .find(|l| l["source"].as_str().unwrap().ends_with("spill.sass"))
        .unwrap();
    let f = spill["functions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["name"] == "spill32")
        .unwrap();
    let p9 = f["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["pattern"] == 9)
        .unwrap();
    assert_eq!(p9["metrics"]["ldl_lu"], 38);
}

#[test]
fn reads_stdin_and_filters() {
    let text = std::fs::read(format!("{FIXTURES}/spill.sass")).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_occam"))
        .args(["spv", "sass-audit", "-", "--only", "9,11", "--cost-only"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&text).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let s = String::from_utf8(out.stdout).unwrap();
    assert!(s.starts_with("SASS AUDIT | <stdin> | 2 function(s)"), "{s}");
    assert!(s.contains("[P09 register-spill] cost: register spill: 0x40 B local frame"));
    assert!(s.contains("[P11 vectorized-global] cost:"));
    assert!(!s.contains("[P18"), "{s}");
}

#[test]
fn stats_offers_audit() {
    assert!(occam(&["spv", "stats", "--help"]).contains("--audit"));
}
