//! `occam bin` row limits on this test binary (`xrefs`, `const`, `sql`, `scan`, `field-scan`,
//! `hash`, `impact`, `strings`, `sym --find`): `--limit 0` and `--all` list everything, capped output
//! says `TRUNCATED` on stderr (stdout keeps the rows), `--json` reports
//! `truncated`/`shown`/`total`, and `sql --plain` prints bare rows. Walk caps (`deps`,
//! `split-imports` `--max-functions`, `graph --max-nodes`): a capped walk says `TRUNCATED` on
//! stderr, and 0 walks everything.
#![cfg(windows)]

use std::hint::black_box;
use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;

std::arch::global_asm!(
    ".globl occam_lim_target",
    ".p2align 4",
    "occam_lim_target:",
    "mov eax, 0x5a17c0de",
    "ret",
    ".globl occam_lim_a",
    ".p2align 4",
    "occam_lim_a:",
    "mov eax, 0x5a17c0de",
    "call occam_lim_target",
    "ret",
    ".globl occam_lim_b",
    ".p2align 4",
    "occam_lim_b:",
    "mov ecx, 0x5a17c0de",
    "call occam_lim_target",
    "ret",
    ".globl occam_lim_c",
    ".p2align 4",
    "occam_lim_c:",
    "call occam_lim_target",
    "ret",
    // field-scan: three functions reading `[rcx+0x1238]`.
    ".globl occam_lim_fa",
    ".p2align 4",
    "occam_lim_fa:",
    "mov eax, dword ptr [rcx + 0x1238]",
    "ret",
    ".globl occam_lim_fb",
    ".p2align 4",
    "occam_lim_fb:",
    "mov eax, dword ptr [rcx + 0x1238]",
    "ret",
    ".globl occam_lim_fc",
    ".p2align 4",
    "occam_lim_fc:",
    "mov eax, dword ptr [rcx + 0x1238]",
    "ret",
    // impact: three globals only the cut sets, read elsewhere; a reset clears the second.
    ".globl occam_lim_cut",
    ".p2align 4",
    "occam_lim_cut:",
    "mov dword ptr [rip + OCCAM_LIM_G1], 1",
    "mov dword ptr [rip + OCCAM_LIM_G2], 1",
    "mov dword ptr [rip + OCCAM_LIM_G3], 1",
    "ret",
    ".globl occam_lim_reset",
    ".p2align 4",
    "occam_lim_reset:",
    "mov dword ptr [rip + OCCAM_LIM_G2], 0",
    "ret",
    ".globl occam_lim_use",
    ".p2align 4",
    "occam_lim_use:",
    "mov eax, dword ptr [rip + OCCAM_LIM_G1]",
    "add eax, dword ptr [rip + OCCAM_LIM_G2]",
    "add eax, dword ptr [rip + OCCAM_LIM_G3]",
    "ret",
    // strings: three literals matching `^lim7str[0-9]$`, referenced so they are kept.
    ".globl occam_lim_strs",
    ".p2align 4",
    "occam_lim_strs:",
    "lea rax, [rip + .Llim_s1]",
    "lea rax, [rip + .Llim_s2]",
    "lea rax, [rip + .Llim_s3]",
    "ret",
    // walk caps: a call chain w0 -> w1 -> w2 -> w3.
    ".globl occam_lim_w0",
    ".p2align 4",
    "occam_lim_w0:",
    "call occam_lim_w1",
    "ret",
    ".globl occam_lim_w1",
    ".p2align 4",
    "occam_lim_w1:",
    "call occam_lim_w2",
    "ret",
    ".globl occam_lim_w2",
    ".p2align 4",
    "occam_lim_w2:",
    "call occam_lim_w3",
    "ret",
    ".globl occam_lim_w3",
    ".p2align 4",
    "occam_lim_w3:",
    "ret",
    ".section .rdata,\"dr\"",
    ".Llim_s1:",
    ".asciz \"lim7str1\"",
    ".Llim_s2:",
    ".asciz \"lim7str2\"",
    ".Llim_s3:",
    ".asciz \"lim7str3\"",
    ".text",
);

#[unsafe(no_mangle)]
pub static mut OCCAM_LIM_G1: u32 = 0;
#[unsafe(no_mangle)]
pub static mut OCCAM_LIM_G2: u32 = 0;
#[unsafe(no_mangle)]
pub static mut OCCAM_LIM_G3: u32 = 0;

unsafe extern "C" {
    fn occam_lim_a();
    fn occam_lim_b();
    fn occam_lim_c();
    fn occam_lim_fa();
    fn occam_lim_fb();
    fn occam_lim_fc();
    fn occam_lim_cut();
    fn occam_lim_reset();
    fn occam_lim_use();
    fn occam_lim_strs();
    fn occam_lim_w0();
}

fn db_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("occam-bin-limits")
}

/// Runs `occam bin <cmd> <this exe> <rest...>`: (stdout, stderr).
fn run(cmd: &str, rest: &[&str]) -> (String, String) {
    for f in [
        occam_lim_a,
        occam_lim_b,
        occam_lim_c,
        occam_lim_fa,
        occam_lim_fb,
        occam_lim_fc,
        occam_lim_cut,
        occam_lim_reset,
        occam_lim_use,
        occam_lim_strs,
        occam_lim_w0,
    ] {
        black_box(f as unsafe extern "C" fn());
    }
    let o = Command::new(env!("CARGO_BIN_EXE_occam"))
        .arg("bin")
        .arg(cmd)
        .arg(std::env::current_exe().unwrap())
        .args(rest)
        .output()
        .unwrap();
    let (so, se) = (
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    );
    assert!(o.status.success(), "{cmd} {rest:?}: {se}");
    (so, se)
}

/// Runs `occam bin <cmd> <this exe> <rest...> --db <dir>`, indexing once first.
fn occam(cmd: &str, rest: &[&str]) -> (String, String) {
    static INDEXED: OnceLock<()> = OnceLock::new();
    let db = db_dir();
    let db = db.to_str().unwrap();
    INDEXED.get_or_init(|| {
        let _ = std::fs::remove_dir_all(db);
        run("index", &["--db", db]);
    });
    let mut args = rest.to_vec();
    args.extend(["--db", db]);
    run(cmd, &args)
}

fn json(s: &str) -> serde_json::Value {
    serde_json::from_str(s).unwrap()
}

#[test]
fn xrefs_limits() {
    let (out, err) = occam("xrefs", &["occam_lim_target", "--limit", "2"]);
    assert_eq!(out.lines().count(), 3, "{out}"); // header + 2 rows
    assert!(
        err.contains("TRUNCATED: showing 2 of 3 references (pass --all or --limit 0 for all)"),
        "{err}"
    );
    for all in [&["--all"][..], &["--limit", "0"]] {
        let mut args = vec!["occam_lim_target"];
        args.extend_from_slice(all);
        let (out, err) = occam("xrefs", &args);
        assert_eq!(out.lines().count(), 4, "{out}");
        assert!(!err.contains("TRUNCATED"), "{err}");
    }
    let v = json(&occam("xrefs", &["occam_lim_target", "--limit", "1", "--json"]).0);
    assert_eq!(v["schema_version"], 2);
    assert_eq!(
        (&v["truncated"], &v["shown"], &v["total"]),
        (&true.into(), &1.into(), &3.into())
    );
    let v = json(&occam("xrefs", &["occam_lim_target", "--all", "--json"]).0);
    assert_eq!(
        (&v["truncated"], &v["shown"], &v["total"]),
        (&false.into(), &3.into(), &3.into())
    );
}

#[test]
fn const_limits() {
    let (out, err) = occam("const", &["0x5a17c0de", "--limit", "1"]);
    assert_eq!(out.lines().count(), 2, "{out}");
    assert!(err.contains("TRUNCATED: showing 1 of 3 functions"), "{err}");
    let (out, err) = occam("const", &["0x5a17c0de", "--limit", "0"]);
    assert_eq!(out.lines().count(), 4, "{out}");
    assert!(err.is_empty(), "{err}");
    let v = json(&occam("const", &["0x5a17c0de", "--limit", "2", "--json"]).0);
    assert_eq!(
        (&v["truncated"], &v["shown"], &v["function_count"]),
        (&true.into(), &2.into(), &3.into())
    );
    let v = json(&occam("const", &["0x5a17c0de", "--all", "--json"]).0);
    assert_eq!(v["truncated"], false);
}

#[test]
fn sql_limits_and_plain() {
    let q = "SELECT 1 AS a, 'x' AS b UNION ALL SELECT 2, NULL UNION ALL SELECT 3, 't\tu'";
    let (_, err) = occam("sql", &[q, "--limit", "2"]);
    assert!(
        err.contains("TRUNCATED: showing 2 rows from offset 0"),
        "{err}"
    );
    let (out, err) = occam("sql", &[q, "--plain"]);
    assert_eq!(out, "1\tx\n2\t\n3\tt\\tu\n");
    assert!(err.is_empty(), "{err}");
    let (out, err) = occam("sql", &[q, "--plain", "--limit", "1"]);
    assert_eq!(out, "1\tx\n");
    assert!(err.contains("TRUNCATED"), "{err}");
    let v = json(&occam("sql", &[q, "--limit", "2", "--json"]).0);
    assert_eq!((&v["truncated"], &v["returned"]), (&true.into(), &2.into()));
    let v = json(&occam("sql", &[q, "--all", "--json"]).0);
    assert_eq!(
        (&v["truncated"], &v["returned"], &v["limit"]),
        (&false.into(), &3.into(), &0.into())
    );
}

/// `TRUNCATED` on stderr with the counts, nothing on stdout but the rows.
fn assert_truncated(err: &str, shown: usize, total: usize, what: &str) {
    let want =
        format!("TRUNCATED: showing {shown} of {total} {what} (pass --all or --limit 0 for all)");
    assert!(err.contains(&want), "want {want:?} in {err:?}");
}

/// `--limit 0` and `--all` both list every row, without a notice.
fn all_forms(cmd: &str, rest: &[&str], rows: usize, count: impl Fn(&str) -> usize) {
    for all in [&["--all"][..], &["--limit", "0"]] {
        let mut args = rest.to_vec();
        args.extend_from_slice(all);
        let (out, err) = if cmd == "scan" || cmd == "sym" {
            run(cmd, &args)
        } else {
            occam(cmd, &args)
        };
        assert_eq!(count(&out), rows, "{cmd} {args:?}: {out}");
        assert!(!err.contains("TRUNCATED"), "{cmd} {args:?}: {err}");
    }
}

fn caps(v: &serde_json::Value) -> (bool, u64, u64) {
    (
        v["truncated"].as_bool().unwrap(),
        v["shown"].as_u64().unwrap(),
        v["total"].as_u64().unwrap(),
    )
}

fn rows_with(prefix: &'static str) -> impl Fn(&str) -> usize {
    move |out: &str| {
        out.lines()
            .filter(|l| l.trim_start().starts_with(prefix))
            .count()
    }
}

#[test]
fn scan_limits() {
    // `mov r32, 0x5a17c0de` three times in this file's code.
    let pat = &["DE C0 17 5A", "--section", ".text"][..];
    let with = |extra: &[&'static str]| [pat, extra].concat();
    let (out, err) = run("scan", &with(&["--limit", "1"]));
    assert!(out.contains("hits=3"), "{out}");
    assert_eq!(rows_with("rva=")(&out), 1, "{out}");
    assert_truncated(&err, 1, 3, "hits");
    all_forms("scan", pat, 3, rows_with("rva="));
    let v = json(&run("scan", &with(&["--limit", "2", "--json"])).0);
    assert_eq!(caps(&v), (true, 2, 3));
    assert_eq!(v["hits"].as_array().unwrap().len(), 2);
    let v = json(&run("scan", &with(&["--limit", "0", "--json"])).0);
    assert_eq!(caps(&v), (false, 3, 3));
}

#[test]
fn field_scan_limits() {
    let args = &[
        "--disp",
        "0x1238",
        "--in",
        "occam_lim_fa,occam_lim_fb,occam_lim_fc",
    ][..];
    let with = |extra: &[&'static str]| [args, extra].concat();
    let (out, err) = occam("field-scan", &with(&["--limit", "2"]));
    assert_eq!(rows_with("occam_lim_f")(&out), 2, "{out}");
    assert_truncated(&err, 2, 3, "matching functions");
    all_forms("field-scan", args, 3, rows_with("occam_lim_f"));
    let v = json(&occam("field-scan", &with(&["--limit", "1", "--json"])).0);
    assert_eq!(caps(&v), (true, 1, 3));
    let v = json(&occam("field-scan", &with(&["--limit", "0", "--json"])).0);
    assert_eq!(caps(&v), (false, 3, 3));
    assert_eq!(v["matches"].as_array().unwrap().len(), 3);
    // Every access is a load: all are reads, none writes.
    let v = json(&occam("field-scan", &with(&["--reads", "--json"])).0);
    assert_eq!(
        (v["access"].as_str(), v["total"].as_u64()),
        (Some("reads"), Some(3))
    );
    let (out, _) = occam("field-scan", &with(&["--writes"]));
    assert!(
        out.starts_with("FIELD-SCAN [reg+0x1238] writes | 0 match(es)"),
        "{out}"
    );
}

#[test]
fn hash_limits() {
    let names = ["lim7str1", "lim7str2", "lim7str3"];
    let rows = rows_with("lim7str");
    let (out, err) = occam("hash", &[&names[..], &["--limit", "2"]].concat());
    assert!(
        out.starts_with("HASH joaat | 0 of 3 name(s) found"),
        "{out}"
    );
    assert_eq!(rows(&out), 2, "{out}");
    assert_truncated(&err, 2, 3, "names");
    all_forms("hash", &names, 3, &rows);
    let v = json(&occam("hash", &[&names[..], &["--limit", "1", "--json"]].concat()).0);
    assert_eq!(
        (v["schema"].as_str(), v["schema_version"].as_u64()),
        (Some("occam.bin.hash"), Some(1))
    );
    assert_eq!(caps(&v), (true, 1, 3));
    assert_eq!(v["names"][0]["hashes"][0]["algo"].as_str(), Some("joaat"));
    // Found only: none of them.
    let v = json(&occam("hash", &[&names[..], &["--found", "--json"]].concat()).0);
    assert_eq!(caps(&v), (false, 0, 0));
}

#[test]
fn impact_limits() {
    let globals = rows_with("0x");
    let (out, err) = occam("impact", &["occam_lim_cut", "--exact", "--limit", "1"]);
    assert!(out.contains("3 global(s) left unset"), "{out}");
    assert_eq!(globals(&out), 1, "{out}");
    assert_truncated(&err, 1, 3, "globals");
    all_forms("impact", &["occam_lim_cut", "--exact"], 3, &globals);
    let v = json(
        &occam(
            "impact",
            &["occam_lim_cut", "--exact", "--limit", "2", "--json"],
        )
        .0,
    );
    assert_eq!(v["schema_version"], 3);
    assert_eq!(caps(&v), (true, 2, 3));
    assert_eq!(v["cut_truncated"], false);
    for all in [&["--all"][..], &["--limit", "0"]] {
        let args = [&["occam_lim_cut", "--exact", "--json"][..], all].concat();
        let v = json(&occam("impact", &args).0);
        assert_eq!(caps(&v), (false, 3, 3));
        let globals = v["globals"].as_array().unwrap();
        let cleared = globals.iter().filter(|g| g["non_zero_exclusive"] == true);
        assert_eq!((globals.len(), cleared.count()), (3, 1), "{v}");
    }
}

#[test]
fn strings_limits() {
    let re = &["^lim7str[0-9]$", "--regex"][..];
    let with = |extra: &[&'static str]| [re, extra].concat();
    let rows = rows_with("0x");
    let (out, err) = occam("strings", &with(&["--limit", "1"]));
    assert!(out.starts_with("STRINGS 3 match"), "{out}");
    assert_eq!(rows(&out), 1, "{out}");
    assert_truncated(&err, 1, 3, "strings");
    let (out, err) = occam("strings", &with(&["--limit", "1", "--offset", "1"]));
    assert_eq!(rows(&out), 1, "{out}");
    assert_truncated(&err, 1, 2, "strings past --offset 1");
    all_forms("strings", re, 3, &rows);
    let v = json(&occam("strings", &with(&["--limit", "2", "--json"])).0);
    assert_eq!(caps(&v), (true, 2, 3));
    let v = json(&occam("strings", &with(&["--all", "--json"])).0);
    assert_eq!(caps(&v), (false, 3, 3));
}

#[test]
fn sym_find_limits() {
    let rows = rows_with("0x");
    let (out, err) = run("sym", &["--find", "occam_lim_f", "--limit", "1"]);
    assert_eq!(rows(&out), 1, "{out}");
    assert_truncated(&err, 1, 3, "symbols");
    all_forms("sym", &["--find", "occam_lim_f"], 3, &rows);
    let v = json(&run("sym", &["--find", "occam_lim_f", "--limit", "2", "--json"]).0);
    assert_eq!(caps(&v), (true, 2, 3));
}

/// `TRUNCATED: <what> reached <flag> <cap>` on stderr.
fn assert_walk_capped(err: &str, what: &str, flag: &str, cap: usize) {
    let want =
        format!("TRUNCATED: {what} reached {flag} {cap} (pass {flag} N or {flag} 0 for unlimited)");
    assert!(err.contains(&want), "want {want:?} in {err:?}");
}

#[test]
fn deps_walk_cap() {
    let (out, err) = occam("deps", &["occam_lim_w0", "--max-functions", "2"]);
    assert!(out.contains("(walk stopped at --max-functions)"), "{out}");
    assert_walk_capped(&err, "closure", "--max-functions", 2);
    let (out, err) = occam("deps", &["occam_lim_w0", "--max-functions", "0"]);
    assert!(out.contains("| 4 function(s)"), "{out}");
    assert!(!err.contains("TRUNCATED"), "{err}");
    // The default 4096 does not bind here.
    let (_, err) = occam("deps", &["occam_lim_w0"]);
    assert!(!err.contains("TRUNCATED"), "{err}");
    let (out, err) = occam("deps", &["occam_lim_w0", "--max-functions", "2", "--json"]);
    assert_eq!(json(&out)["closure_truncated"], true);
    assert!(err.is_empty(), "{err}");
    let v = json(&occam("deps", &["occam_lim_w0", "--max-functions", "0", "--json"]).0);
    assert_eq!(v["closure_truncated"], false);
    assert_eq!(v["functions"].as_array().unwrap().len(), 4);
    let (_, err) = occam(
        "deps",
        &["occam_lim_w0", "occam_lim_w2", "--max-functions", "2"],
    );
    assert_walk_capped(&err, "closure of 1 of 2 root(s)", "--max-functions", 2);
}

#[test]
fn split_imports_walk_cap() {
    let args = |cap: &'static str| ["occam_lim_w0", "--by", "kernel32", "--max-functions", cap];
    let (_, err) = occam("split-imports", &args("2"));
    assert_walk_capped(&err, "closure", "--max-functions", 2);
    let (_, err) = occam("split-imports", &args("0"));
    assert!(!err.contains("TRUNCATED"), "{err}");
    let mut a = args("0").to_vec();
    a.push("--json");
    let v = json(&occam("split-imports", &a).0);
    assert_eq!(
        (&v["closure_truncated"], &v["functions"]),
        (&false.into(), &4.into())
    );
}

#[test]
fn graph_walk_cap() {
    let (_, err) = occam(
        "graph",
        &["occam_lim_w0", "--depth", "8", "--max-nodes", "2"],
    );
    assert_walk_capped(&err, "graph", "--max-nodes", 2);
    let (out, err) = occam(
        "graph",
        &["occam_lim_w0", "--depth", "8", "--max-nodes", "0"],
    );
    assert!(out.contains("nodes=4"), "{out}");
    assert!(!err.contains("TRUNCATED"), "{err}");
}
