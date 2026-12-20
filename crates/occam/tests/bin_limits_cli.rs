//! `bin xrefs`, `bin const` and `bin sql` row limits on this test binary: `--limit 0` and
//! `--all` list everything, capped output says `TRUNCATED` on stderr (stdout keeps the rows),
//! `--json` reports `truncated`/`shown`/`total`, and `sql --plain` prints bare rows.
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
);

unsafe extern "C" {
    fn occam_lim_a();
    fn occam_lim_b();
    fn occam_lim_c();
}

fn db_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("occam-bin-limits")
}

/// Runs `occam bin <args...> <this exe> --db <dir>`: (stdout, stderr), indexing once first.
fn occam(cmd: &str, rest: &[&str]) -> (String, String) {
    black_box(occam_lim_a as unsafe extern "C" fn());
    black_box(occam_lim_b as unsafe extern "C" fn());
    black_box(occam_lim_c as unsafe extern "C" fn());
    static INDEXED: OnceLock<()> = OnceLock::new();
    let exe = std::env::current_exe().unwrap();
    let go = |cmd: &str, rest: &[&str]| {
        let o = Command::new(env!("CARGO_BIN_EXE_occam"))
            .arg("bin")
            .arg(cmd)
            .arg(&exe)
            .args(rest)
            .arg("--db")
            .arg(db_dir())
            .output()
            .unwrap();
        let (so, se) = (
            String::from_utf8_lossy(&o.stdout).into_owned(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        );
        assert!(o.status.success(), "{cmd} {rest:?}: {se}");
        (so, se)
    };
    INDEXED.get_or_init(|| {
        let _ = std::fs::remove_dir_all(db_dir());
        go("index", &[]);
    });
    go(cmd, rest)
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
