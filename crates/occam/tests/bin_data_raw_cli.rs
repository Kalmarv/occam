//! `occam bin data` on files that are not PE images: synthetic fixtures read as plain bytes
//! (sequential and strided records, strings, magic scans with `--limit`/`--all`, `--plain`,
//! `--json`), and `--layout raw` refused by commands that need a PE.

use std::path::PathBuf;
use std::process::Command;

/// Writes `bytes` to a fresh fixture file named `name`.
fn fixture(name: &str, bytes: &[u8]) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("occam-bin-data-raw");
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(name);
    std::fs::write(&p, bytes).unwrap();
    p
}

/// Runs `occam bin data <file> <args...>`: (success, stdout, stderr).
fn data(file: &PathBuf, args: &[&str]) -> (bool, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_occam"))
        .args(["bin", "data"])
        .arg(file)
        .args(args)
        .output()
        .unwrap();
    (
        o.status.success(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

/// A table-of-contents style file: a header `{magic "TOC1", u32 count, u32 strtab}`, then
/// `count` 8-byte entries `{u32 name_off, u16 kind, u16 flags}`, then a string table.
fn toc() -> Vec<u8> {
    let names = ["shader/a", "tex/b", "c"];
    let mut strtab = Vec::new();
    let mut offs = Vec::new();
    for n in names {
        offs.push(strtab.len() as u32);
        strtab.extend(n.as_bytes());
        strtab.push(0);
    }
    let strtab_at = 12 + 8 * names.len() as u32;
    let mut d = b"TOC1".to_vec();
    d.extend((names.len() as u32).to_le_bytes());
    d.extend(strtab_at.to_le_bytes());
    for (i, o) in offs.iter().enumerate() {
        d.extend(o.to_le_bytes());
        d.extend((i as u16 + 1).to_le_bytes());
        d.extend(0x8001u16.to_le_bytes());
    }
    d.extend(strtab);
    d
}

#[test]
fn raw_tables_read_by_file_offset() {
    let f = fixture("toc.bin", &toc());
    let (ok, out, err) = data(
        &f,
        &["0", "--schema", "magic:cstr[4],count:u32,strtab:u32:hex"],
    );
    assert!(ok, "{err}");
    assert!(out.contains("(raw)"), "{out}");
    assert!(
        out.contains(r#"magic="TOC1", count=3, strtab=0x24"#),
        "{out}"
    );
    // The entries, names through the string table, as bare rows.
    let (ok, out, err) = data(
        &f,
        &[
            "12",
            "--schema",
            "name:off_cstr,kind:u16,hi:u16:15,top:u16:1",
            "--count",
            "3",
            "--str-base",
            "0x24",
            "--plain",
        ],
    );
    assert!(ok, "{err}");
    assert_eq!(
        out.lines().collect::<Vec<_>>(),
        [
            "0xc\tshader/a\t1\t1\t1",
            "0x14\ttex/b\t2\t1\t1",
            "0x1c\tc\t3\t1\t1"
        ]
    );
    // Strided: every other entry's kind; the read stops at the end of the file.
    let (ok, out, err) = data(
        &f,
        &[
            "0x10", "--schema", "kind:u16", "--stride", "16", "--count", "9", "--json",
        ],
    );
    assert!(ok, "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["layout"], "raw");
    let recs = v["records"].as_array().unwrap();
    assert_eq!(recs[0]["offset"], 0x10);
    assert_eq!(recs[1]["fields"][0]["value"], 3);
    assert!(
        v["stopped"].as_str().unwrap().contains("past the end"),
        "{v}"
    );
    // Past the end, and a user struct, are refused.
    let (ok, _, err) = data(&f, &["0x1000", "--schema", "x:u8"]);
    assert!(!ok && err.contains("past the end"), "{err}");
    let (ok, _, err) = data(&f, &["0", "--schema", "@Thing"]);
    assert!(!ok && err.contains("inline schema"), "{err}");
}

#[test]
fn magic_scans_with_limits() {
    // Variable records `{u8 kind, "REC!", lenstr8 name}` between junk bytes.
    let mut d = vec![0xff; 3];
    for (k, name) in [(1u8, "one"), (2, "two two"), (3, ""), (4, "four")] {
        d.push(k);
        d.extend(b"REC!");
        d.push(name.len() as u8);
        d.extend(name.as_bytes());
        d.extend([0xff, 0xfe]);
    }
    let f = fixture("magic.bin", &d);
    let schema = "kind:u8,skip[4],name:lenstr8";
    let (ok, out, err) = data(
        &f,
        &[
            "--scan-magic",
            "52 45 43 21",
            "--offset-delta",
            "-1",
            "--schema",
            schema,
        ],
    );
    assert!(ok, "{err}");
    assert!(out.contains("matches=4"), "{out}");
    assert!(out.contains(r#"kind=2, name="two two""#), "{out}");
    assert!(out.contains(r#"kind=3, name="""#), "{out}");
    assert!(err.is_empty(), "{err}");
    // Capped: the rest counted, TRUNCATED on stderr.
    let (ok, out, err) = data(
        &f,
        &[
            "--scan-magic",
            "52454321",
            "--offset-delta",
            "-1",
            "--schema",
            schema,
            "--limit",
            "2",
            "--plain",
        ],
    );
    assert!(ok, "{err}");
    assert_eq!(out.lines().count(), 2, "{out}");
    assert!(err.contains("TRUNCATED: showing 2 of 4 records"), "{err}");
    let (ok, out, err) = data(
        &f,
        &[
            "--scan-magic",
            "52454321",
            "--offset-delta=-1",
            "--schema",
            schema,
            "--limit",
            "1",
            "--json",
        ],
    );
    assert!(ok, "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        (v["shown"].as_u64(), v["total"].as_u64()),
        (Some(1), Some(4))
    );
    assert_eq!(v["truncated"], true);
    assert_eq!(v["records"][0]["magic_at"], 4);
    assert_eq!(v["records"][0]["offset"], 3);
    let (ok, out, _) = data(
        &f,
        &[
            "--scan-magic",
            "52454321",
            "--offset-delta",
            "-1",
            "--schema",
            schema,
            "--all",
            "--plain",
        ],
    );
    assert!(ok);
    assert_eq!(out.lines().last(), Some("0x25\t4\tfour"));
    // Scan flags need --scan-magic; --count does not mix with it.
    let (ok, _, _) = data(&f, &["0", "--schema", schema, "--limit", "3"]);
    assert!(!ok);
    let (ok, _, _) = data(
        &f,
        &["--scan-magic", "52", "--count", "2", "--schema", schema],
    );
    assert!(!ok);
}

#[test]
fn layout_raw_reads_a_pe_as_bytes_and_other_commands_refuse_it() {
    let exe = PathBuf::from(env!("CARGO_BIN_EXE_occam"));
    let (ok, out, err) = data(
        &exe,
        &[
            "0",
            "--layout",
            "raw",
            "--schema",
            "mz:cstr[2],e_lfanew:u32@0x3c:hex",
            "--plain",
        ],
    );
    assert!(ok, "{err}");
    assert!(out.starts_with("0x0\tMZ\t0x"), "{out}");
    let o = Command::new(&exe)
        .args(["bin", "ptrs"])
        .arg(&exe)
        .args(["0", "--layout", "raw"])
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("only with `bin data`"));
}
