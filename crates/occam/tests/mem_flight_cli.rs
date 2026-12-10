#![cfg(windows)]

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

fn occam_bin() -> &'static str {
    env!("CARGO_BIN_EXE_occam")
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "occam_flight_cli_{label}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn etw_access_denied(stderr: &str) -> bool {
    stderr.contains("StartTraceW") && stderr.contains("Win32 error 5")
}

#[test]
fn flight_launch_clean_command_runs_to_completion() {
    let tmp = TempDir::new("clean");
    let out_json = tmp.0.join("flight.json");
    let marker = tmp.0.join("done.txt");
    let script = tmp.0.join("clean.cmd");
    std::fs::write(
        &script,
        format!(
            "@echo off\r\nping -n 2 127.0.0.1 >nul\r\necho FLIGHT_CLEAN_OK>\"{}\"\r\nexit /b 0\r\n",
            marker.display()
        ),
    )
    .expect("write clean.cmd");

    let output = Command::new(occam_bin())
        .args([
            "mem",
            "flight",
            "--ring-secs",
            "5",
            "--no-stacks",
            "--no-event-log",
            "--no-final-mem",
            "--out",
            out_json.to_str().unwrap(),
            "--",
            "cmd",
            "/c",
            script.to_str().unwrap(),
        ])
        .output()
        .expect("run occam mem flight");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() && etw_access_denied(&stderr) {
        eprintln!("skipping live ETW CLI test (no Performance Log Users permission): {stderr}");
        return;
    }

    assert!(
        output.status.success(),
        "occam mem flight failed: status={:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    let marker_text = std::fs::read_to_string(&marker).unwrap_or_else(|e| {
        panic!(
            "expected child command to run to completion and write {}: {e}\nstdout:\n{stdout}\nstderr:\n{stderr}",
            marker.display()
        )
    });
    assert!(
        marker_text.contains("FLIGHT_CLEAN_OK"),
        "unexpected marker contents: {marker_text:?}"
    );
    assert!(
        !out_json.exists(),
        "clean exit 0 with default --on should not write a fault dump, but {} exists",
        out_json.display()
    );
    assert!(
        stdout.contains("--on=tdr,device-removed,nvlddmkm,nonzero-exit"),
        "expected stdout to report default launch triggers, got:\n{stdout}"
    );
}

#[test]
fn flight_launch_nonzero_exit_runs_to_completion_and_dumps() {
    let tmp = TempDir::new("nonzero");
    let out_json = tmp.0.join("flight.json");
    let marker = tmp.0.join("before_fail.txt");
    let script = tmp.0.join("nonzero.cmd");
    std::fs::write(
        &script,
        format!(
            "@echo off\r\necho BEFORE_FAIL>\"{}\"\r\nexit /b 7\r\n",
            marker.display()
        ),
    )
    .expect("write nonzero.cmd");

    let output = Command::new(occam_bin())
        .args([
            "mem",
            "flight",
            "--ring-secs",
            "5",
            "--no-stacks",
            "--no-event-log",
            "--no-final-mem",
            "--json",
            "--out",
            out_json.to_str().unwrap(),
            "--",
            "cmd",
            "/c",
            script.to_str().unwrap(),
        ])
        .output()
        .expect("run occam mem flight");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() && etw_access_denied(&stderr) {
        eprintln!("skipping live ETW CLI test (no Performance Log Users permission): {stderr}");
        return;
    }

    assert!(
        output.status.success(),
        "occam mem flight failed: status={:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    let marker_text = std::fs::read_to_string(&marker).expect("marker written before exit");
    assert!(marker_text.contains("BEFORE_FAIL"));

    let raw = std::fs::read_to_string(&out_json).unwrap_or_else(|e| {
        panic!(
            "expected non-zero exit dump at {}: {e}\nstdout:\n{stdout}\nstderr:\n{stderr}",
            out_json.display()
        )
    });
    let parsed: serde_json::Value = serde_json::from_str(&raw).expect("valid flight json");
    assert_eq!(parsed["target_exit_code"].as_u64(), Some(7));
    let reason = parsed["flight_trigger"]["reason"]
        .as_str()
        .unwrap_or_default();
    assert!(
        reason.contains("process_exited_nonzero"),
        "expected process_exited_nonzero trigger, got {reason:?}"
    );
}

#[test]
fn flight_launch_with_explicit_stall_runs_to_completion() {
    let tmp = TempDir::new("explicit_stall");
    let out_json = tmp.0.join("flight.json");
    let marker = tmp.0.join("survived.txt");
    let script = tmp.0.join("stall.cmd");
    std::fs::write(
        &script,
        format!(
            "@echo off\r\nping -n 2 127.0.0.1 >nul\r\necho STALL_SURVIVED>\"{}\"\r\nexit /b 0\r\n",
            marker.display()
        ),
    )
    .expect("write stall.cmd");

    let output = Command::new(occam_bin())
        .args([
            "mem",
            "flight",
            "--ring-secs",
            "5",
            "--stall-secs",
            "0.2",
            "--on",
            "stall,tdr,device-removed,nvlddmkm,nonzero-exit",
            "--no-stacks",
            "--no-event-log",
            "--no-final-mem",
            "--out",
            out_json.to_str().unwrap(),
            "--",
            "cmd",
            "/c",
            script.to_str().unwrap(),
        ])
        .output()
        .expect("run occam mem flight");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() && etw_access_denied(&stderr) {
        eprintln!("skipping live ETW CLI test (no Performance Log Users permission): {stderr}");
        return;
    }

    assert!(
        output.status.success(),
        "occam mem flight failed: status={:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    let marker_text = std::fs::read_to_string(&marker).expect("marker written after ping");
    assert!(marker_text.contains("STALL_SURVIVED"));
}

#[test]
fn flight_cli_validates_early_stop_flags() {
    let zero_dumps = Command::new(occam_bin())
        .args([
            "mem",
            "flight",
            "--max-dumps",
            "0",
            "--",
            "cmd",
            "/c",
            "exit",
            "0",
        ])
        .output()
        .expect("run occam mem flight --max-dumps 0");
    assert!(!zero_dumps.status.success());
    let stderr = String::from_utf8_lossy(&zero_dumps.stderr);
    assert!(
        stderr.contains("--max-dumps must be >= 1"),
        "expected --max-dumps validation error, got:\n{stderr}"
    );

    let conflict = Command::new(occam_bin())
        .args([
            "mem",
            "flight",
            "--stop-on-trigger",
            "--max-dumps",
            "2",
            "--",
            "cmd",
            "/c",
            "exit",
            "0",
        ])
        .output()
        .expect("run occam mem flight conflicting flags");
    assert!(!conflict.status.success());
}
