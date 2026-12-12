//! Locate a Ghidra install: the native `decompile.exe` and the processor `.sla`/`.pspec`/`.cspec` files.

use std::path::{Path, PathBuf};

use anyhow::{Result, bail};

#[derive(Clone, Debug)]
pub struct GhidraInstall {
    pub root: PathBuf,
    pub decompiler: PathBuf,
}

const DECOMPILER_REL: &[&str] = &[
    "Ghidra/Features/Decompiler/os/win_x86_64/decompile.exe",
    "Ghidra/Features/Decompiler/os/linux_x86_64/decompile",
    "Ghidra/Features/Decompiler/os/mac_arm_64/decompile",
    "Ghidra/Features/Decompiler/os/mac_x86_64/decompile",
];

impl GhidraInstall {
    /// Search order: explicit dir, `GHIDRA_INSTALL_DIR`, `%USERPROFILE%\tools\ghidra*`, then `PATH`
    /// (a `decompile.exe` or `ghidraRun(.bat)` found there).
    pub fn discover(explicit: Option<&Path>) -> Result<Self> {
        let mut tried = Vec::new();
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Some(p) = explicit {
            candidates.push(p.to_path_buf());
        }
        if let Some(p) = std::env::var_os("GHIDRA_INSTALL_DIR") {
            candidates.push(PathBuf::from(p));
        }
        if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
            let tools = PathBuf::from(home).join("tools");
            candidates.push(tools.join("ghidra"));
            if let Ok(rd) = std::fs::read_dir(&tools) {
                let mut extra: Vec<PathBuf> = rd
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| {
                        p.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| n.to_ascii_lowercase().starts_with("ghidra_"))
                    })
                    .collect();
                extra.sort();
                extra.reverse();
                candidates.extend(extra);
            }
        }
        if let Some(path) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path) {
                for exe in ["decompile.exe", "decompile"] {
                    if dir.join(exe).is_file() {
                        // <root>/Ghidra/Features/Decompiler/os/<platform>/decompile.exe
                        if let Some(root) = dir.ancestors().nth(5) {
                            candidates.push(root.to_path_buf());
                        }
                    }
                }
                for run in ["ghidraRun.bat", "ghidraRun"] {
                    if dir.join(run).is_file() {
                        candidates.push(dir.clone());
                    }
                }
            }
        }
        for root in candidates {
            if let Some(g) = Self::at(&root) {
                return Ok(g);
            }
            tried.push(root.display().to_string());
        }
        bail!(
            "no Ghidra install with a native decompiler found (tried: {}); pass --ghidra-dir or set GHIDRA_INSTALL_DIR",
            if tried.is_empty() {
                "nothing".to_string()
            } else {
                tried.join(", ")
            }
        )
    }

    fn at(root: &Path) -> Option<Self> {
        DECOMPILER_REL
            .iter()
            .map(|rel| root.join(rel))
            .find(|p| p.is_file())
            .map(|decompiler| Self {
                root: root.to_path_buf(),
                decompiler,
            })
    }

    /// `<root>/Ghidra/Processors/<processor>/data/languages`.
    pub fn languages_dir(&self, processor: &str) -> PathBuf {
        self.root
            .join("Ghidra/Processors")
            .join(processor)
            .join("data/languages")
    }

    /// The Ghidra version from `Ghidra/application.properties`.
    pub fn version(&self) -> Option<String> {
        let props =
            std::fs::read_to_string(self.root.join("Ghidra/application.properties")).ok()?;
        props
            .lines()
            .find_map(|l| l.strip_prefix("application.version="))
            .map(|v| v.trim().to_string())
    }
}
