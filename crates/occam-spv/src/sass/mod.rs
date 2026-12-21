//! SM120 / SM120a (consumer Blackwell) SASS pattern audit.
//!
//! Parses `cuobjdump -sass` / `nvdisasm` text and matches the 29 SASS signatures of the
//! SASS King pattern library (<https://github.com/florianmattana/sass-king>, `patterns/`):
//! register spills and local-memory frames, scoreboard groupings, MUFU and helper
//! slowpaths, uniform-register transfers, constant materialization and immediate-slot
//! pressure, tensor-core chains, async copy pipelines, control flow, and more.
//!
//! Detectors are static: a finding says a signature is present in the listing, with counts
//! and evidence lines. `cost` findings are static runtime-cost signals (local-memory
//! traffic, slowpath calls, reconvergence regions, ...), not measured bottlenecks.

mod parse;
mod patterns;

pub use parse::{Control, Inst, Reg, SassFunction, SassListing, parse_sass};
pub use patterns::PATTERNS;

use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Write as _;

pub const SCHEMA: &str = "occam.spv.sass-audit";
pub const SCHEMA_VERSION: u32 = 1;

/// Whether a finding only recognises structure or also signals a static runtime cost.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Signal {
    Structure,
    Cost,
}

impl Signal {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Structure => "structure",
            Self::Cost => "cost",
        }
    }
}

/// One of the 29 catalogued patterns.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct PatternInfo {
    pub id: u8,
    /// Short stable slug (`register-spill`).
    pub slug: &'static str,
    pub name: &'static str,
    pub category: &'static str,
}

/// An instruction cited as evidence.
#[derive(Clone, Debug, Serialize)]
pub struct Evidence {
    pub offset: u32,
    pub text: String,
}

/// A pattern matched in one function (or across the listing for PATTERN-15).
#[derive(Clone, Debug, Serialize)]
pub struct Finding {
    pub pattern: u8,
    pub slug: &'static str,
    pub name: &'static str,
    pub category: &'static str,
    pub signal: Signal,
    /// One-line description with the key numbers.
    pub summary: String,
    pub metrics: BTreeMap<String, u64>,
    /// Up to [`AuditOptions::evidence`] instructions; `evidence_total` counts them all.
    pub evidence: Vec<Evidence>,
    pub evidence_total: usize,
}

/// Audit of one SASS function.
#[derive(Clone, Debug, Serialize)]
pub struct FunctionAudit {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    pub instructions: usize,
    /// Scheduling control (stall / scoreboards) was available for every instruction.
    pub control: bool,
    /// Highest general register index named (`R37` → 37); `None` when no `R` register.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_register: Option<u16>,
    pub findings: Vec<Finding>,
}

/// Audit of one listing.
#[derive(Clone, Debug, Serialize)]
pub struct SassAudit {
    pub source: String,
    pub functions: Vec<FunctionAudit>,
    /// Findings that span functions (PATTERN-15).
    pub listing_findings: Vec<Finding>,
    /// Inputs the detectors were not calibrated on (non-SM120 architectures, no control).
    pub warnings: Vec<String>,
}

impl SassAudit {
    pub fn finding_count(&self) -> usize {
        self.listing_findings.len()
            + self
                .functions
                .iter()
                .map(|f| f.findings.len())
                .sum::<usize>()
    }
}

#[derive(Clone, Debug)]
pub struct AuditOptions {
    /// Evidence lines kept per finding.
    pub evidence: usize,
    /// Only run these pattern ids (empty = all).
    pub only: Vec<u8>,
    /// Keep only findings with [`Signal::Cost`].
    pub cost_only: bool,
}

impl Default for AuditOptions {
    fn default() -> Self {
        Self {
            evidence: 3,
            only: Vec::new(),
            cost_only: false,
        }
    }
}

/// True for `sm_120` / `sm_120a` / `sm_120f` (the detectors' calibration target).
pub fn is_sm120(arch: &str) -> bool {
    arch.strip_prefix("sm_120")
        .is_some_and(|r| r.is_empty() || r.len() == 1)
}

/// Parses and audits a SASS listing.
pub fn audit_text(text: &str, source: &str, opts: &AuditOptions) -> SassAudit {
    audit_listing(&parse_sass(text), source, opts)
}

pub fn audit_listing(listing: &SassListing, source: &str, opts: &AuditOptions) -> SassAudit {
    let mut warnings = Vec::new();
    if listing.functions.is_empty() {
        warnings
            .push("no SASS instructions found (expected cuobjdump -sass or nvdisasm text)".into());
    }
    let mut other_arch: Vec<&str> = listing
        .functions
        .iter()
        .filter_map(|f| f.arch.as_deref())
        .filter(|a| !is_sm120(a))
        .collect();
    other_arch.sort_unstable();
    other_arch.dedup();
    if !other_arch.is_empty() {
        warnings.push(format!(
            "detectors are calibrated on SM120/SM120a SASS; also audited {}",
            other_arch.join(", ")
        ));
    }
    let no_control: Vec<&str> = listing
        .functions
        .iter()
        .filter(|f| !f.instructions.is_empty() && !f.has_control())
        .map(|f| f.name.as_str())
        .collect();
    if !no_control.is_empty() {
        warnings.push(format!(
            "no scheduling control (encodings or &req/&wr annotations) in {} function(s); PATTERN-18 skipped there",
            no_control.len()
        ));
    }
    let functions = listing
        .functions
        .iter()
        .map(|f| FunctionAudit {
            name: f.name.clone(),
            arch: f.arch.clone(),
            instructions: f.instructions.len(),
            control: !f.instructions.is_empty()
                && f.instructions.iter().all(|i| i.control.is_some()),
            max_register: f
                .instructions
                .iter()
                .flat_map(|i| i.regs_read(false))
                .filter_map(|r| match r {
                    Reg::R(n) => Some(n),
                    _ => None,
                })
                .max(),
            findings: patterns::run_function(f, opts),
        })
        .collect();
    SassAudit {
        source: source.to_string(),
        functions,
        listing_findings: patterns::run_listing(listing, opts),
        warnings,
    }
}

/// The versioned JSON document for one or more audits.
pub fn audit_json(audits: &[SassAudit]) -> serde_json::Value {
    serde_json::json!({
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "patterns": PATTERNS,
        "listings": audits,
    })
}

fn write_finding(out: &mut String, f: &Finding, indent: &str) {
    let _ = writeln!(
        out,
        "{indent}[P{:02} {}] {}: {}",
        f.pattern,
        f.slug,
        f.signal.as_str(),
        f.summary
    );
    for e in &f.evidence {
        let _ = writeln!(out, "{indent}    {:#06x}  {}", e.offset, e.text);
    }
    if f.evidence_total > f.evidence.len() {
        let _ = writeln!(
            out,
            "{indent}    ... {} more",
            f.evidence_total - f.evidence.len()
        );
    }
}

/// Human-readable audit report.
pub fn format_audit_text(a: &SassAudit) -> String {
    let mut out = String::new();
    let insts: usize = a.functions.iter().map(|f| f.instructions).sum();
    let cost = a
        .functions
        .iter()
        .flat_map(|f| &f.findings)
        .chain(&a.listing_findings)
        .filter(|f| f.signal == Signal::Cost)
        .count();
    let _ = writeln!(
        out,
        "SASS AUDIT | {} | {} function(s), {} instructions | {} finding(s), {} cost",
        a.source,
        a.functions.len(),
        insts,
        a.finding_count(),
        cost
    );
    for w in &a.warnings {
        let _ = writeln!(out, "  warning: {w}");
    }
    for f in &a.listing_findings {
        write_finding(&mut out, f, "  ");
    }
    for fa in a.functions.iter().filter(|f| !f.findings.is_empty()) {
        let _ = writeln!(
            out,
            "  fn {} [{}] {} insts, max reg {}, control {}",
            fa.name,
            fa.arch.as_deref().unwrap_or("arch ?"),
            fa.instructions,
            fa.max_register
                .map_or_else(|| "-".to_string(), |r| format!("R{r}")),
            if fa.control { "yes" } else { "no" }
        );
        for f in &fa.findings {
            write_finding(&mut out, f, "    ");
        }
    }
    out
}
