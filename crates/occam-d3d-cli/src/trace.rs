//! Output-lane dataflow tracing placeholder.
//!
//! Full IR dataflow tracing depends on the unpublished `iridia-analysis` 0.6 crate (not on crates.io).

use crate::open::Capture;

pub fn program(
    _capture: &Capture,
    _hash: &str,
    _lanes: &[String],
    _json: bool,
) -> Result<(), String> {
    Err("shader dataflow tracing (`trace`) requires unpublished iridia 0.6 crates (not on crates.io)".into())
}

pub fn draw(
    _capture: &Capture,
    _draw: &str,
    _lanes: &[String],
    _json: bool,
) -> Result<(), String> {
    Err("draw dataflow tracing (`trace`) requires unpublished iridia 0.6 crates (not on crates.io)".into())
}
