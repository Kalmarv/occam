#![allow(unsafe_op_in_unsafe_fn)]
//! Persistent native mixed-frame replay. Expected pixels are only read after execution.
pub mod dump;
mod execute;
mod plan;
use anyhow::{ensure, Result};
use occam_vk_store::Store;
use std::path::Path;

/// Replay every supported submission in the presentation interval and compare its
/// acquired target. Unsupported or incomplete frames return an error.
pub fn verify(path: &Path, id: i64) -> Result<()> {
    let db = Store::read(path)?;
    let plan = plan::Plan::read(&db, id)?;
    let bytes = unsafe { execute::run(&db, &plan, true)? };
    let expected = db.get_blob(
        plan.capture["after"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing target checkpoint"))?,
    )?;
    ensure!(
        bytes == expected,
        "frame replay differs: actual {} bytes, expected {}, {} differing common bytes",
        bytes.len(),
        expected.len(),
        bytes.iter().zip(&expected).filter(|(a, b)| a != b).count()
    );
    Ok(())
}

/// Export the freshly replayed target as tightly packed native-format bytes.
/// This executes the frame; it never exports a cached capture checkpoint.
pub fn export(path: &Path, id: i64, output: &Path) -> Result<()> {
    let db = Store::read(path)?;
    let plan = plan::Plan::read(&db, id)?;
    let bytes = unsafe { execute::run(&db, &plan, false)? };
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)?;
    file.write_all(&bytes)?;
    Ok(())
}
