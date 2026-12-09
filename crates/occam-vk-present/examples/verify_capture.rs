//! Verify captures from an actual layer run. Never manufactures inputs or expected output.
use anyhow::{Context, Result};
fn main() -> Result<()> {
    let path = std::env::args_os()
        .nth(1)
        .context("usage: verify_capture DATABASE [EVENT_ID]")?;
    let path = std::path::Path::new(&path);
    let db = occam_vk_store::Store::read(path)?;
    let ids = if let Some(id) = std::env::args().nth(2) {
        vec![id.parse::<i64>()?]
    } else {
        let mut s = db
            .db
            .prepare("SELECT id FROM events WHERE kind='present.capture' ORDER BY id")?;
        let rows = s.query_map([], |r| r.get(0))?;
        rows.collect::<Result<Vec<i64>, _>>()?
    };
    anyhow::ensure!(!ids.is_empty(), "no present captures");
    for id in ids {
        occam_vk_present::verify(path, id).with_context(|| format!("present {id}"))?;
        println!("present {id}: native full blit-frame checkpoint verified");
    }
    Ok(())
}
