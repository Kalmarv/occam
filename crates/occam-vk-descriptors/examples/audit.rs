//! Negative checks derived from a real capture, never synthetic replay recipes.
use anyhow::{ensure, Result};
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().collect();
    ensure!(args.len() == 3, "usage: audit <capture.sqlite> <event-id>");
    let path = std::path::Path::new(&args[1]);
    let id: i64 = args[2].to_str().unwrap().parse()?;
    let store = occam_vk_store::Store::read(path)?;
    let capture = occam_vk_descriptors::load(&store, id)?;
    let decoded = occam_vk_descriptors::proven_storage_encoding(&store, &capture, 1)?;
    ensure!(decoded.is_some(), "workload storage encoding not proven");
    ensure!(
        occam_vk_descriptors::proven_storage_encoding(&store, &capture, 0)?.is_none(),
        "opaque image token decoded"
    );
    let rows: i64 = store.db.query_row(
        "SELECT count(*) FROM descriptor_resources WHERE capture=? AND resource_object IS NOT NULL",
        [id],
        |r| r.get(0),
    )?;
    ensure!(
        rows as usize == capture.descriptors.len(),
        "SQL resource join dropped descriptors"
    );
    let mut bad = capture.clone();
    bad.descriptors[0].oracle = bad.shader.clone();
    ensure!(
        bad.validate(&store).is_err(),
        "unknown descriptor provenance accepted"
    );
    bad = capture.clone();
    if let Some(w) = &mut bad.writer {
        w.patches[0].data_offset = usize::MAX;
        ensure!(
            bad.validate(&store).is_err(),
            "overflowing writer relocation accepted"
        );
    }
    drop(store);
    let mutated = path.with_extension("negative.sqlite");
    ensure!(!mutated.exists(), "negative output already exists");
    std::fs::copy(path, &mutated)?;
    let store = occam_vk_store::Store::open(&mutated)?;
    let mut bad = capture;
    let b = bad.buffers.iter_mut().find(|b| b.after.is_some()).unwrap();
    let mut bytes = store.get_blob(b.after.as_ref().unwrap())?;
    bytes[0] ^= 1;
    b.after = Some(store.blob(&bytes)?);
    let bad_id = occam_vk_descriptors::record(&store, &bad)?;
    let mut stmt = store.db.prepare(
        "SELECT payload FROM events WHERE kind='descriptor-capture-identity' AND object=?",
    )?;
    let identities = stmt
        .query_map([id], |r| r.get::<_, String>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    drop(stmt);
    for payload in identities {
        let mut identity: serde_json::Value = serde_json::from_str(&payload)?;
        identity["capture"] = serde_json::json!(bad_id);
        store.event("descriptor-capture-identity", bad_id as u64, &identity)?;
    }
    drop(store);
    let error = occam_vk_descriptors::verify(&mutated, bad_id)
        .expect_err("incorrect GPU checkpoint was accepted");
    ensure!(
        error.to_string().contains("GPU checkpoint mismatch"),
        "unexpected failure: {error:#}"
    );
    println!(
        "provenance rejection, SQL resource joins and negative GPU checkpoint verified: {error:#}"
    );
    Ok(())
}
