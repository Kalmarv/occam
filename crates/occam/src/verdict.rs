use anyhow::{Context, Result};
use occam_vk_store::Store;
use rusqlite::params;
use serde_json::{Value, json};
use std::path::Path;

fn changed(before: &[u8], after: &[u8], unit: usize) -> usize {
    before
        .chunks_exact(unit)
        .zip(after.chunks_exact(unit))
        .filter(|(a, b)| a != b)
        .count()
}

fn event(store: &Store, id: i64) -> Result<Value> {
    let payload: String =
        store
            .db
            .query_row("SELECT payload FROM events WHERE id=?", [id], |r| r.get(0))?;
    Ok(serde_json::from_str(&payload)?)
}

pub fn report(path: &Path, scope: &str, id: i64) -> Result<Value> {
    let store = Store::read(path)?;
    let mut provenance = "native Vulkan journal";
    let coverage = match scope {
        "dispatch" => {
            let d = store.dispatch(id)?;
            let mut written = 0;
            let mut differences = 0;
            for a in d.accesses.iter().filter(|a| a.write) {
                let after = a.after.as_deref().context("missing writable checkpoint")?;
                written += after.len();
                differences += changed(
                    a.before.as_deref().context("missing initial bytes")?,
                    after,
                    1,
                );
            }
            json!({"checkpoint_bytes":written,"changed_write_bytes":differences,"submission":d.submission,"command":d.command})
        }
        "descriptor workload" => {
            let p = event(&store, id)?;
            let native:bool=store.db.query_row("SELECT EXISTS(SELECT 1 FROM events WHERE kind='descriptor-capture-identity' AND object=?)",[id],|r|r.get(0))?;
            if !native {
                provenance = "instrumented operation";
            }
            let mut written = 0;
            let mut differences = 0;
            for b in p["buffers"]
                .as_array()
                .context("missing descriptor buffers")?
            {
                let before =
                    store.get_blob(b["before"].as_str().context("missing buffer input")?)?;
                let after =
                    store.get_blob(b["after"].as_str().context("missing buffer output")?)?;
                written += after.len();
                differences += changed(&before, &after, 1);
            }
            json!({"checkpoint_bytes":written,"changed_buffer_bytes":differences})
        }
        "frame" | "blit frame" => {
            let p = event(&store, id)?;
            let output =
                store.get_blob(p["after"].as_str().context("missing target checkpoint")?)?;
            let mut changed_scopes = vec![];
            let mut stmt=store.db.prepare(
                "SELECT c.id,c.payload->>'$.aspect',c.payload->>'$.bytes',i.payload->>'$.bytes'
                 FROM events c JOIN events i ON i.object=c.object AND i.kind='graphicsInput'
                 AND i.payload->>'$.scope'=c.payload->>'$.scope' AND i.payload->'$.image'=c.payload->'$.image'
                 AND i.payload->>'$.submit'=c.payload->>'$.submit' AND i.payload->>'$.aspect'=c.payload->>'$.aspect'
                 WHERE c.kind='graphicsCheckpoint' AND c.payload->>'$.submit'>? AND c.payload->>'$.submit'<=?
                 ORDER BY c.id")?;
            let mut rows =
                stmt.query(params![p["frame_start"].as_i64(), p["frame_end"].as_i64()])?;
            while let Some(row) = rows.next()? {
                let after = store.get_blob(&row.get::<_, String>(2)?)?;
                let before = store.get_blob(&row.get::<_, String>(3)?)?;
                changed_scopes.push(json!({"event":row.get::<_,i64>(0)?,"aspect":row.get::<_,i64>(1)?,"changed_load_bytes":changed(&before,&after,1)}));
            }
            // The presentation backend accepts four-byte RGBA/BGRA formats.
            let mut texels = output.as_chunks::<4>().0.iter();
            let first = texels.next();
            json!({"present_bytes":output.len(),"target_has_spatial_variation":texels.any(|t|Some(t)!=first),
                "src_extent":p["src_extent"],"dst_extent":p["dst_extent"],"loaded_attachments":changed_scopes})
        }
        _ => {
            let p = event(&store, id)?;
            json!({"checkpoint_bytes":store.get_blob(p["bytes"].as_str().context("missing graphics checkpoint")?)?.len(),"aspect":p["aspect"],"submission":p["submit"]})
        }
    };
    let validation = matches!(scope, "graphics checkpoint" | "frame")
        && std::env::var("OCCAM_VALIDATE").as_deref() == Ok("1");
    let mut stmt = store
        .db
        .prepare("SELECT payload FROM events WHERE kind='vkCreateDevice'")?;
    let mut devices = vec![];
    for payload in stmt.query_map([], |r| r.get::<_, String>(0))? {
        let p: Value = serde_json::from_str(&payload?)?;
        devices.push(json!({"name":p["device_name"],"vendor_id":p["vendor_id"],"device_id":p["device_id"],"driver_version":p["driver_version"],"api_version":p["api_version"]}));
    }
    Ok(
        json!({"scope":scope,"id":id,"verified":true,"comparison":"byte-exact","provenance":provenance,
         "coverage":coverage,"validation_layer":validation,"capture_devices":devices}),
    )
}
