//! Adversarial validation of the ordinary native frame executable on a real capture.
use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection};
use serde_json::Value;
use std::{
    path::{Path, PathBuf},
    process::Command,
};
struct Harness {
    source: PathBuf,
    output: PathBuf,
    executable: PathBuf,
    event: i64,
    queue: PathBuf,
}
impl Harness {
    fn copy(&self, name: &str) -> Result<(PathBuf, Connection)> {
        let path = self.output.join(format!("{name}.sqlite"));
        let source =
            Connection::open_with_flags(&self.source, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        source.execute("VACUUM INTO ?", [path.to_str().context("path encoding")?])?;
        Ok((path.clone(), Connection::open(path)?))
    }
    fn run(
        &self,
        name: &str,
        path: &Path,
        success: bool,
        reason: &str,
        export: Option<&Path>,
    ) -> Result<()> {
        let log = self.output.join(format!("{name}.log"));
        let mut command = Command::new("python");
        command
            .arg(&self.queue)
            .args([
                "run",
                "--resource",
                "desktop-rtx5070ti",
                "--owner",
                "sg-frame-native@desktop-b92n5l6",
                "--task",
                &format!("frame-check-{name}"),
                "--kind",
                "other",
                "--timeout",
                "60",
                "--commit-gib",
                "8",
                "--log",
            ])
            .arg(&log)
            .arg("--")
            .arg(&self.executable)
            .arg(path)
            .arg(self.event.to_string());
        if let Some(output) = export {
            command.arg(output);
        }
        let status = command.status()?;
        let text = std::fs::read_to_string(log)?;
        ensure!(
            status.success() == success && text.contains(reason),
            "{name}: unexpected {status}: {text}"
        );
        println!("{name}: expected outcome confirmed");
        Ok(())
    }
}
fn event(db: &Connection, id: i64) -> Result<Value> {
    let text: String = db.query_row("SELECT payload FROM events WHERE id=?", [id], |r| r.get(0))?;
    Ok(serde_json::from_str(&text)?)
}
fn update(db: &Connection, id: i64, value: &Value) -> Result<()> {
    db.execute(
        "UPDATE events SET payload=? WHERE id=?",
        params![value.to_string(), id],
    )?;
    Ok(())
}
fn rows(db: &Connection, kind: &str) -> Result<Vec<(i64, i64, Value)>> {
    let mut q = db.prepare("SELECT id,object,payload FROM events WHERE kind=? ORDER BY id")?;
    let records = q
        .query_map([kind], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    records
        .into_iter()
        .map(|(id, obj, text)| Ok((id, obj, serde_json::from_str(&text)?)))
        .collect()
}
fn inside(v: &Value, capture: &Value) -> bool {
    v["submit"].as_u64().is_some_and(|s| {
        s > capture["frame_start"].as_u64().unwrap() && s <= capture["frame_end"].as_u64().unwrap()
    })
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    ensure!(
        args.len() == 4 || args.len() == 5,
        "usage: signum-frame-check DB EVENT FRAME-EXE NEW-OUTPUT-DIR [GPU-QUEUE.py]"
    );
    let h = Harness {
        source: std::fs::canonicalize(&args[0])?,
        event: args[1].to_str().context("event")?.parse()?,
        executable: std::fs::canonicalize(&args[2])?,
        output: PathBuf::from(&args[3]),
        queue: args
            .get(4)
            .map(PathBuf::from)
            .unwrap_or_else(|| "C:/Users/kalmarv/modding/tools/gpu-queue.py".into()),
    };
    std::fs::create_dir(&h.output)?;
    let h = Harness {
        output: std::fs::canonicalize(&h.output)?,
        ..h
    };
    let (path, db) = h.copy("unused-blit-before")?;
    let mut v = event(&db, h.event)?;
    v["before"] = "deliberately-missing-unused-blob".into();
    update(&db, h.event, &v)?;
    drop(db);
    h.run("unused-blit-before", &path, true, "verified", None)?;

    // Make intermediate expectations agree with a skipped draw by reusing actual
    // LOAD input refs. Only final present comparison can detect this mutation.
    let (path, db) = h.copy("draw-to-present-flow")?;
    let capture = event(&db, h.event)?;
    let inputs = rows(&db, "graphicsInput")?;
    let mut changed = 0;
    for (id, object, mut proof) in rows(&db, "graphicsCheckpoint")? {
        if !inside(&proof, &capture) {
            continue;
        }
        let input = inputs
            .iter()
            .find(|(_, o, p)| {
                *o == object
                    && p["scope"] == proof["scope"]
                    && p["image"] == proof["image"]
                    && p["submit"] == proof["submit"]
            })
            .context("matching original LOAD input")?;
        proof["bytes"] = input.2["bytes"].clone();
        update(&db, id, &proof)?;
        let begins = rows(&db, "vkCmdBeginRendering")?;
        let begin = begins
            .iter()
            .find(|(_, o, p)| *o == object && p["scope"] == proof["scope"])
            .context("scope begin")?;
        for (draw_id, o, mut draw) in rows(&db, "vkCmdDraw")? {
            if o == object && draw["generation"] == begin.2["generation"] {
                draw["vertices"] = 0.into();
                update(&db, draw_id, &draw)?;
                changed += 1;
            }
        }
    }
    ensure!(changed > 0, "no LOAD draw mutated");
    drop(db);
    h.run(
        "draw-to-present-flow",
        &path,
        false,
        "frame replay differs",
        None,
    )?;

    let (path, db) = h.copy("missing-generation-command")?;
    let capture = event(&db, h.event)?;
    for (id, _, mut v) in rows(&db, "vkQueueSubmit")?
        .into_iter()
        .chain(rows(&db, "vkQueueSubmit2")?)
    {
        let seq = v["sequence"].as_u64().context("sequence")?;
        if seq > capture["frame_start"].as_u64().unwrap()
            && seq <= capture["frame_end"].as_u64().unwrap()
        {
            v["batches"][0]["commands"][0]["events"]
                .as_array_mut()
                .context("events")?
                .pop();
            update(&db, id, &v)?;
            break;
        }
    }
    drop(db);
    h.run(
        "missing-generation-command",
        &path,
        false,
        "submitted generation omits recorded commands",
        None,
    )?;

    let (path, db) = h.copy("wrong-execution-input")?;
    let capture = event(&db, h.event)?;
    for (id, _, mut v) in rows(&db, "graphicsInput")? {
        if inside(&v, &capture) {
            v["submit"] = 0.into();
            update(&db, id, &v)?;
        }
    }
    drop(db);
    h.run(
        "wrong-execution-input",
        &path,
        false,
        "missing or ambiguous original LOAD first-use snapshot",
        None,
    )?;

    // Export is native execution independent of any expected result, and refuses
    // accidental overwrite. Poison references, never genuine initial contents.
    let (path, db) = h.copy("missing-expected")?;
    let mut capture = event(&db, h.event)?;
    capture["after"] = "missing-expected".into();
    update(&db, h.event, &capture)?;
    for (id, _, mut v) in rows(&db, "graphicsCheckpoint")? {
        v["bytes"] = "missing-expected".into();
        update(&db, id, &v)?;
    }
    drop(db);
    let output = h.output.join("native.raw");
    h.run("export-no-expected", &path, true, "exported", Some(&output))?;
    ensure!(std::fs::metadata(&output)?.len() > 0, "empty native export");
    h.run("verify-no-expected", &path, false, "Error", None)?;
    h.run("export-no-overwrite", &path, false, "Error", Some(&output))?;
    Ok(())
}
