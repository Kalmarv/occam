//! Resolve the captured submission stream before allocating any replay resources.
use anyhow::{bail, ensure, Context, Result};
use serde_json::Value;
use occam_vk_store::Store;
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Clone, Debug)]
pub struct Event {
    pub id: i64,
    pub sequence: u64,
    pub object: u64,
    pub kind: String,
    pub data: Value,
}
pub struct CommandExecution {
    pub submit: u64,
    pub events: Vec<Event>,
}
pub struct Plan {
    pub capture: Value,
    pub commands: Vec<CommandExecution>,
    pub events: BTreeMap<u64, Event>,
}
pub fn number(v: &Value, k: &str) -> Result<u64> {
    v[k].as_u64().with_context(|| format!("missing {k}"))
}
fn array<'a>(v: &'a Value, k: &str) -> Result<&'a Vec<Value>> {
    v[k].as_array().with_context(|| format!("missing {k}"))
}

impl Plan {
    pub fn read(db: &Store, id: i64) -> Result<Self> {
        let (kind, p): (String, String) =
            db.db
                .query_row("SELECT kind,payload FROM events WHERE id=?", [id], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?;
        ensure!(kind == "present.capture", "expected present.capture event");
        let capture: Value = serde_json::from_str(&p)?;
        ensure!(array(&capture, "gaps")?.is_empty(), "present capture gaps");
        let start = number(&capture, "frame_start")?;
        let end = number(&capture, "frame_end")?;
        ensure!(
            start > 0 && end > start,
            "missing prior presentation boundary"
        );
        let mut events = BTreeMap::new();
        let mut stmt = db
            .db
            .prepare("SELECT id,kind,object,payload FROM events ORDER BY id")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;
        for row in rows {
            let (id, kind, object, text) = row?;
            let data: Value = serde_json::from_str(&text)?;
            if let Some(sequence) = data["sequence"].as_u64() {
                ensure!(
                    events
                        .insert(
                            sequence,
                            Event {
                                id,
                                sequence,
                                kind,
                                object: object as u64,
                                data
                            }
                        )
                        .is_none(),
                    "duplicate journal sequence"
                );
            }
        }
        db.require_observed_calls(end)?;
        let first = events.get(&start).context("missing start boundary")?;
        let last = events.get(&end).context("missing end boundary")?;
        ensure!(
            first.kind == "vkQueuePresentKHR" && last.kind == "vkQueuePresentKHR",
            "invalid presentation boundaries"
        );
        ensure!(
            last.data["result"].as_i64() == Some(0),
            "unsuccessful present"
        );
        ensure!(
            last.object == number(&capture, "queue")?,
            "present queue mismatch"
        );
        ensure!(
            array(&last.data, "swapchains")?.len() == 1
                && last.data["swapchains"][0].as_u64() == Some(number(&capture, "swapchain")?),
            "multiple or inconsistent swapchains"
        );
        let swapchain = number(&capture, "swapchain")?;
        ensure!(
            array(&last.data, "image_indices")?.len() == 1,
            "multiple present images unsupported"
        );
        let index = last.data["image_indices"][0]
            .as_u64()
            .context("present image index")? as usize;
        let images = events
            .values()
            .rev()
            .find(|e| {
                e.sequence < end && e.kind == "vkGetSwapchainImagesKHR" && e.object == swapchain
            })
            .context("missing original swapchain image mapping")?;
        ensure!(
            array(&images.data, "images")?
                .get(index)
                .and_then(Value::as_u64)
                == Some(number(&capture, "dst")?),
            "checkpoint is not the actually presented acquired image"
        );
        let acquires: Vec<_> = events
            .range((start + 1)..end)
            .filter(|(_, e)| {
                matches!(
                    e.kind.as_str(),
                    "vkAcquireNextImageKHR" | "vkAcquireNextImage2KHR"
                )
            })
            .map(|(_, e)| e)
            .collect();
        ensure!(
            acquires.len() == 1
                && acquires[0].object == swapchain
                && acquires[0].data["index"].as_u64() == Some(index as u64),
            "missing or ambiguous matching acquisition"
        );
        let queue = last.object;
        // A single original queue preserves total execution order. Cross-queue work
        // is rejected until resource ownership and semaphore edges can be lowered.
        let mut commands = Vec::new();
        let mut signaled = HashSet::new();
        let mut timeline = HashMap::<u64, u64>::new();
        let mut seen = 0;
        for (_, e) in events.range((start + 1)..=end) {
            ensure!(
                e.sequence == start + seen + 1,
                "journal sequence hole in frame"
            );
            seen += 1;
            ensure!(
                e.kind != "gap" && e.data.get("gap").is_none(),
                "journal gap at {}: {}",
                e.sequence,
                e.data
            );
            match e.kind.as_str() {
                "vkAcquireNextImageKHR" | "vkAcquireNextImage2KHR" => {
                    ensure!(
                        matches!(e.data["result"].as_i64(), Some(0) | Some(1000001003)),
                        "failed acquire in frame"
                    );
                    let sem = number(&e.data, "semaphore")?;
                    if sem != 0 {
                        ensure!(signaled.insert(sem), "acquire re-signals binary semaphore");
                    }
                }
                "vkQueueSubmit" | "vkQueueSubmit2" => {
                    ensure!(e.object == queue, "cross-queue submissions unsupported");
                    ensure!(
                        e.data["result"].as_i64() == Some(0),
                        "unsuccessful submission"
                    );
                    for batch in array(&e.data, "batches")? {
                        ensure!(
                            batch["flags"].as_u64().unwrap_or(0) == 0,
                            "protected submission unsupported"
                        );
                        for w in array(batch, "wait")? {
                            let sem = number(w, "semaphore")?;
                            let value = number(w, "value")?;
                            ensure!(
                                w["device_index"].as_u64().unwrap_or(0) == 0,
                                "device group unsupported"
                            );
                            if value == 0 {
                                ensure!(
                                    signaled.remove(&sem),
                                    "binary wait lacks in-frame signal/acquire: {sem}"
                                );
                            } else {
                                ensure!(
                                    timeline.get(&sem).is_some_and(|v| *v >= value),
                                    "timeline wait lacks in-frame signal"
                                );
                            }
                        }
                        for reference in array(batch, "commands")? {
                            commands.push(CommandExecution {
                                submit: e.sequence,
                                events: resolve(&events, reference, e.sequence)?,
                            });
                        }
                        for s in array(batch, "signal")? {
                            let sem = number(s, "semaphore")?;
                            let value = number(s, "value")?;
                            ensure!(
                                s["device_index"].as_u64().unwrap_or(0) == 0,
                                "device group unsupported"
                            );
                            if value == 0 {
                                ensure!(signaled.insert(sem), "binary semaphore signaled twice");
                            } else {
                                ensure!(
                                    timeline.insert(sem, value).is_none_or(|old| value > old),
                                    "nonmonotonic timeline signal"
                                );
                            }
                        }
                    }
                }
                "vkQueuePresentKHR" => {
                    ensure!(e.sequence == end, "intervening present boundary");
                    for w in array(&e.data, "wait_semaphores")? {
                        ensure!(
                            signaled.remove(&w.as_u64().context("present wait")?),
                            "present wait lacks in-frame signal"
                        );
                    }
                }
                "vkQueueBindSparse" | "unsupported_queue" | "vkSignalSemaphore" => {
                    bail!("unsupported frame operation {}", e.kind)
                }
                _ => {}
            }
        }
        ensure!(!commands.is_empty(), "frame has no submitted commands");
        Ok(Self {
            capture,
            commands,
            events,
        })
    }
}
fn resolve(events: &BTreeMap<u64, Event>, reference: &Value, submit: u64) -> Result<Vec<Event>> {
    let object = number(reference, "command_buffer")?;
    let generation = number(reference, "generation")?;
    ensure!(reference.get("gap").is_none(), "unknown command generation");
    let begin = events
        .values()
        .rev()
        .find(|e| {
            e.sequence < submit
                && e.object == object
                && e.kind == "vkBeginCommandBuffer"
                && e.data["generation"].as_u64() == Some(generation)
        })
        .context("missing generation begin")?;
    ensure!(
        begin.data["result"].as_i64() == Some(0),
        "unsuccessful begin"
    );
    let mut expected = begin.sequence;
    for (&sequence, _) in events.range(begin.sequence..=submit) {
        ensure!(
            sequence == expected,
            "missing journal event between recorded generation and execution"
        );
        expected += 1;
    }
    let end = events
        .range((begin.sequence + 1)..submit)
        .find(|(_, e)| e.object == object && e.kind == "vkEndCommandBuffer")
        .map(|(_, e)| e)
        .context("missing generation end")?;
    ensure!(end.data["result"].as_i64() == Some(0), "unsuccessful end");
    let mut output = Vec::new();
    let mut prior = begin.sequence;
    for r in array(reference, "events")? {
        let seq = r.as_u64().context("event reference")?;
        ensure!(
            seq > prior && seq < end.sequence,
            "command reference ordering invalid"
        );
        prior = seq;
        let e = events.get(&seq).context("missing recorded command")?;
        ensure!(
            e.object == object
                && e.data["generation"].as_u64() == Some(generation)
                && e.data["recording"] == true
                && e.kind.starts_with("vkCmd"),
            "command generation identity mismatch"
        );
        ensure!(e.data.get("gap").is_none(), "command gap");
        output.push(e.clone());
    }
    let actual: Vec<_> = events
        .range((begin.sequence + 1)..end.sequence)
        .filter(|(_, e)| e.object == object && e.kind.starts_with("vkCmd"))
        .map(|(seq, _)| *seq)
        .collect();
    ensure!(
        actual == output.iter().map(|e| e.sequence).collect::<Vec<_>>(),
        "submitted generation omits recorded commands"
    );
    for (_, e) in events.range((begin.sequence + 1)..submit) {
        ensure!(
            e.kind != "vkResetCommandPool",
            "command pool reset ownership unresolved"
        );
        if e.object == object {
            ensure!(
                !matches!(
                    e.kind.as_str(),
                    "gap" | "vkResetCommandBuffer" | "vkBeginCommandBuffer"
                ),
                "generation invalidated or has capture gap"
            );
        }
    }
    Ok(output)
}
