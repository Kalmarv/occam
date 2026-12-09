//! Cross-producer causal correlation linking CPU Vulkan submits (`vk_fault`)
//! to kernel `DxgKrnl` GPU execution intervals (`etw_mem`) via shared `flows`.

use std::collections::HashMap;

use anyhow::Result;
use serde_json::json;

use crate::{FlowEvent, FlowPhase, TimelineStore, qpc_delta_to_ms, qpc_delta_to_us, qpc_freq};

#[derive(Clone, Debug)]
struct VkSubmitSlice {
    slice_id: i64,
    pid: u32,
    tid: u32,
    ts_qpc: i64,
    end_qpc: i64,
    submit_id: u64,
}

#[derive(Clone, Debug)]
struct EtwGpuSlice {
    slice_id: i64,
    pid: u32,
    tid: u32,
    ts_qpc: i64,
    dur_qpc: i64,
    track: Option<String>,
}

/// Link Vulkan CPU submit slices (`producer='vk_fault'`, `category='vk_submit'`)
/// to `DxgKrnl` GPU execution slices (`producer='etw_mem'`, `category='gpu_busy'`)
/// submitted on the exact same `(pid, tid)` inside `[enter_qpc - margin, exit_qpc + margin]`.
///
/// Emits `flows` rows with `phase='end'` sharing each submit's `flow_key = "vk_submit:<pid>:<submit_id>"`
/// and `ref_table='slices'`, `ref_id=<gpu_slice_id>`, enabling direct joins via `vk_submit_gpu_exec`.
/// Returns the number of linked CPU->GPU flow edges created.
pub fn link_vk_submits_to_etw_gpu(store: &mut TimelineStore) -> Result<u64> {
    let freq: u64 = store
        .db
        .query_row(
            "SELECT CAST(value AS INTEGER) FROM meta WHERE key = 'qpc_freq_hz'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .ok()
        .filter(|&v| v > 0)
        .map(|v| v as u64)
        .unwrap_or_else(qpc_freq);

    // 25 us tolerance for user<->kernel timestamp jitter while still strictly bounding to one submit call.
    let margin_qpc = ((freq as f64) * 25e-6).round().max(1.0) as i64;

    let mut vk_by_thread: HashMap<(u32, u32), Vec<VkSubmitSlice>> = HashMap::new();
    {
        let mut stmt = store.db.prepare(
            "SELECT id, pid, tid, ts_qpc, dur_qpc, CAST(json_extract(args, '$.submit_id') AS INTEGER)
             FROM slices
             WHERE producer = 'vk_fault'
               AND category = 'vk_submit'
               AND pid IS NOT NULL
               AND tid IS NOT NULL
               AND json_extract(args, '$.submit_id') IS NOT NULL
             ORDER BY ts_qpc, id",
        )?;
        let rows = stmt.query_map([], |r| {
            let pid = r.get::<_, i64>(1)? as u32;
            let tid = r.get::<_, i64>(2)? as u32;
            let ts = r.get::<_, i64>(3)?;
            let dur = r.get::<_, i64>(4)?;
            let submit_id = r.get::<_, i64>(5)? as u64;
            Ok(VkSubmitSlice {
                slice_id: r.get(0)?,
                pid,
                tid,
                ts_qpc: ts,
                end_qpc: ts.saturating_add(dur.max(0)),
                submit_id,
            })
        })?;
        for row in rows {
            let s = row?;
            vk_by_thread.entry((s.pid, s.tid)).or_default().push(s);
        }
    }

    if vk_by_thread.is_empty() {
        return Ok(0);
    }

    let mut gpu_slices: Vec<EtwGpuSlice> = Vec::new();
    {
        let mut stmt = store.db.prepare(
            "SELECT id, pid, tid, ts_qpc, dur_qpc, track
             FROM slices
             WHERE producer = 'etw_mem'
               AND category = 'gpu_busy'
               AND pid IS NOT NULL
               AND tid IS NOT NULL
             ORDER BY ts_qpc, id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(EtwGpuSlice {
                slice_id: r.get(0)?,
                pid: r.get::<_, i64>(1)? as u32,
                tid: r.get::<_, i64>(2)? as u32,
                ts_qpc: r.get(3)?,
                dur_qpc: r.get(4)?,
                track: r.get(5)?,
            })
        })?;
        for row in rows {
            gpu_slices.push(row?);
        }
    }

    if gpu_slices.is_empty() {
        return Ok(0);
    }

    let mut links: Vec<(VkSubmitSlice, EtwGpuSlice)> = Vec::new();
    for gpu in gpu_slices {
        let Some(submits) = vk_by_thread.get(&(gpu.pid, gpu.tid)) else {
            continue;
        };
        // Binary search to first submit whose ts_qpc > gpu.ts_qpc + margin_qpc;
        // check the immediate preceding candidates for exact [ts_qpc - margin, end_qpc + margin] containment.
        let hi = submits.partition_point(|s| s.ts_qpc <= gpu.ts_qpc.saturating_add(margin_qpc));
        let lo = hi.saturating_sub(4);
        let mut best: Option<(i64, &VkSubmitSlice)> = None;
        for cand in &submits[lo..hi] {
            let win_lo = cand.ts_qpc.saturating_sub(margin_qpc);
            let win_hi = cand.end_qpc.saturating_add(margin_qpc);
            if gpu.ts_qpc >= win_lo && gpu.ts_qpc <= win_hi {
                // Prefer strict containment [ts_qpc, end_qpc] (distance 0), else smallest boundary distance.
                let dist = if gpu.ts_qpc >= cand.ts_qpc && gpu.ts_qpc <= cand.end_qpc {
                    0
                } else if gpu.ts_qpc < cand.ts_qpc {
                    cand.ts_qpc - gpu.ts_qpc
                } else {
                    gpu.ts_qpc - cand.end_qpc
                };
                if best.is_none_or(|(bd, _)| dist < bd) {
                    best = Some((dist, cand));
                }
            }
        }
        if let Some((_, sub)) = best {
            links.push((sub.clone(), gpu));
        }
    }

    if links.is_empty() {
        return Ok(0);
    }

    let mut linked = 0u64;
    let mut w = store.writer()?;
    for (sub, gpu) in links {
        let flow_key = format!("vk_submit:{}:{}", sub.pid, sub.submit_id);
        let delay_us = qpc_delta_to_us(gpu.ts_qpc - sub.ts_qpc, freq);
        let gpu_dur_ms = qpc_delta_to_ms(gpu.dur_qpc, freq);
        let args = json!({
            "submit_slice_id": sub.slice_id,
            "gpu_slice_id": gpu.slice_id,
            "submit_id": sub.submit_id,
            "queue": gpu.track,
            "submit_to_gpu_us": (delay_us * 10.0).round() / 10.0,
            "gpu_dur_ms": (gpu_dur_ms * 1000.0).round() / 1000.0,
        });
        w.insert_flow(&FlowEvent {
            producer: "correlator",
            category: "vk_submit",
            name: "submit_to_gpu",
            flow_key: &flow_key,
            phase: FlowPhase::End,
            pid: Some(gpu.pid),
            tid: Some(gpu.tid),
            ts_qpc: gpu.ts_qpc,
            ref_table: Some("slices"),
            ref_id: Some(gpu.slice_id),
            args: Some(&args),
        })?;
        linked += 1;
    }
    w.commit()?;
    Ok(linked)
}
