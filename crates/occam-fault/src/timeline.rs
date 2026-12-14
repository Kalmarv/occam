//! Export `occam-fault` reports and live Vulkan layer QPC events into `occam-timeline`.

use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::Path;

use anyhow::Result;
use occam_timeline::{FlowEvent, FlowPhase, InstantEvent, SliceEvent, TimelineWriter};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::report::FaultReport;

/// Lightweight QPC-timestamped event emitted by the injected `occam_vk_layer.dll`
/// into `OCCAM_TIMELINE_EVENTS` (append-only JSONL) for live Vulkan correlation.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LayerTimelineEvent {
    pub ts_qpc: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dur_qpc: Option<i64>,
    pub pid: u32,
    pub tid: u32,
    pub category: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submit_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Ingest a JSONL stream of live Vulkan layer QPC events into `occam-timeline`.
pub fn import_layer_events_jsonl(path: &Path, writer: &mut TimelineWriter<'_>) -> Result<u64> {
    let mut offset = 0u64;
    import_layer_events_jsonl_incremental(path, &mut offset, writer)
}

/// Incrementally tail newly appended complete JSONL lines from `path` starting at `*byte_offset`.
/// Safe to call repeatedly every ~250ms while the target process is running (or hung!).
pub fn import_layer_events_jsonl_incremental(
    path: &Path,
    byte_offset: &mut u64,
    writer: &mut TimelineWriter<'_>,
) -> Result<u64> {
    if !path.is_file() {
        return Ok(0);
    }
    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    if len <= *byte_offset {
        return Ok(0);
    }
    file.seek(SeekFrom::Start(*byte_offset))?;
    let mut reader = BufReader::new(file);
    let mut written = 0u64;
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        // Only consume complete newline-terminated lines so we never drop a partial write.
        if !line.ends_with('\n') {
            break;
        }
        *byte_offset += n as u64;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(ev) = serde_json::from_str::<LayerTimelineEvent>(trimmed) else {
            continue;
        };
        let queue_hex = ev.queue.map(|q| format!("0x{q:x}"));
        let args = json!({
            "queue": queue_hex,
            "submit_id": ev.submit_id,
            "op_count": ev.op_count,
            "result": ev.result,
            "detail": ev.detail,
        });

        let (ref_table, ref_id) = if let Some(dur) = ev.dur_qpc {
            let sid = writer.insert_slice(&SliceEvent {
                producer: "vk_fault",
                category: &ev.category,
                name: &ev.name,
                pid: Some(ev.pid),
                tid: (ev.tid != 0).then_some(ev.tid),
                track: queue_hex.as_deref(),
                ts_qpc: ev.ts_qpc,
                dur_qpc: dur.max(0),
                args: Some(&args),
            })?;
            written += 1;
            ("slices", sid)
        } else {
            let iid = writer.insert_instant(&InstantEvent {
                producer: "vk_fault",
                category: &ev.category,
                name: &ev.name,
                pid: Some(ev.pid),
                tid: (ev.tid != 0).then_some(ev.tid),
                ts_qpc: ev.ts_qpc,
                args: Some(&args),
            })?;
            written += 1;
            ("instants", iid)
        };

        if let Some(sub_id) = ev.submit_id {
            let flow_key = format!("vk_submit:{}:{sub_id}", ev.pid);
            writer.insert_flow(&FlowEvent {
                producer: "vk_fault",
                category: "vk_submit",
                name: "submit_to_gpu",
                flow_key: &flow_key,
                phase: FlowPhase::Start,
                pid: Some(ev.pid),
                tid: (ev.tid != 0).then_some(ev.tid),
                ts_qpc: ev.ts_qpc,
                ref_table: Some(ref_table),
                ref_id: Some(ref_id),
                args: Some(&args),
            })?;
            written += 1;
        }
    }

    Ok(written)
}

/// Export a captured `FaultReport` (fault trigger, fault addresses, checkpoints, recent submits)
/// into an `occam-timeline` store on raw QPC time.
pub fn export_fault_report_to_timeline(
    report: &FaultReport,
    writer: &mut TimelineWriter<'_>,
) -> Result<u64> {
    let mut written = 0u64;
    let freq = if report.qpc_freq_hz > 0 {
        report.qpc_freq_hz
    } else {
        occam_timeline::qpc_freq()
    };
    let fault_qpc = if report.fault_qpc != 0 {
        report.fault_qpc
    } else {
        occam_timeline::qpc_now()
    };
    let pid = (report.pid != 0).then_some(report.pid);

    let fault_args = json!({
        "trigger_api": report.trigger_api,
        "trigger_queue": report.trigger_queue.map(|q| format!("0x{q:x}")),
        "device": report.device.name,
        "description": report.device_fault.description,
        "fault_addresses": report.device_fault.addresses.len(),
        "in_flight_ops": report.in_flight_ops.len(),
    });
    let fault_id = writer.insert_instant(&InstantEvent {
        producer: "vk_fault",
        category: "gpu_fault",
        name: "VK_ERROR_DEVICE_LOST",
        pid,
        tid: None,
        ts_qpc: fault_qpc,
        args: Some(&fault_args),
    })?;
    written += 1;

    for addr in &report.device_fault.addresses {
        let args = json!({
            "address_type": addr.address_type,
            "reported_address": addr.reported_address_hex,
            "precision": addr.address_precision,
            "lookup": addr.lookup,
        });
        writer.insert_instant(&InstantEvent {
            producer: "vk_fault",
            category: "gpu_fault_address",
            name: &addr.address_type,
            pid,
            tid: None,
            ts_qpc: fault_qpc,
            args: Some(&args),
        })?;
        written += 1;
    }

    for sub in &report.recent_submits {
        let sub_qpc = if sub.ts_qpc != 0 {
            sub.ts_qpc
        } else {
            fault_qpc.saturating_sub(occam_timeline::ms_to_qpc(sub.ms_ago, freq))
        };
        let args = json!({
            "submit_id": sub.submit_id,
            "queue": sub.queue_hex,
            "command_buffers": sub.command_buffer_count,
            "op_count": sub.op_count,
            "first_op_id": sub.first_op_id,
            "last_op_id": sub.last_op_id,
            "result": sub.result,
        });
        let sub_row = writer.insert_instant(&InstantEvent {
            producer: "vk_fault",
            category: "vk_submit",
            name: &sub.api,
            pid,
            tid: (sub.tid != 0).then_some(sub.tid),
            ts_qpc: sub_qpc,
            args: Some(&args),
        })?;
        written += 1;

        let flow_key = format!("vk_fault_submit:{}", sub.submit_id);
        let flow_args = json!({
            "submit_id": sub.submit_id,
            "queue": sub.queue_hex,
            "op_count": sub.op_count,
        });
        writer.insert_flow(&FlowEvent {
            producer: "vk_fault",
            category: "gpu_fault",
            name: "submit_to_fault",
            flow_key: &flow_key,
            phase: FlowPhase::Start,
            pid,
            tid: (sub.tid != 0).then_some(sub.tid),
            ts_qpc: sub_qpc,
            ref_table: Some("instants"),
            ref_id: Some(sub_row),
            args: Some(&flow_args),
        })?;
        writer.insert_flow(&FlowEvent {
            producer: "vk_fault",
            category: "gpu_fault",
            name: "submit_to_fault",
            flow_key: &flow_key,
            phase: FlowPhase::End,
            pid,
            tid: None,
            ts_qpc: fault_qpc,
            ref_table: Some("instants"),
            ref_id: Some(fault_id),
            args: Some(&flow_args),
        })?;
        written += 2;
    }

    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DeviceMeta, FlightRecorder, OpKind, RecorderConfig};
    use occam_timeline::TimelineStore;

    #[test]
    fn layer_jsonl_and_fault_report_export_share_qpc_clock() {
        let dir = std::env::temp_dir().join(format!("occam_fault_tl_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let events_path = dir.join("vk_events.jsonl");
        let db_path = dir.join("timeline.sqlite");
        let _ = std::fs::remove_file(&events_path);

        let mut rec = FlightRecorder::new(RecorderConfig {
            out_dir: dir.clone(),
            timeline_events_path: Some(events_path.clone()),
            ..Default::default()
        });
        rec.register_device(DeviceMeta {
            handle: 0x100,
            name: "RTX 5070 Ti".into(),
            vendor_id: 0x10de,
            device_id: 0x2c05,
            driver_version: 1,
            driver_info: "610.74".into(),
            api_version: 0x0040_3000,
            checkpoints_enabled: true,
            device_fault_enabled: true,
            aftermath_enabled: false,
            memory_heaps: Vec::new(),
            memory_types: Vec::new(),
        });
        let _op = rec.record_op(0x100, 0x200, OpKind::Dispatch { groups: [16, 1, 1] });
        rec.on_queue_submit(0x100, 0x300, "vkQueueSubmit", &[0x200], 0);
        rec.on_queue_present(0x300, 1, 0);
        rec.flush_timeline();

        let report = rec.build_fault_report(
            0x100,
            "vkQueueSubmit",
            Some(0x300),
            &crate::report::RawDeviceFault::default(),
            &[],
        );
        assert!(report.fault_qpc > 0);
        assert!(report.qpc_freq_hz > 0);
        assert_eq!(report.recent_submits.len(), 1);
        assert!(report.recent_submits[0].ts_qpc > 0);

        let mut store = TimelineStore::create(&db_path).expect("create store");
        {
            let mut w = store.writer().expect("writer");
            let n1 = import_layer_events_jsonl(&events_path, &mut w).expect("import jsonl");
            assert!(
                n1 >= 4,
                "expected device+submit+flow+present events, got {n1}"
            );
            let n2 = export_fault_report_to_timeline(&report, &mut w).expect("export fault");
            assert!(n2 >= 4, "expected fault+submit+flows, got {n2}");
            w.commit().unwrap();
        }
        let page = store
            .query_bounded(
                "SELECT producer, category, name, ts_qpc FROM timeline_events ORDER BY ts_qpc",
                50,
                0,
            )
            .expect("query timeline_events");
        assert!(page.returned >= 4);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
