//! Universal raw-QPC SQLite timeline store (`occam-timeline`).
//!
//! Stores correlated events from every `occam` producer (`occam-pmu`, `occam-mem` ETW,
//! `occam-profile`, `occam-fault` / Vulkan layer, and future GPU/D3D/CUDA producers)
//! on one raw Windows QPC clock in four API-neutral tables:
//! `slices`, `instants`, `counters`, and `flows`.

pub mod clock;
pub mod correlate;
pub mod query;

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OpenFlags, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use clock::{
    ClockCalibrationMeta, ClockPair, NsToQpcCalibration, ms_to_qpc, ns_to_qpc, qpc_delta_to_ms,
    qpc_delta_to_ns, qpc_delta_to_us, qpc_freq, qpc_now, sample_clock_pair,
};
pub use correlate::link_vk_submits_to_etw_gpu;
pub use query::{
    CatalogSummary, CounterVocabRow, DEFAULT_SQL_LIMIT, EventVocabRow, ProducerRow, QueryPage,
    SchemaSummary, format_query_table, format_schema_text, inspect_schema, open_readonly,
    query_bounded,
};

/// SQLite `PRAGMA application_id` for `occam-timeline` (`"OCTL"`).
pub const TIMELINE_APPLICATION_ID: i64 = 1329812556;
pub const TIMELINE_SCHEMA_VERSION: i64 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProducerStatus {
    Active,
    Skipped,
    Partial,
    Error,
}

impl ProducerStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Skipped => "skipped",
            Self::Partial => "partial",
            Self::Error => "error",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowPhase {
    Start,
    Step,
    End,
}

impl FlowPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Step => "step",
            Self::End => "end",
        }
    }
}

#[derive(Clone, Debug)]
pub struct SliceEvent<'a> {
    pub producer: &'a str,
    pub category: &'a str,
    pub name: &'a str,
    pub pid: Option<u32>,
    pub tid: Option<u32>,
    pub track: Option<&'a str>,
    pub ts_qpc: i64,
    pub dur_qpc: i64,
    pub args: Option<&'a Value>,
}

#[derive(Clone, Debug)]
pub struct InstantEvent<'a> {
    pub producer: &'a str,
    pub category: &'a str,
    pub name: &'a str,
    pub pid: Option<u32>,
    pub tid: Option<u32>,
    pub ts_qpc: i64,
    pub args: Option<&'a Value>,
}

#[derive(Clone, Debug)]
pub struct CounterEvent<'a> {
    pub producer: &'a str,
    pub name: &'a str,
    pub pid: Option<u32>,
    pub tid: Option<u32>,
    pub ts_qpc: i64,
    pub value: f64,
    pub unit: Option<&'a str>,
    pub args: Option<&'a Value>,
}

#[derive(Clone, Debug)]
pub struct FlowEvent<'a> {
    pub producer: &'a str,
    pub category: &'a str,
    pub name: &'a str,
    pub flow_key: &'a str,
    pub phase: FlowPhase,
    pub pid: Option<u32>,
    pub tid: Option<u32>,
    pub ts_qpc: i64,
    pub ref_table: Option<&'a str>,
    pub ref_id: Option<i64>,
    pub args: Option<&'a Value>,
}

/// Handle to a SQLite `occam-timeline` store.
pub struct TimelineStore {
    pub db: Connection,
}

impl TimelineStore {
    /// Create (or overwrite) a new `occam-timeline` SQLite database initialized with WAL mode and schema.
    pub fn create(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create parent dir {}", parent.display()))?;
        }
        if path.exists() {
            std::fs::remove_file(path)
                .with_context(|| format!("remove existing store {}", path.display()))?;
        }
        let db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )
        .with_context(|| format!("create timeline store {}", path.display()))?;
        db.busy_timeout(Duration::from_secs(10))?;
        db.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA temp_store = MEMORY;
             BEGIN IMMEDIATE;",
        )?;
        db.execute_batch(include_str!("schema.sql"))?;
        db.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES('schema_version', ?1)",
            [TIMELINE_SCHEMA_VERSION.to_string()],
        )?;
        db.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES('qpc_freq_hz', ?1)",
            [qpc_freq().to_string()],
        )?;
        db.execute_batch("COMMIT;")?;
        Ok(Self { db })
    }

    /// Open an existing `occam-timeline` database read-write.
    pub fn open_rw(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_existing(path.as_ref(), OpenFlags::SQLITE_OPEN_READ_WRITE)
    }

    /// Open an existing `occam-timeline` database read-only.
    pub fn open_ro(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_existing(path.as_ref(), OpenFlags::SQLITE_OPEN_READ_ONLY)
    }

    fn open_existing(path: &Path, flags: OpenFlags) -> Result<Self> {
        let db = Connection::open_with_flags(path, flags)
            .with_context(|| format!("open timeline store {}", path.display()))?;
        db.busy_timeout(Duration::from_secs(10))?;
        let app: i64 = db.query_row("PRAGMA application_id", [], |r| r.get(0))?;
        let ver: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        ensure!(
            app == TIMELINE_APPLICATION_ID && ver == TIMELINE_SCHEMA_VERSION,
            "not an occam-timeline v{TIMELINE_SCHEMA_VERSION} database (app_id={app}, user_version={ver})"
        );
        Ok(Self { db })
    }

    /// Set a key/value entry in the `meta` table.
    pub fn set_meta(&self, key: &str, value: impl ToString) -> Result<()> {
        self.db.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES(?1, ?2)",
            params![key, value.to_string()],
        )?;
        Ok(())
    }

    /// Record or update a producer's status and event count.
    pub fn record_producer(
        &self,
        name: &str,
        status: ProducerStatus,
        detail: &str,
        event_count: u64,
    ) -> Result<()> {
        self.db.execute(
            "INSERT OR REPLACE INTO producers(name, status, detail, event_count) VALUES(?1, ?2, ?3, ?4)",
            params![name, status.as_str(), detail, event_count as i64],
        )?;
        Ok(())
    }

    /// Begin a batched writer transaction for high-throughput event ingestion.
    pub fn writer(&mut self) -> Result<TimelineWriter<'_>> {
        let tx = self.db.transaction()?;
        Ok(TimelineWriter { tx })
    }

    /// Run a bounded read-only SQL query against this timeline store.
    pub fn query_bounded(&self, sql: &str, limit: usize, offset: usize) -> Result<QueryPage> {
        query::query_bounded(&self.db, sql, limit, offset)
    }

    /// Inspect schema, metadata, producers, and row counts.
    pub fn inspect_schema(&self, path: &Path) -> Result<SchemaSummary> {
        query::inspect_schema(&self.db, path)
    }
}

/// Batched SQLite transaction writer for ingesting events from producers.
pub struct TimelineWriter<'conn> {
    tx: Transaction<'conn>,
}

impl<'conn> TimelineWriter<'conn> {
    pub fn set_meta(&mut self, key: &str, value: impl ToString) -> Result<()> {
        self.tx.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES(?1, ?2)",
            params![key, value.to_string()],
        )?;
        Ok(())
    }

    pub fn record_producer(
        &mut self,
        name: &str,
        status: ProducerStatus,
        detail: &str,
        event_count: u64,
    ) -> Result<()> {
        self.tx.execute(
            "INSERT OR REPLACE INTO producers(name, status, detail, event_count) VALUES(?1, ?2, ?3, ?4)",
            params![name, status.as_str(), detail, event_count as i64],
        )?;
        Ok(())
    }

    pub fn insert_slice(&mut self, ev: &SliceEvent<'_>) -> Result<i64> {
        let args_str = ev.args.map(Value::to_string);
        let mut stmt = self.tx.prepare_cached(
            "INSERT INTO slices(producer, category, name, pid, tid, track, ts_qpc, dur_qpc, args)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )?;
        stmt.execute(params![
            ev.producer,
            ev.category,
            ev.name,
            ev.pid.map(i64::from),
            ev.tid.map(i64::from),
            ev.track,
            ev.ts_qpc,
            ev.dur_qpc.max(0),
            args_str,
        ])?;
        Ok(self.tx.last_insert_rowid())
    }

    pub fn insert_instant(&mut self, ev: &InstantEvent<'_>) -> Result<i64> {
        let args_str = ev.args.map(Value::to_string);
        let mut stmt = self.tx.prepare_cached(
            "INSERT INTO instants(producer, category, name, pid, tid, ts_qpc, args)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?;
        stmt.execute(params![
            ev.producer,
            ev.category,
            ev.name,
            ev.pid.map(i64::from),
            ev.tid.map(i64::from),
            ev.ts_qpc,
            args_str,
        ])?;
        Ok(self.tx.last_insert_rowid())
    }

    pub fn insert_counter(&mut self, ev: &CounterEvent<'_>) -> Result<i64> {
        if !ev.value.is_finite() {
            return Ok(0);
        }
        let args_str = ev.args.map(Value::to_string);
        let mut stmt = self.tx.prepare_cached(
            "INSERT INTO counters(producer, name, pid, tid, ts_qpc, value, unit, args)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?;
        stmt.execute(params![
            ev.producer,
            ev.name,
            ev.pid.map(i64::from),
            ev.tid.map(i64::from),
            ev.ts_qpc,
            ev.value,
            ev.unit,
            args_str,
        ])?;
        Ok(self.tx.last_insert_rowid())
    }

    pub fn insert_flow(&mut self, ev: &FlowEvent<'_>) -> Result<i64> {
        let args_str = ev.args.map(Value::to_string);
        let mut stmt = self.tx.prepare_cached(
            "INSERT INTO flows(producer, category, name, flow_key, phase, pid, tid, ts_qpc, ref_table, ref_id, args)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        )?;
        stmt.execute(params![
            ev.producer,
            ev.category,
            ev.name,
            ev.flow_key,
            ev.phase.as_str(),
            ev.pid.map(i64::from),
            ev.tid.map(i64::from),
            ev.ts_qpc,
            ev.ref_table,
            ev.ref_id,
            args_str,
        ])?;
        Ok(self.tx.last_insert_rowid())
    }

    pub fn commit(self) -> Result<()> {
        self.tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn roundtrip_all_four_shapes_views_and_bounded_paging() {
        let dir = std::env::temp_dir().join(format!("occam_timeline_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let db_path = dir.join("test.sqlite");

        let mut store = TimelineStore::create(&db_path).expect("create timeline");
        let freq = qpc_freq();
        let t0 = qpc_now();
        let t1 = t0 + ms_to_qpc(10.0, freq);
        let t2 = t0 + ms_to_qpc(25.0, freq);

        {
            let mut w = store.writer().expect("writer");
            w.set_meta("start_qpc", t0).unwrap();
            w.set_meta("end_qpc", t2).unwrap();
            w.set_meta("target_pid", 4242).unwrap();

            let s_id = w
                .insert_slice(&SliceEvent {
                    producer: "etw_mem",
                    category: "gpu_busy",
                    name: "direct_queue",
                    pid: Some(4242),
                    tid: Some(100),
                    track: Some("ctx0/node0"),
                    ts_qpc: t0,
                    dur_qpc: ms_to_qpc(12.5, freq),
                    args: Some(&json!({"frame": 1})),
                })
                .unwrap();
            let i_id = w
                .insert_instant(&InstantEvent {
                    producer: "vk_fault",
                    category: "submit",
                    name: "vkQueueSubmit",
                    pid: Some(4242),
                    tid: Some(100),
                    ts_qpc: t0,
                    args: Some(&json!({"submit_id": 7, "op_count": 12})),
                })
                .unwrap();
            for k in 0..5 {
                w.insert_counter(&CounterEvent {
                    producer: "pmu_nvml",
                    name: "gpu.sm_util_pct",
                    pid: Some(4242),
                    tid: None,
                    ts_qpc: t0 + ms_to_qpc(k as f64 * 5.0, freq),
                    value: 60.0 + k as f64 * 5.0,
                    unit: Some("%"),
                    args: None,
                })
                .unwrap();
            }
            w.insert_flow(&FlowEvent {
                producer: "vk_fault",
                category: "submit",
                name: "vkQueueSubmit",
                flow_key: "submit:7",
                phase: FlowPhase::Start,
                pid: Some(4242),
                tid: Some(100),
                ts_qpc: t0,
                ref_table: Some("instants"),
                ref_id: Some(i_id),
                args: None,
            })
            .unwrap();
            w.insert_flow(&FlowEvent {
                producer: "etw_mem",
                category: "submit",
                name: "gpu_exec",
                flow_key: "submit:7",
                phase: FlowPhase::End,
                pid: Some(4242),
                tid: Some(100),
                ts_qpc: t1,
                ref_table: Some("slices"),
                ref_id: Some(s_id),
                args: None,
            })
            .unwrap();
            w.record_producer("pmu_nvml", ProducerStatus::Active, "NVML + DXGI", 5)
                .unwrap();
            w.record_producer("etw_mem", ProducerStatus::Skipped, "requires elevation", 0)
                .unwrap();
            w.commit().unwrap();
        }

        let ro = TimelineStore::open_ro(&db_path).expect("open ro");
        let schema = ro.inspect_schema(&db_path).expect("schema");
        assert!(schema.is_occam_timeline);
        assert_eq!(schema.producers.len(), 2);

        // Paged query over unified timeline_events view (1 slice + 1 instant + 5 counters + 2 flows = 9 rows)
        let page1 = ro
            .query_bounded(
                "SELECT shape, producer, name, t_ms FROM timeline_events ORDER BY ts_qpc, id",
                4,
                0,
            )
            .expect("page1");
        assert_eq!(page1.returned, 4);
        assert!(page1.has_more);
        assert_eq!(page1.next_offset, Some(4));

        let page2 = ro
            .query_bounded(
                "SELECT shape, producer, name, t_ms FROM timeline_events ORDER BY ts_qpc, id",
                4,
                4,
            )
            .expect("page2");
        assert_eq!(page2.returned, 4);
        assert!(page2.has_more);

        let page3 = ro
            .query_bounded(
                "SELECT shape, producer, name, t_ms FROM timeline_events ORDER BY ts_qpc, id",
                4,
                8,
            )
            .expect("page3");
        assert_eq!(page3.returned, 1);
        assert!(!page3.has_more);
        assert_eq!(page3.next_offset, None);

        // Write queries must be rejected
        assert!(ro.query_bounded("DELETE FROM slices", 10, 0).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clock_pair_calibration_anchors_precisely_without_teardown_bias() {
        let freq = 10_000_000u64; // 10 MHz (100 ns / tick)
        let start = ClockPair {
            qpc: 1_000_000,
            ext_ns: 5_000_000_000,
            half_bracket_qpc: 5, // 0.5 us
        };
        let end = ClockPair {
            qpc: 2_000_100, // +100.01 ms (+100 ppm drift)
            ext_ns: 5_100_000_000,
            half_bracket_qpc: 6,
        };
        let cal = NsToQpcCalibration::from_pair_endpoints(start, end, freq);
        assert!(cal.two_point);
        assert_eq!(cal.to_qpc(5_000_000_000), 1_000_000);
        assert_eq!(cal.to_qpc(5_100_000_000), 2_000_100);
        assert!((cal.drift_ppm.unwrap() - 100.0).abs() < 0.5);
        assert!(cal.uncertainty_us < 1.0);
    }

    #[test]
    fn links_vk_submit_slices_to_etw_gpu_busy_slices_and_populates_catalog() {
        let dir =
            std::env::temp_dir().join(format!("occam_timeline_corr_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let db_path = dir.join("corr.sqlite");
        let freq = 10_000_000u64; // 10 MHz
        let t0 = 5_000_000i64;

        let mut store = TimelineStore::create(&db_path).unwrap();
        {
            let mut w = store.writer().unwrap();
            w.set_meta("qpc_freq_hz", freq).unwrap();
            w.set_meta("start_qpc", t0).unwrap();
            w.set_meta("end_qpc", t0 + 100_000).unwrap();

            // CPU vkQueueSubmit slice spanning [t0 + 1000, t0 + 1500] (50 us)
            let vk_args = json!({"submit_id": 42, "op_count": 3, "queue": "0x1234", "result": 0});
            let vk_id = w
                .insert_slice(&SliceEvent {
                    producer: "vk_fault",
                    category: "vk_submit",
                    name: "vkQueueSubmit",
                    pid: Some(1111),
                    tid: Some(2222),
                    track: Some("0x1234"),
                    ts_qpc: t0 + 1000,
                    dur_qpc: 500,
                    args: Some(&vk_args),
                })
                .unwrap();
            w.insert_flow(&FlowEvent {
                producer: "vk_fault",
                category: "vk_submit",
                name: "submit_to_gpu",
                flow_key: "vk_submit:1111:42",
                phase: FlowPhase::Start,
                pid: Some(1111),
                tid: Some(2222),
                ts_qpc: t0 + 1000,
                ref_table: Some("slices"),
                ref_id: Some(vk_id),
                args: Some(&vk_args),
            })
            .unwrap();

            // Kernel DxgKrnl gpu_busy submitted inside that exact vkQueueSubmit call (at t0 + 1200)
            w.insert_slice(&SliceEvent {
                producer: "etw_mem",
                category: "gpu_busy",
                name: "ctx=0xabc/n0",
                pid: Some(1111),
                tid: Some(2222),
                track: Some("ctx=0xabc/n0"),
                ts_qpc: t0 + 1200,
                dur_qpc: 6500, // 0.65 ms GPU exec
                args: Some(&json!({"detail": "hwq_dma pf=42"})),
            })
            .unwrap();
            w.commit().unwrap();
        }

        let linked = link_vk_submits_to_etw_gpu(&mut store).unwrap();
        assert_eq!(linked, 1);

        let page = store
            .query_bounded(
                "SELECT submit_id, vk_api, op_count, gpu_track, gpu_dur_ms FROM vk_submit_gpu_exec",
                10,
                0,
            )
            .unwrap();
        assert_eq!(page.returned, 1);
        assert_eq!(page.rows[0][0], json!(42));
        assert_eq!(page.rows[0][1], json!("vkQueueSubmit"));
        assert_eq!(page.rows[0][2], json!(3));
        assert_eq!(page.rows[0][3], json!("ctx=0xabc/n0"));

        let schema = store.inspect_schema(&db_path).unwrap();
        let cat = schema.catalog.as_ref().expect("catalog populated");
        assert!(
            cat.slices
                .iter()
                .any(|r| r.producer == "vk_fault" && r.name == "vkQueueSubmit")
        );
        assert!(
            cat.flows
                .iter()
                .any(|r| r.producer == "correlator" && r.name == "submit_to_gpu:end")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
