//! Nsight Systems (`nsys export --type sqlite`) SQLite summarizer (`occam-nsys`).
//!
//! Summarizes `GPU_METRICS`, `VULKAN_API`, `VULKAN_MEMORY`, `CUPTI_ACTIVITY_KIND_KERNEL`,
//! `CUPTI_ACTIVITY_KIND_MEMCPY`, and `NVTX_EVENTS` into concise text or JSON without
//! needing throwaway Python `sqlite3` scripts.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MetricStats {
    pub metric_id: i64,
    pub name: String,
    pub samples: usize,
    pub min: f64,
    pub avg: f64,
    pub p50: f64,
    pub p95: f64,
    pub max: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TopCall {
    pub name: String,
    pub count: u64,
    pub total_ms: f64,
    pub avg_us: f64,
    pub max_ms: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VramBucket {
    pub label: String,
    pub count: u64,
    pub total_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VramSummary {
    pub source_table: String,
    pub event_count: u64,
    pub total_bytes: u64,
    pub peak_bytes: u64,
    pub histogram: Vec<VramBucket>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NsysSummary {
    pub path: String,
    pub tables: Vec<String>,
    pub gpus: Vec<String>,
    pub gpu_metrics: Vec<MetricStats>,
    pub highlights: BTreeMap<String, f64>,
    pub top_kernels: Vec<TopCall>,
    pub top_vulkan_api: Vec<TopCall>,
    pub top_nvtx: Vec<TopCall>,
    pub vram: Option<VramSummary>,
}

pub fn summarize_sqlite(path: impl AsRef<Path>, top_n: usize) -> Result<NsysSummary> {
    let path = path.as_ref();
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("failed to open Nsight SQLite DB {}", path.display()))?;
    summarize_connection(&conn, &path.display().to_string(), top_n.max(1))
}

pub fn summarize_connection(conn: &Connection, label: &str, top_n: usize) -> Result<NsysSummary> {
    let tables = list_tables(conn)?;
    let table_set: HashSet<&str> = tables.iter().map(String::as_str).collect();
    let strings = load_string_ids(conn, &table_set);

    let gpus = query_gpus(conn, &table_set);
    let gpu_metrics = query_gpu_metrics(conn, &table_set);
    let highlights = extract_metric_highlights(&gpu_metrics);
    let top_kernels = query_top_kernels(conn, &table_set, &strings, top_n);
    let top_vulkan_api = query_top_vulkan_api(conn, &table_set, &strings, top_n);
    let top_nvtx = query_top_nvtx(conn, &table_set, &strings, top_n);
    let vram = query_vram_summary(conn, &table_set);

    Ok(NsysSummary {
        path: label.to_string(),
        tables,
        gpus,
        gpu_metrics,
        highlights,
        top_kernels,
        top_vulkan_api,
        top_nvtx,
        vram,
    })
}

pub fn format_summary(s: &NsysSummary) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let _ = writeln!(
        &mut out,
        "OCCAM NSYS | {} | tables={} | gpus={}",
        s.path,
        s.tables.len(),
        if s.gpus.is_empty() {
            "<none>".to_string()
        } else {
            s.gpus.join(", ")
        }
    );

    if !s.highlights.is_empty() {
        let _ = writeln!(&mut out, "\nHIGHLIGHTS (avg):");
        for (k, v) in &s.highlights {
            let _ = writeln!(&mut out, "  {k:<32} {v:8.2}");
        }
    }

    if !s.gpu_metrics.is_empty() {
        let _ = writeln!(&mut out, "\nGPU METRICS ({} series):", s.gpu_metrics.len());
        for m in s.gpu_metrics.iter().take(20) {
            let _ = writeln!(
                &mut out,
                "  {:<36} avg={:7.2} p50={:7.2} p95={:7.2} max={:7.2} (n={})",
                m.name, m.avg, m.p50, m.p95, m.max, m.samples
            );
        }
    }

    if let Some(ref v) = s.vram {
        let mib = |b: u64| b as f64 / (1024.0 * 1024.0);
        let _ = writeln!(
            &mut out,
            "\nVRAM ({}): events={} total={:.2}MiB peak={:.2}MiB",
            v.source_table,
            v.event_count,
            mib(v.total_bytes),
            mib(v.peak_bytes)
        );
        for b in &v.histogram {
            if b.count > 0 {
                let _ = writeln!(
                    &mut out,
                    "  {:<12} count={:<8} total={:.2}MiB",
                    b.label,
                    b.count,
                    mib(b.total_bytes)
                );
            }
        }
    }

    if !s.top_kernels.is_empty() {
        let _ = writeln!(&mut out, "\nTOP KERNELS / DISPATCHES:");
        for row in &s.top_kernels {
            let _ = writeln!(
                &mut out,
                "  {:9.3}ms  n={:<7} avg={:8.2}us max={:8.3}ms  {}",
                row.total_ms, row.count, row.avg_us, row.max_ms, row.name
            );
        }
    }

    if !s.top_vulkan_api.is_empty() {
        let _ = writeln!(&mut out, "\nTOP VULKAN API:");
        for row in &s.top_vulkan_api {
            let _ = writeln!(
                &mut out,
                "  {:9.3}ms  n={:<7} avg={:8.2}us max={:8.3}ms  {}",
                row.total_ms, row.count, row.avg_us, row.max_ms, row.name
            );
        }
    }

    if !s.top_nvtx.is_empty() {
        let _ = writeln!(&mut out, "\nTOP NVTX RANGES:");
        for row in &s.top_nvtx {
            let _ = writeln!(
                &mut out,
                "  {:9.3}ms  n={:<7} avg={:8.2}us max={:8.3}ms  {}",
                row.total_ms, row.count, row.avg_us, row.max_ms, row.name
            );
        }
    }

    out
}

fn list_tables(conn: &Connection) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT name FROM sqlite_master WHERE type IN ('table', 'view') ORDER BY name",
    )?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn table_columns(conn: &Connection, table: &str) -> HashSet<String> {
    let sql = format!("PRAGMA table_info(\"{}\")", table.replace('"', "\"\""));
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return HashSet::new();
    };
    let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(1)) else {
        return HashSet::new();
    };
    rows.filter_map(std::result::Result::ok).collect()
}

fn load_string_ids(conn: &Connection, tables: &HashSet<&str>) -> HashMap<i64, String> {
    let mut map = HashMap::new();
    if !tables.contains("StringIds") {
        return map;
    }
    if let Ok(mut stmt) = conn.prepare("SELECT id, value FROM StringIds") {
        if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))) {
            for (id, val) in rows.flatten() {
                map.insert(id, val);
            }
        }
    }
    map
}

fn query_gpus(conn: &Connection, tables: &HashSet<&str>) -> Vec<String> {
    if !tables.contains("TARGET_INFO_GPU") {
        return Vec::new();
    }
    let cols = table_columns(conn, "TARGET_INFO_GPU");
    let col = if cols.contains("name") {
        "name"
    } else if cols.contains("chipName") {
        "chipName"
    } else {
        return Vec::new();
    };
    let sql = format!("SELECT DISTINCT {col} FROM TARGET_INFO_GPU WHERE {col} IS NOT NULL");
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return Vec::new();
    };
    let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) else {
        return Vec::new();
    };
    rows.flatten().collect()
}

fn query_gpu_metrics(conn: &Connection, tables: &HashSet<&str>) -> Vec<MetricStats> {
    if !tables.contains("GPU_METRICS") {
        return Vec::new();
    }
    let mut names: HashMap<i64, String> = HashMap::new();
    if tables.contains("TARGET_INFO_GPU_METRICS") {
        let cols = table_columns(conn, "TARGET_INFO_GPU_METRICS");
        let name_col = if cols.contains("metricName") {
            Some("metricName")
        } else if cols.contains("name") {
            Some("name")
        } else {
            None
        };
        if let Some(nc) = name_col {
            let sql = format!("SELECT metricId, {nc} FROM TARGET_INFO_GPU_METRICS");
            if let Ok(mut stmt) = conn.prepare(&sql) {
                if let Ok(rows) =
                    stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
                {
                    for (id, name) in rows.flatten() {
                        names.insert(id, name);
                    }
                }
            }
        }
    }

    let mut series: BTreeMap<i64, Vec<f64>> = BTreeMap::new();
    if let Ok(mut stmt) = conn.prepare("SELECT metricId, value FROM GPU_METRICS") {
        if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, f64>(1)?))) {
            for (id, val) in rows.flatten() {
                if val.is_finite() {
                    series.entry(id).or_default().push(val);
                }
            }
        }
    }

    let mut out = Vec::new();
    for (id, mut vals) in series {
        if vals.is_empty() {
            continue;
        }
        vals.sort_by(|a, b| a.total_cmp(b));
        let n = vals.len();
        let sum: f64 = vals.iter().sum();
        let avg = sum / n as f64;
        let min = vals[0];
        let max = vals[n - 1];
        let p50 = vals[n / 2];
        let p95 = vals[((n as f64 * 0.95) as usize).min(n - 1)];
        let name = names
            .get(&id)
            .cloned()
            .unwrap_or_else(|| format!("metric_{id}"));
        out.push(MetricStats {
            metric_id: id,
            name,
            samples: n,
            min: round2(min),
            avg: round2(avg),
            p50: round2(p50),
            p95: round2(p95),
            max: round2(max),
        });
    }
    out.sort_by(|a, b| b.avg.total_cmp(&a.avg));
    out
}

fn extract_metric_highlights(metrics: &[MetricStats]) -> BTreeMap<String, f64> {
    let mut map = BTreeMap::new();
    for m in metrics {
        let lower = m.name.to_ascii_lowercase();
        if lower.contains("gr active")
            || lower.contains("sm active")
            || lower.contains("dram")
            || lower.contains("pcie")
            || lower.contains("compute")
            || lower.contains("tensor")
        {
            map.insert(m.name.clone(), m.avg);
        }
    }
    map
}

fn query_top_kernels(
    conn: &Connection,
    tables: &HashSet<&str>,
    strings: &HashMap<i64, String>,
    top_n: usize,
) -> Vec<TopCall> {
    for table in [
        "CUPTI_ACTIVITY_KIND_KERNEL",
        "VULKAN_GPU_WORKLOAD",
        "DX12_GPU_WORKLOAD",
    ] {
        if !tables.contains(table) {
            continue;
        }
        let cols = table_columns(conn, table);
        let name_col = if cols.contains("shortName") {
            "shortName"
        } else if cols.contains("demangledName") {
            "demangledName"
        } else if cols.contains("nameId") {
            "nameId"
        } else if cols.contains("name") {
            "name"
        } else {
            continue;
        };
        if !cols.contains("start") || !cols.contains("end") {
            continue;
        }
        let rows = query_top_spans(conn, table, name_col, strings, top_n);
        if !rows.is_empty() {
            return rows;
        }
    }
    Vec::new()
}

fn query_top_vulkan_api(
    conn: &Connection,
    tables: &HashSet<&str>,
    strings: &HashMap<i64, String>,
    top_n: usize,
) -> Vec<TopCall> {
    if !tables.contains("VULKAN_API") {
        return Vec::new();
    }
    let cols = table_columns(conn, "VULKAN_API");
    let name_col = if cols.contains("nameId") {
        "nameId"
    } else if cols.contains("name") {
        "name"
    } else {
        return Vec::new();
    };
    if !cols.contains("start") || !cols.contains("end") {
        return Vec::new();
    }
    query_top_spans(conn, "VULKAN_API", name_col, strings, top_n)
}

fn query_top_nvtx(
    conn: &Connection,
    tables: &HashSet<&str>,
    strings: &HashMap<i64, String>,
    top_n: usize,
) -> Vec<TopCall> {
    if !tables.contains("NVTX_EVENTS") {
        return Vec::new();
    }
    let cols = table_columns(conn, "NVTX_EVENTS");
    let name_col = if cols.contains("text") {
        "text"
    } else if cols.contains("textId") {
        "textId"
    } else {
        return Vec::new();
    };
    if !cols.contains("start") || !cols.contains("end") {
        return Vec::new();
    }
    query_top_spans(conn, "NVTX_EVENTS", name_col, strings, top_n)
}

fn query_top_spans(
    conn: &Connection,
    table: &str,
    name_col: &str,
    strings: &HashMap<i64, String>,
    top_n: usize,
) -> Vec<TopCall> {
    let sql = format!(
        "SELECT {name_col}, COUNT(*), SUM(MAX(0, end - start)), MAX(MAX(0, end - start)) \
         FROM \"{table}\" WHERE end IS NOT NULL AND start IS NOT NULL \
         GROUP BY {name_col} ORDER BY SUM(MAX(0, end - start)) DESC LIMIT {top_n}"
    );
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return Vec::new();
    };
    let Ok(rows) = stmt.query_map([], |r| {
        let name = match r.get_ref(0)? {
            rusqlite::types::ValueRef::Integer(id) => strings
                .get(&id)
                .cloned()
                .unwrap_or_else(|| format!("str#{id}")),
            rusqlite::types::ValueRef::Text(bytes) => {
                String::from_utf8_lossy(bytes).into_owned()
            }
            _ => "<null>".to_string(),
        };
        let count = r.get::<_, i64>(1)?.max(0) as u64;
        let total_ns = r.get::<_, i64>(2)?.max(0) as f64;
        let max_ns = r.get::<_, i64>(3)?.max(0) as f64;
        Ok(TopCall {
            name,
            count,
            total_ms: round3(total_ns / 1_000_000.0),
            avg_us: if count > 0 {
                round2((total_ns / count as f64) / 1_000.0)
            } else {
                0.0
            },
            max_ms: round3(max_ns / 1_000_000.0),
        })
    }) else {
        return Vec::new();
    };
    rows.flatten().collect()
}

fn query_vram_summary(conn: &Connection, tables: &HashSet<&str>) -> Option<VramSummary> {
    let candidates = [
        ("VULKAN_MEMORY", "size"),
        ("CUPTI_ACTIVITY_KIND_MEMORY", "bytes"),
        ("CUPTI_ACTIVITY_KIND_MEMCPY", "bytes"),
    ];
    for (table, size_col) in candidates {
        if !tables.contains(table) {
            continue;
        }
        let cols = table_columns(conn, table);
        let col = if cols.contains(size_col) {
            size_col
        } else if cols.contains("allocationSize") {
            "allocationSize"
        } else if cols.contains("bytes") {
            "bytes"
        } else {
            continue;
        };
        let sql = format!("SELECT {col} FROM \"{table}\" WHERE {col} IS NOT NULL");
        let Ok(mut stmt) = conn.prepare(&sql) else {
            continue;
        };
        let Ok(rows) = stmt.query_map([], |r| r.get::<_, i64>(0)) else {
            continue;
        };

        let mut buckets = [
            ("<64KiB", 0u64, 0u64),
            ("64KiB-1MiB", 0, 0),
            ("1-16MiB", 0, 0),
            ("16-64MiB", 0, 0),
            ("64-256MiB", 0, 0),
            (">=256MiB", 0, 0),
        ];
        let mut count = 0u64;
        let mut total = 0u64;
        let mut peak = 0u64;
        for sz in rows.flatten() {
            let b = sz.max(0) as u64;
            count += 1;
            total = total.saturating_add(b);
            peak = peak.max(b);
            let idx = if b < 64 * 1024 {
                0
            } else if b < 1024 * 1024 {
                1
            } else if b < 16 * 1024 * 1024 {
                2
            } else if b < 64 * 1024 * 1024 {
                3
            } else if b < 256 * 1024 * 1024 {
                4
            } else {
                5
            };
            buckets[idx].1 += 1;
            buckets[idx].2 = buckets[idx].2.saturating_add(b);
        }
        return Some(VramSummary {
            source_table: table.to_string(),
            event_count: count,
            total_bytes: total,
            peak_bytes: peak,
            histogram: buckets
                .into_iter()
                .map(|(label, count, total_bytes)| VramBucket {
                    label: label.to_string(),
                    count,
                    total_bytes,
                })
                .collect(),
        });
    }
    None
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarizes_synthetic_nsys_sqlite() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "
            CREATE TABLE StringIds (id INTEGER PRIMARY KEY, value TEXT);
            INSERT INTO StringIds VALUES (1, 'vkQueueSubmit'), (2, 'vkCmdDispatch'), (3, 'shadow_pass_cs');
            CREATE TABLE TARGET_INFO_GPU (id INTEGER, name TEXT);
            INSERT INTO TARGET_INFO_GPU VALUES (0, 'NVIDIA GeForce RTX 5070 Ti');
            CREATE TABLE TARGET_INFO_GPU_METRICS (metricId INTEGER, metricName TEXT);
            INSERT INTO TARGET_INFO_GPU_METRICS VALUES (10, 'GR Active [%]'), (11, 'DRAM Read Bandwidth [%]');
            CREATE TABLE GPU_METRICS (metricId INTEGER, value REAL);
            INSERT INTO GPU_METRICS VALUES (10, 50.0), (10, 80.0), (10, 95.0), (11, 20.0), (11, 40.0);
            CREATE TABLE VULKAN_API (nameId INTEGER, start INTEGER, end INTEGER);
            INSERT INTO VULKAN_API VALUES (1, 0, 2000000), (1, 3000000, 6000000), (2, 1000, 5000);
            CREATE TABLE CUPTI_ACTIVITY_KIND_KERNEL (shortName INTEGER, start INTEGER, end INTEGER);
            INSERT INTO CUPTI_ACTIVITY_KIND_KERNEL VALUES (3, 100, 5000100);
            CREATE TABLE VULKAN_MEMORY (size INTEGER);
            INSERT INTO VULKAN_MEMORY VALUES (4096), (2097152), (134217728);
            ",
        )
        .unwrap();

        let rep = summarize_connection(&conn, "synthetic.sqlite", 10).unwrap();
        assert_eq!(rep.gpus, vec!["NVIDIA GeForce RTX 5070 Ti"]);
        assert_eq!(rep.gpu_metrics.len(), 2);
        assert!(rep.highlights.contains_key("GR Active [%]"));
        assert_eq!(rep.top_vulkan_api[0].name, "vkQueueSubmit");
        assert_eq!(rep.top_vulkan_api[0].count, 2);
        assert_eq!(rep.top_kernels[0].name, "shadow_pass_cs");
        let vram = rep.vram.as_ref().unwrap();
        assert_eq!(vram.event_count, 3);
        assert_eq!(vram.peak_bytes, 134_217_728);
    }
}
