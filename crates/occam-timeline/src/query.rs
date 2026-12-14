//! Bounded read-only SQL execution and schema inspection for agent-safe queries.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OpenFlags, types::ValueRef};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const DEFAULT_SQL_LIMIT: usize = 50;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QueryPage {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
    pub offset: usize,
    pub limit: usize,
    pub returned: usize,
    pub has_more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<usize>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ColumnInfo {
    pub name: String,
    pub col_type: String,
    pub not_null: bool,
    pub pk: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TableInfo {
    pub name: String,
    pub row_count: i64,
    pub columns: Vec<ColumnInfo>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ViewInfo {
    pub name: String,
    pub columns: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProducerRow {
    pub name: String,
    pub status: String,
    pub detail: String,
    pub event_count: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EventVocabRow {
    pub producer: String,
    pub category: String,
    pub name: String,
    pub count: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CounterVocabRow {
    pub producer: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    pub count: i64,
    pub min: f64,
    pub avg: f64,
    pub max: f64,
}

/// Precomputed vocabulary catalog so agents know every available category, event name,
/// and counter series from `occam schema` without running extra `SELECT DISTINCT` queries.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CatalogSummary {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slices: Vec<EventVocabRow>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub slices_more: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub instants: Vec<EventVocabRow>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub instants_more: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub counters: Vec<CounterVocabRow>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub counters_more: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flows: Vec<EventVocabRow>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub flows_more: usize,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SchemaSummary {
    pub path: String,
    pub application_id: i64,
    pub user_version: i64,
    pub is_occam_timeline: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub meta: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub producers: Vec<ProducerRow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog: Option<CatalogSummary>,
    pub tables: Vec<TableInfo>,
    pub views: Vec<ViewInfo>,
    pub indexes: Vec<String>,
}

/// Open any SQLite database read-only with a generous busy timeout.
pub fn open_readonly(path: &Path) -> Result<Connection> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("failed to open SQLite store {}", path.display()))?;
    db.busy_timeout(std::time::Duration::from_secs(10))?;
    Ok(db)
}

/// Execute a read-only SQL query with bounded paging (`limit` + `offset`).
/// Works with arbitrary read-only SQL (SELECT, WITH CTEs, PRAGMA, EXPLAIN) without rewriting the query.
pub fn query_bounded(db: &Connection, sql: &str, limit: usize, offset: usize) -> Result<QueryPage> {
    let mut stmt = db
        .prepare(sql)
        .with_context(|| "failed to prepare SQL query")?;
    ensure!(
        stmt.readonly(),
        "occam sql only allows read-only statements (SELECT / WITH / PRAGMA / EXPLAIN)"
    );
    let columns: Vec<String> = stmt.column_names().map(str::to_owned).collect();
    let mut cursor = stmt.query([])?;

    let mut skipped = 0usize;
    while skipped < offset {
        if cursor.next()?.is_none() {
            return Ok(QueryPage {
                columns,
                rows: Vec::new(),
                offset,
                limit,
                returned: 0,
                has_more: false,
                next_offset: None,
            });
        }
        skipped += 1;
    }

    let cap = limit.min(10_000);
    let mut rows = Vec::with_capacity(cap.min(256));
    let mut has_more = false;
    while let Some(row) = cursor.next()? {
        if rows.len() >= limit {
            has_more = true;
            break;
        }
        let mut vals = Vec::with_capacity(columns.len());
        for i in 0..columns.len() {
            let v = match row.get_ref(i)? {
                ValueRef::Null => Value::Null,
                ValueRef::Integer(x) => json!(x),
                ValueRef::Real(x) => json!(x),
                ValueRef::Text(x) => json!(String::from_utf8_lossy(x)),
                ValueRef::Blob(x) => json!(format!("<blob {}B>", x.len())),
            };
            vals.push(v);
        }
        rows.push(vals);
    }

    let returned = rows.len();
    let next_offset = if has_more {
        Some(offset.saturating_add(returned))
    } else {
        None
    };
    Ok(QueryPage {
        columns,
        rows,
        offset,
        limit,
        returned,
        has_more,
        next_offset,
    })
}

fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// Inspect tables, columns, row counts, views, indexes, and (if present) `meta` / `producers`.
pub fn inspect_schema(db: &Connection, path: &Path) -> Result<SchemaSummary> {
    let application_id: i64 = db.query_row("PRAGMA application_id", [], |r| r.get(0))?;
    let user_version: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let is_occam_timeline = application_id == crate::TIMELINE_APPLICATION_ID;

    let mut table_names = Vec::new();
    {
        let mut stmt = db.prepare(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for r in rows {
            table_names.push(r?);
        }
    }

    let mut tables = Vec::with_capacity(table_names.len());
    for name in &table_names {
        let q = quote_ident(name);
        let row_count: i64 = db
            .query_row(&format!("SELECT COUNT(*) FROM {q}"), [], |r| r.get(0))
            .unwrap_or(0);
        let mut columns = Vec::new();
        let mut cstmt = db.prepare(&format!("PRAGMA table_info({q})"))?;
        let crows = cstmt.query_map([], |r| {
            Ok(ColumnInfo {
                name: r.get(1)?,
                col_type: r.get(2)?,
                not_null: r.get::<_, i64>(3)? != 0,
                pk: r.get::<_, i64>(5)? != 0,
            })
        })?;
        for c in crows {
            columns.push(c?);
        }
        tables.push(TableInfo {
            name: name.clone(),
            row_count,
            columns,
        });
    }

    let mut view_names = Vec::new();
    {
        let mut stmt =
            db.prepare("SELECT name FROM sqlite_master WHERE type='view' ORDER BY name")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for r in rows {
            view_names.push(r?);
        }
    }
    let mut views = Vec::with_capacity(view_names.len());
    for name in view_names {
        let q = quote_ident(&name);
        let mut columns = Vec::new();
        if let Ok(mut cstmt) = db.prepare(&format!("PRAGMA table_info({q})"))
            && let Ok(crows) = cstmt.query_map([], |r| r.get::<_, String>(1))
        {
            for c in crows.flatten() {
                columns.push(c);
            }
        }
        views.push(ViewInfo { name, columns });
    }

    let mut indexes = Vec::new();
    {
        let mut stmt = db.prepare(
            "SELECT name FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for r in rows {
            indexes.push(r?);
        }
    }

    let mut meta = BTreeMap::new();
    if table_names.iter().any(|t| t == "meta")
        && let Ok(mut stmt) = db.prepare("SELECT key, value FROM meta ORDER BY key")
        && let Ok(rows) =
            stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
    {
        for r in rows.flatten() {
            meta.insert(r.0, r.1);
        }
    }

    let mut producers = Vec::new();
    if table_names.iter().any(|t| t == "producers")
        && let Ok(mut stmt) =
            db.prepare("SELECT name, status, detail, event_count FROM producers ORDER BY name")
        && let Ok(rows) = stmt.query_map([], |r| {
            Ok(ProducerRow {
                name: r.get(0)?,
                status: r.get(1)?,
                detail: r.get(2)?,
                event_count: r.get(3)?,
            })
        })
    {
        for r in rows.flatten() {
            producers.push(r);
        }
    }

    let catalog = if is_occam_timeline {
        Some(build_catalog(db))
    } else {
        None
    };

    Ok(SchemaSummary {
        path: path.display().to_string(),
        application_id,
        user_version,
        is_occam_timeline,
        meta,
        producers,
        catalog,
        tables,
        views,
        indexes,
    })
}

fn build_catalog(db: &Connection) -> CatalogSummary {
    const MAX_VOCAB_ROWS: usize = 25;
    let query_vocab = |sql: &str| -> (Vec<EventVocabRow>, usize) {
        let mut rows_out = Vec::new();
        let mut extra = 0usize;
        if let Ok(mut stmt) = db.prepare(sql)
            && let Ok(rows) = stmt.query_map([], |r| {
                Ok(EventVocabRow {
                    producer: r.get(0)?,
                    category: r.get(1)?,
                    name: r.get(2)?,
                    count: r.get(3)?,
                })
            })
        {
            for r in rows.flatten() {
                if rows_out.len() < MAX_VOCAB_ROWS {
                    rows_out.push(r);
                } else {
                    extra += 1;
                }
            }
        }
        (rows_out, extra)
    };

    let (slices, slices_more) = query_vocab(
        "SELECT producer, category, name, COUNT(*) AS n
         FROM slices
         GROUP BY producer, category, name
         ORDER BY producer, category, n DESC, name",
    );
    // Group high-cardinality instant categories (like per-symbol cpu_profile) cleanly by showing
    // top entries per table while reporting exact remaining unique count.
    let (instants, instants_more) = query_vocab(
        "SELECT producer, category,
                CASE WHEN producer = 'cpu_profile' THEN '<symbolized_frames>' ELSE name END AS vname,
                COUNT(*) AS n
         FROM instants
         GROUP BY producer, category, vname
         ORDER BY producer, category, n DESC, vname",
    );
    let (flows, flows_more) = query_vocab(
        "SELECT producer, category, name || ':' || phase, COUNT(*) AS n
         FROM flows
         GROUP BY producer, category, name, phase
         ORDER BY producer, category, n DESC, name, phase",
    );

    let mut counters = Vec::new();
    let mut counters_more = 0usize;
    if let Ok(mut stmt) = db.prepare(
        "SELECT producer, name, unit, COUNT(*), MIN(value), AVG(value), MAX(value)
         FROM counters
         GROUP BY producer, name, unit
         ORDER BY producer, name",
    ) && let Ok(rows) = stmt.query_map([], |r| {
        Ok(CounterVocabRow {
            producer: r.get(0)?,
            name: r.get(1)?,
            unit: r.get(2)?,
            count: r.get(3)?,
            min: r.get(4)?,
            avg: r.get(5)?,
            max: r.get(6)?,
        })
    }) {
        for r in rows.flatten() {
            if counters.len() < 40 {
                counters.push(r);
            } else {
                counters_more += 1;
            }
        }
    }

    CatalogSummary {
        slices,
        slices_more,
        instants,
        instants_more,
        counters,
        counters_more,
        flows,
        flows_more,
    }
}

/// Format a `QueryPage` as a compact, fixed-width terminal table with paging footer.
pub fn format_query_table(page: &QueryPage) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    if page.columns.is_empty() {
        let _ = writeln!(&mut out, "(0 columns)");
        return out;
    }

    let stringify = |v: &Value| -> String {
        match v {
            Value::Null => "NULL".to_string(),
            Value::String(s) => {
                if s.len() > 120 {
                    format!("{}...", &s[..117])
                } else {
                    s.clone()
                }
            }
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            other => {
                let s = other.to_string();
                if s.len() > 120 {
                    format!("{}...", &s[..117])
                } else {
                    s
                }
            }
        }
    };

    let str_rows: Vec<Vec<String>> = page
        .rows
        .iter()
        .map(|r| r.iter().map(stringify).collect())
        .collect();

    let mut widths: Vec<usize> = page.columns.iter().map(|c| c.len()).collect();
    for r in &str_rows {
        for (i, cell) in r.iter().enumerate() {
            if let Some(w) = widths.get_mut(i) {
                *w = (*w).max(cell.len());
            }
        }
    }

    for (i, col) in page.columns.iter().enumerate() {
        if i > 0 {
            out.push_str(" | ");
        }
        let _ = write!(&mut out, "{:width$}", col, width = widths[i]);
    }
    out.push('\n');
    for (i, w) in widths.iter().enumerate() {
        if i > 0 {
            out.push_str("-+-");
        }
        for _ in 0..*w {
            out.push('-');
        }
    }
    out.push('\n');

    for r in &str_rows {
        for (i, cell) in r.iter().enumerate() {
            if i > 0 {
                out.push_str(" | ");
            }
            let _ = write!(&mut out, "{:width$}", cell, width = widths[i]);
        }
        out.push('\n');
    }

    let end_idx = page.offset + page.returned;
    if page.has_more {
        let _ = writeln!(
            &mut out,
            "-- showing rows {}..{} (limit={}, has_more=true; pass --offset {} --limit {} for next page)",
            page.offset,
            end_idx,
            page.limit,
            page.next_offset.unwrap_or(end_idx),
            page.limit
        );
    } else {
        let _ = writeln!(
            &mut out,
            "-- showing {} row(s) (offset={}, has_more=false)",
            page.returned, page.offset
        );
    }
    out
}

/// Format a `SchemaSummary` as concise terminal text.
pub fn format_schema_text(schema: &SchemaSummary) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let kind = if schema.is_occam_timeline {
        "occam-timeline"
    } else {
        "sqlite"
    };
    let _ = writeln!(
        &mut out,
        "SCHEMA | {} | type={} (app_id={}, v={})",
        schema.path, kind, schema.application_id, schema.user_version
    );

    if !schema.meta.is_empty() {
        let _ = writeln!(&mut out, "\nMETA:");
        for (k, v) in &schema.meta {
            let _ = writeln!(&mut out, "  {k} = {v}");
        }
    }

    if !schema.producers.is_empty() {
        let _ = writeln!(&mut out, "\nPRODUCERS:");
        for p in &schema.producers {
            if p.detail.is_empty() {
                let _ = writeln!(
                    &mut out,
                    "  {:<14} {:<8} events={}",
                    p.name, p.status, p.event_count
                );
            } else {
                let _ = writeln!(
                    &mut out,
                    "  {:<14} {:<8} events={:<8} {}",
                    p.name, p.status, p.event_count, p.detail
                );
            }
        }
    }

    if let Some(ref cat) = schema.catalog {
        let _ = writeln!(&mut out, "\nCATALOG (vocabulary):");
        if !cat.slices.is_empty() {
            let _ = writeln!(&mut out, "  slices:");
            for r in &cat.slices {
                let _ = writeln!(
                    &mut out,
                    "    {:<12} {:<14} {:<30} n={}",
                    r.producer, r.category, r.name, r.count
                );
            }
            if cat.slices_more > 0 {
                let _ = writeln!(
                    &mut out,
                    "    ... (+{} more distinct slice names)",
                    cat.slices_more
                );
            }
        }
        if !cat.instants.is_empty() {
            let _ = writeln!(&mut out, "  instants:");
            for r in &cat.instants {
                let _ = writeln!(
                    &mut out,
                    "    {:<12} {:<14} {:<30} n={}",
                    r.producer, r.category, r.name, r.count
                );
            }
            if cat.instants_more > 0 {
                let _ = writeln!(
                    &mut out,
                    "    ... (+{} more distinct instant names)",
                    cat.instants_more
                );
            }
        }
        if !cat.counters.is_empty() {
            let _ = writeln!(&mut out, "  counters:");
            for r in &cat.counters {
                let unit = r.unit.as_deref().unwrap_or("");
                let _ = writeln!(
                    &mut out,
                    "    {:<12} {:<30} {:<8} n={:<6} min={:.2} avg={:.2} max={:.2}",
                    r.producer, r.name, unit, r.count, r.min, r.avg, r.max
                );
            }
            if cat.counters_more > 0 {
                let _ = writeln!(
                    &mut out,
                    "    ... (+{} more distinct counters)",
                    cat.counters_more
                );
            }
        }
        if !cat.flows.is_empty() {
            let _ = writeln!(&mut out, "  flows:");
            for r in &cat.flows {
                let _ = writeln!(
                    &mut out,
                    "    {:<12} {:<14} {:<30} n={}",
                    r.producer, r.category, r.name, r.count
                );
            }
            if cat.flows_more > 0 {
                let _ = writeln!(
                    &mut out,
                    "    ... (+{} more distinct flow kinds)",
                    cat.flows_more
                );
            }
        }
    }

    let _ = writeln!(&mut out, "\nTABLES:");
    for t in &schema.tables {
        let cols: Vec<String> = t
            .columns
            .iter()
            .map(|c| {
                let ty = if c.col_type.is_empty() {
                    "ANY"
                } else {
                    &c.col_type
                };
                if c.pk {
                    format!("{}:{ty}*", c.name)
                } else {
                    format!("{}:{ty}", c.name)
                }
            })
            .collect();
        let _ = writeln!(
            &mut out,
            "  {:<18} ({:>8} rows)  {}",
            t.name,
            t.row_count,
            cols.join(", ")
        );
    }

    if !schema.views.is_empty() {
        let _ = writeln!(&mut out, "\nVIEWS:");
        for v in &schema.views {
            let _ = writeln!(&mut out, "  {:<18} {}", v.name, v.columns.join(", "));
        }
    }

    if !schema.indexes.is_empty() {
        let _ = writeln!(&mut out, "\nINDEXES: {}", schema.indexes.join(", "));
    }

    out
}
