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
pub struct SchemaSummary {
    pub path: String,
    pub application_id: i64,
    pub user_version: i64,
    pub is_occam_timeline: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub meta: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub producers: Vec<ProducerRow>,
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
    let mut stmt = db.prepare(sql).with_context(|| "failed to prepare SQL query")?;
    ensure!(
        stmt.readonly(),
        "occam sql only allows read-only statements (SELECT / WITH / PRAGMA / EXPLAIN)"
    );
    let columns: Vec<String> = stmt.column_names().into_iter().map(str::to_owned).collect();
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
        let mut stmt = db.prepare(
            "SELECT name FROM sqlite_master WHERE type='view' ORDER BY name",
        )?;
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
        && let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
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

    Ok(SchemaSummary {
        path: path.display().to_string(),
        application_id,
        user_version,
        is_occam_timeline,
        meta,
        producers,
        tables,
        views,
        indexes,
    })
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
                let _ = writeln!(&mut out, "  {:<14} {:<8} events={}", p.name, p.status, p.event_count);
            } else {
                let _ = writeln!(
                    &mut out,
                    "  {:<14} {:<8} events={:<8} {}",
                    p.name, p.status, p.event_count, p.detail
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
                let ty = if c.col_type.is_empty() { "ANY" } else { &c.col_type };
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
