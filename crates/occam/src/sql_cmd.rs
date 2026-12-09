//! `occam sql` and `occam schema`: agent-safe bounded SQLite query & schema inspection.

use std::io::Write;
use std::path::PathBuf;

use anyhow::Result;
use clap::Args;
use occam_timeline::{
    DEFAULT_SQL_LIMIT, format_query_table, format_schema_text, inspect_schema, open_readonly,
    query_bounded,
};
use serde_json::{Map, Value};

#[derive(Args)]
pub struct SqlArgs {
    /// Path to an occam-timeline (or any occam) SQLite store.
    pub store: PathBuf,
    /// Read-only SQL query (SELECT / WITH / PRAGMA / EXPLAIN).
    pub query: String,
    /// Maximum number of rows to return (bounded by default to protect agent context).
    #[arg(long, default_value_t = DEFAULT_SQL_LIMIT)]
    pub limit: usize,
    /// Row offset for paging through larger result sets.
    #[arg(long, default_value_t = 0)]
    pub offset: usize,
    /// Emit structured JSON page `{columns, rows, offset, limit, returned, has_more, next_offset}`.
    #[arg(long, conflicts_with = "jsonl")]
    pub json: bool,
    /// Emit one JSON object per row (bounded by --limit / --offset).
    #[arg(long, conflicts_with = "json")]
    pub jsonl: bool,
}

#[derive(Args)]
pub struct SchemaArgs {
    /// Path to an occam-timeline (or any occam) SQLite store.
    pub store: PathBuf,
    /// Emit structured JSON schema summary.
    #[arg(long)]
    pub json: bool,
}

pub fn run_sql(args: SqlArgs, out: &mut impl Write) -> Result<()> {
    let db = open_readonly(&args.store)?;
    let limit = args.limit.max(1);
    let page = query_bounded(&db, &args.query, limit, args.offset)?;

    if args.json {
        writeln!(out, "{}", serde_json::to_string_pretty(&page)?)?;
    } else if args.jsonl {
        for row in &page.rows {
            let mut obj = Map::with_capacity(page.columns.len());
            for (k, v) in page.columns.iter().zip(row.iter()) {
                obj.insert(k.clone(), v.clone());
            }
            writeln!(out, "{}", Value::Object(obj))?;
        }
        if page.has_more {
            eprintln!(
                "-- showing rows {}..{} (has_more=true; pass --offset {} --limit {} for next page)",
                page.offset,
                page.offset + page.returned,
                page.next_offset.unwrap_or(page.offset + page.returned),
                page.limit
            );
        }
    } else {
        write!(out, "{}", format_query_table(&page))?;
    }
    Ok(())
}

pub fn run_schema(args: SchemaArgs, out: &mut impl Write) -> Result<()> {
    let db = open_readonly(&args.store)?;
    let summary = inspect_schema(&db, &args.store)?;
    if args.json {
        writeln!(out, "{}", serde_json::to_string_pretty(&summary)?)?;
    } else {
        write!(out, "{}", format_schema_text(&summary))?;
    }
    Ok(())
}
