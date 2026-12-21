//! `occam sql` and `occam schema`: agent-safe bounded SQLite query & schema inspection.

use std::io::Write;
use std::path::PathBuf;

use anyhow::Result;
use clap::Args;
use occam_timeline::{
    DEFAULT_SQL_LIMIT, QueryPage, format_query_table, format_schema_text, inspect_schema,
    open_readonly, query_bounded,
};
use rusqlite::Connection;
use serde_json::{Map, Value};

#[derive(Args)]
pub struct SqlArgs {
    /// Path to an occam-timeline (or any occam) SQLite store.
    pub store: PathBuf,
    /// Read-only SQL query (SELECT / WITH / PRAGMA / EXPLAIN).
    pub query: String,
    #[command(flatten)]
    pub rows: RowArgs,
}

/// Which rows of a query to print, and how.
#[derive(Args)]
pub struct RowArgs {
    /// Maximum number of rows to return, 0 for all (default 50 to protect agent context;
    /// with `--plain` every row). Capped output says `TRUNCATED` on stderr.
    #[arg(long)]
    pub limit: Option<usize>,
    /// Return every row (`--limit 0`).
    #[arg(long, conflicts_with = "limit")]
    pub all: bool,
    /// Row offset for paging through larger result sets.
    #[arg(long, default_value_t = 0)]
    pub offset: usize,
    /// Emit structured JSON page `{columns, rows, offset, limit, returned, has_more,
    /// truncated, next_offset}` (`limit` 0: no limit).
    #[arg(long, conflicts_with_all = ["jsonl", "plain"])]
    pub json: bool,
    /// Emit one JSON object per row (bounded by --limit / --offset).
    #[arg(long, conflicts_with_all = ["json", "plain"])]
    pub jsonl: bool,
    /// Emit rows only, tab-separated, one per line, no header (NULL as an empty cell; tabs
    /// and newlines in text as `\t`, `\n`), every row unless `--limit` is given: for piping.
    #[arg(long, conflicts_with_all = ["json", "jsonl"])]
    pub plain: bool,
}

impl RowArgs {
    /// The row cap: `usize::MAX` for no limit.
    pub fn cap(&self) -> usize {
        match (self.all, self.limit) {
            (true, _) | (_, Some(0)) => usize::MAX,
            (_, Some(n)) => n,
            (_, None) if self.plain => usize::MAX,
            (_, None) => DEFAULT_SQL_LIMIT,
        }
    }

    /// The bounded page of `query` (`limit` 0 when unlimited).
    pub fn page(&self, db: &Connection, query: &str) -> Result<QueryPage> {
        let cap = self.cap();
        let mut page = query_bounded(db, query, cap, self.offset)?;
        if cap == usize::MAX {
            page.limit = 0;
        }
        Ok(page)
    }
}

/// A page as JSON, with `truncated` (more rows than returned; the total is not counted).
pub fn page_json(page: &QueryPage) -> Value {
    let mut v = serde_json::to_value(page).expect("page serializes");
    if let Value::Object(o) = &mut v {
        o.insert("truncated".into(), Value::Bool(page.has_more));
    }
    v
}

fn truncated_notice(page: &QueryPage) {
    if page.has_more {
        eprintln!(
            "TRUNCATED: showing {} rows from offset {}, more exist (pass --all or --limit 0 for all, or --offset {})",
            page.returned,
            page.offset,
            page.next_offset.unwrap_or(page.offset + page.returned),
        );
    }
}

/// One cell of `--plain` output.
pub(crate) fn plain_cell(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s
            .replace('\\', "\\\\")
            .replace('\t', "\\t")
            .replace('\n', "\\n")
            .replace('\r', "\\r"),
        other => other.to_string(),
    }
}

pub fn run_sql(args: SqlArgs, out: &mut impl Write) -> Result<()> {
    let db = open_readonly(&args.store)?;
    let rows = &args.rows;
    let page = rows.page(&db, &args.query)?;

    if rows.json {
        writeln!(out, "{}", serde_json::to_string_pretty(&page_json(&page))?)?;
        return Ok(());
    }
    if rows.jsonl {
        for row in &page.rows {
            let mut obj = Map::with_capacity(page.columns.len());
            for (k, v) in page.columns.iter().zip(row.iter()) {
                obj.insert(k.clone(), v.clone());
            }
            writeln!(out, "{}", Value::Object(obj))?;
        }
    } else if rows.plain {
        for row in &page.rows {
            let cells: Vec<String> = row.iter().map(plain_cell).collect();
            writeln!(out, "{}", cells.join("\t"))?;
        }
    } else {
        write!(out, "{}", format_query_table(&page))?;
    }
    truncated_notice(&page);
    Ok(())
}

#[derive(Args)]
pub struct SchemaArgs {
    /// Path to an occam-timeline (or any occam) SQLite store.
    pub store: PathBuf,
    /// Emit structured JSON schema summary.
    #[arg(long)]
    pub json: bool,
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
