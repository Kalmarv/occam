//! `occam d3d`: Direct3D 11 / 12 capture database inspection (`capture.db` produced by `occam_d3d_hook` / `locum`).

use anyhow::{Context, Result, bail, ensure};
use clap::Subcommand;
use rusqlite::{Connection, OpenFlags, types::ValueRef};
use serde_json::{Map, Value, json};
use std::{
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Subcommand)]
pub enum D3dCommand {
    /// Print capture summary (frame metadata, draw/dispatch/shader/resource counts).
    Info { capture: PathBuf },
    /// List recorded draws/dispatches from a D3D capture database.
    Draws {
        capture: PathBuf,
        #[arg(long, default_value_t = 50)]
        limit: i64,
    },
    /// List captured shaders in a D3D capture database.
    Shaders { capture: PathBuf },
    /// List captured resources in a D3D capture database.
    Resources {
        capture: PathBuf,
        #[arg(long, default_value_t = 50)]
        limit: i64,
    },
    /// Run a read-only SQL query against a D3D capture database (JSONL output).
    Sql { capture: PathBuf, query: String },
}

fn resolve_db(path: &Path) -> Result<PathBuf> {
    if path.is_file() {
        return Ok(path.to_path_buf());
    }
    let candidate = path.join("capture.db");
    if candidate.is_file() {
        return Ok(candidate);
    }
    bail!(
        "no capture.db found at {} (pass capture.db or capture directory)",
        path.display()
    );
}

fn open_ro(path: &Path) -> Result<Connection> {
    let db = resolve_db(path)?;
    Connection::open_with_flags(&db, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("open D3D capture {}", db.display()))
}

fn query_jsonl(conn: &Connection, sql: &str, out: &mut impl Write) -> Result<()> {
    let mut stmt = conn.prepare(sql)?;
    ensure!(stmt.readonly(), "inspection requires a read-only SQL statement");
    let cols: Vec<String> = stmt.column_names().map(str::to_owned).collect();
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let mut obj = Map::new();
        for (i, key) in cols.iter().enumerate() {
            let val = match row.get_ref(i)? {
                ValueRef::Null => Value::Null,
                ValueRef::Integer(x) => json!(x),
                ValueRef::Real(x) => json!(x),
                ValueRef::Text(x) => json!(std::str::from_utf8(x)?),
                ValueRef::Blob(x) => json!({"byte_length": x.len()}),
            };
            obj.insert(key.clone(), val);
        }
        serde_json::to_writer(&mut *out, &obj)?;
        writeln!(out)?;
    }
    Ok(())
}

pub fn run(cmd: D3dCommand, out: &mut impl Write) -> Result<()> {
    match cmd {
        D3dCommand::Info { capture } => {
            let conn = open_ro(&capture)?;
            query_jsonl(
                &conn,
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name",
                out,
            )?;
            for tbl in ["draws", "shaders", "resources", "events"] {
                let exists: bool = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
                    [tbl],
                    |r| r.get(0),
                )?;
                if exists {
                    let count: i64 =
                        conn.query_row(&format!("SELECT count(*) FROM {tbl}"), [], |r| r.get(0))?;
                    writeln!(out, "{}", json!({"table": tbl, "rows": count}))?;
                }
            }
            Ok(())
        }
        D3dCommand::Draws { capture, limit } => {
            let conn = open_ro(&capture)?;
            query_jsonl(&conn, &format!("SELECT * FROM draws LIMIT {limit}"), out)
        }
        D3dCommand::Shaders { capture } => {
            let conn = open_ro(&capture)?;
            query_jsonl(&conn, "SELECT * FROM shaders", out)
        }
        D3dCommand::Resources { capture, limit } => {
            let conn = open_ro(&capture)?;
            query_jsonl(&conn, &format!("SELECT * FROM resources LIMIT {limit}"), out)
        }
        D3dCommand::Sql { capture, query } => {
            let conn = open_ro(&capture)?;
            query_jsonl(&conn, &query, out)
        }
    }
}
