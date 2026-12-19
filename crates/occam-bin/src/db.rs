//! Persistent SHA-256-keyed SQLite index of a binary plus the user knowledge overlay.
//!
//! The index lives at `%LOCALAPPDATA%\occam\bin-db\<sha256>.sqlite` (override with `--db` /
//! `OCCAM_BIN_DB`, either a `.sqlite` file or a directory). It is built once into a temp file and
//! moved into place, then opened in WAL mode so any number of readers can query it while the
//! overlay (`user_*` tables) is edited. Re-indexing keeps the overlay.

use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::index::{self, IndexStats};
use crate::pe::{Layout, LoadOptions, PeBinary};

/// Bump when the index schema or its contents change; older databases are rebuilt.
pub const SCHEMA_VERSION: i64 = 7;

/// Name priority (lower wins): user overlay, PDB, RTTI/vtable, exports, imports, thunks,
/// stripped vtables (`vftable_<va>`).
pub const PRIO_PDB: i64 = 1;
pub const PRIO_RTTI: i64 = 2;
pub const PRIO_EXPORT: i64 = 3;
pub const PRIO_IMPORT: i64 = 4;
pub const PRIO_THUNK: i64 = 5;
pub const PRIO_VTABLE: i64 = 6;

pub(crate) const INDEX_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS sections(name TEXT, rva INTEGER, vsize INTEGER, raw_offset INTEGER, raw_size INTEGER, flags TEXT, characteristics INTEGER);
-- One row per function. kind: pdata | leaf | thunk. thunk_target: RVA of the jump target (an IAT slot for import thunks).
CREATE TABLE IF NOT EXISTS functions(rva INTEGER PRIMARY KEY, end_rva INTEGER NOT NULL, size INTEGER NOT NULL, kind TEXT NOT NULL, unwind_rva INTEGER, thunk_target INTEGER);
-- Code ranges (functions plus chained .pdata chunks) mapped to their owning function.
CREATE TABLE IF NOT EXISTS ranges(rva INTEGER PRIMARY KEY, end_rva INTEGER NOT NULL, func_rva INTEGER NOT NULL);
-- source: pdb | rtti | export | import | thunk; prio orders them (user_symbols always win).
CREATE TABLE IF NOT EXISTS symbols(rva INTEGER NOT NULL, name TEXT NOT NULL, source TEXT NOT NULL, prio INTEGER NOT NULL, raw_name TEXT);
CREATE TABLE IF NOT EXISTS imports(iat_rva INTEGER PRIMARY KEY, dll TEXT, name TEXT, ordinal INTEGER);
CREATE TABLE IF NOT EXISTS exports(rva INTEGER, name TEXT, forward TEXT);
-- kind: call | jmp (tail/thunk jump) | icall/ijmp (through a RIP slot) | read | write | lea | imm (absolute VA immediate) | ptr (aligned data pointer) | case (switch jump to a case, see jump_tables).
-- from_func is NULL for data pointers.
CREATE TABLE IF NOT EXISTS xrefs(from_rva INTEGER NOT NULL, to_rva INTEGER NOT NULL, kind TEXT NOT NULL, from_func INTEGER);
-- enc: ascii | utf16
CREATE TABLE IF NOT EXISTS strings(rva INTEGER PRIMARY KEY, enc TEXT NOT NULL, len INTEGER NOT NULL, text TEXT NOT NULL);
-- Instruction immediates (value stored as signed 64-bit), attributed to the enclosing function.
CREATE TABLE IF NOT EXISTS consts(value INTEGER NOT NULL, rva INTEGER NOT NULL, func_rva INTEGER, width INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS rtti_types(td_rva INTEGER PRIMARY KEY, mangled TEXT NOT NULL, name TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS rtti_cols(col_rva INTEGER PRIMARY KEY, td_rva INTEGER NOT NULL, chd_rva INTEGER, offset INTEGER, cd_offset INTEGER);
CREATE TABLE IF NOT EXISTS rtti_bases(td_rva INTEGER NOT NULL, idx INTEGER NOT NULL, base_td_rva INTEGER NOT NULL, mdisp INTEGER, pdisp INTEGER, vdisp INTEGER, attributes INTEGER, num_contained INTEGER, PRIMARY KEY(td_rva, idx));
-- source: rtti (found through an MSVC complete object locator) | stripped (no RTTI: a read-only table of function entries that code stores into an object, see vtable_installs; col_rva, td_rva and class are NULL, offset is the most common install displacement).
CREATE TABLE IF NOT EXISTS vtables(rva INTEGER PRIMARY KEY, col_rva INTEGER, td_rva INTEGER, class TEXT, offset INTEGER, slots INTEGER, source TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS vtable_slots(vtable_rva INTEGER NOT NULL, slot INTEGER NOT NULL, func_rva INTEGER NOT NULL, PRIMARY KEY(vtable_rva, slot));
-- Code that stores a vtable's address into an object (`lea r, [rip+vtable]` then `mov [base+disp], r`, at most 8 instructions apart): constructors and destructors. base is the object register, or `rip` for a global object whose RVA is disp.
CREATE TABLE IF NOT EXISTS vtable_installs(vtable_rva INTEGER NOT NULL, rva INTEGER NOT NULL, func_rva INTEGER NOT NULL, base TEXT NOT NULL, disp INTEGER NOT NULL);
-- Indirect calls and jumps not through a RIP-relative slot. form: mem (`call [base+idx*scale+disp]`; a virtual call is `call [vptr+slot*8]`) | reg (`call base`). dispatch_mem / dispatch_reg for the corresponding guard-dispatched target in RAX. kind: call | jmp.
CREATE TABLE IF NOT EXISTS icalls(rva INTEGER PRIMARY KEY, func_rva INTEGER NOT NULL, kind TEXT NOT NULL, form TEXT NOT NULL, base TEXT NOT NULL, idx TEXT, scale INTEGER, disp INTEGER);
-- Switch jump tables: the jmp at jmp_rva dispatches through `entries` entries of entry_size bytes at table_rva. base: image (entries are RVAs) | table (signed offsets from the table) | absolute (VAs). bounded: the count comes from the bounds check (else entries were read while they land in the jump's code range). index_table_rva: MSVC's byte table mapping case values to entries. The targets are `case` xrefs from jmp_rva.
CREATE TABLE IF NOT EXISTS jump_tables(jmp_rva INTEGER PRIMARY KEY, func_rva INTEGER NOT NULL, table_rva INTEGER NOT NULL, entries INTEGER NOT NULL, entry_size INTEGER NOT NULL, base TEXT NOT NULL, bounded INTEGER NOT NULL, index_table_rva INTEGER);
"#;

pub(crate) const INDEX_INDEXES: &str = r#"
CREATE INDEX IF NOT EXISTS ranges_func ON ranges(func_rva);
CREATE INDEX IF NOT EXISTS symbols_rva ON symbols(rva, prio);
CREATE INDEX IF NOT EXISTS symbols_name ON symbols(name);
CREATE INDEX IF NOT EXISTS xrefs_to ON xrefs(to_rva);
CREATE INDEX IF NOT EXISTS xrefs_func ON xrefs(from_func);
CREATE INDEX IF NOT EXISTS consts_value ON consts(value);
CREATE INDEX IF NOT EXISTS vtable_slots_func ON vtable_slots(func_rva);
CREATE INDEX IF NOT EXISTS vtables_td ON vtables(td_rva);
CREATE INDEX IF NOT EXISTS vtable_installs_vt ON vtable_installs(vtable_rva);
CREATE INDEX IF NOT EXISTS vtable_installs_func ON vtable_installs(func_rva);
CREATE INDEX IF NOT EXISTS icalls_disp ON icalls(disp);
CREATE INDEX IF NOT EXISTS icalls_func ON icalls(func_rva);
CREATE INDEX IF NOT EXISTS jump_tables_func ON jump_tables(func_rva);
"#;

pub(crate) const OVERLAY_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS user_symbols(rva INTEGER PRIMARY KEY, name TEXT, signature TEXT, comment TEXT, provenance TEXT, confidence REAL, updated_at TEXT);
CREATE TABLE IF NOT EXISTS user_structs(name TEXT PRIMARY KEY, size INTEGER, comment TEXT, provenance TEXT, updated_at TEXT);
CREATE TABLE IF NOT EXISTS user_struct_fields(struct_name TEXT NOT NULL, offset INTEGER NOT NULL, field_type TEXT NOT NULL, field_name TEXT NOT NULL, comment TEXT, PRIMARY KEY(struct_name, offset));
-- role: what the user declares a function to be; `allocator` makes `deps` count calls to it.
CREATE TABLE IF NOT EXISTS user_roles(rva INTEGER NOT NULL, role TEXT NOT NULL, updated_at TEXT, PRIMARY KEY(rva, role));
CREATE INDEX IF NOT EXISTS user_symbols_name ON user_symbols(name);
"#;

/// One table of the index as `bin sql` sees it, with the schema's notes on its columns.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TableDoc {
    pub name: String,
    /// `(name, type)` in declaration order.
    pub columns: Vec<(String, String)>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// Every index, overlay and analysis table, read from the schema itself (with the `--` notes
/// above each).
pub fn schema_tables() -> Vec<TableDoc> {
    let mut out = Vec::new();
    let mut notes = Vec::new();
    for line in INDEX_SCHEMA
        .lines()
        .chain(OVERLAY_SCHEMA.lines())
        .chain(crate::analyze::ANALYSIS_SCHEMA.lines())
    {
        let line = line.trim();
        if let Some(n) = line.strip_prefix("--") {
            notes.push(n.trim().to_string());
            continue;
        }
        let Some(rest) = line.strip_prefix("CREATE TABLE IF NOT EXISTS ") else {
            notes.clear();
            continue;
        };
        let (Some(open), Some(close)) = (rest.find('('), rest.rfind(')')) else {
            continue;
        };
        let mut columns = Vec::new();
        let mut depth = 0;
        let mut start = open + 1;
        let body = &rest[..close];
        let mut push = |def: &str| {
            let mut words = def.split_whitespace();
            if let (Some(n), ty) = (words.next(), words.next())
                && n != "PRIMARY"
            {
                columns.push((n.to_string(), ty.unwrap_or("").to_string()));
            }
        };
        for (i, c) in body.char_indices().skip(open + 1) {
            match c {
                '(' => depth += 1,
                ')' => depth -= 1,
                ',' if depth == 0 => {
                    push(&body[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
        push(&body[start..]);
        out.push(TableDoc {
            name: rest[..open].to_string(),
            columns,
            notes: std::mem::take(&mut notes),
        });
    }
    out
}

/// How to find, load and (re)build the index for a binary.
#[derive(Clone, Debug, Default)]
pub struct OpenOptions {
    /// Explicit DB file or directory (else `OCCAM_BIN_DB`, else `%LOCALAPPDATA%\occam\bin-db`).
    pub db: Option<PathBuf>,
    pub load: LoadOptions,
    pub pdb: Option<PathBuf>,
    /// Rebuild the index even if it is current (the user overlay is kept).
    pub force: bool,
}

/// An opened, fully indexed binary.
pub struct BinDb {
    pub pe: PeBinary,
    pub conn: Connection,
    pub path: PathBuf,
    pub sha256: String,
    /// Set when this open built the index.
    pub built: Option<IndexStats>,
}

/// Identity of the analyzed binary, carried by every versioned `--json` report.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BinaryMeta {
    pub path: String,
    /// SHA-256 of the file's bytes (the index key).
    pub sha256: String,
    pub size: u64,
    /// Base used for every `va` in the report.
    pub image_base: u64,
    pub layout: Layout,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IndexInfo {
    pub binary: String,
    pub db: String,
    pub sha256: String,
    pub layout: String,
    pub image_base: u64,
    pub header_image_base: u64,
    pub counts: Vec<(String, i64)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub built: Option<IndexStats>,
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut s = String::with_capacity(64);
    for b in digest.iter() {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// `%LOCALAPPDATA%\occam\bin-db` (or `$HOME/.cache/occam/bin-db`).
pub fn default_db_dir() -> PathBuf {
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        return PathBuf::from(local).join("occam").join("bin-db");
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".cache").join("occam").join("bin-db")
}

/// Resolve the DB file for a binary hash: an explicit/env path ending in `.sqlite`/`.db` is the
/// file itself, anything else is a directory holding `<sha256>.sqlite`.
pub fn db_path_for(explicit: Option<&Path>, sha256: &str) -> PathBuf {
    let base = explicit
        .map(Path::to_path_buf)
        .or_else(|| std::env::var_os("OCCAM_BIN_DB").map(PathBuf::from));
    match base {
        Some(p) if is_db_file_path(&p) => p,
        Some(dir) => dir.join(format!("{sha256}.sqlite")),
        None => default_db_dir().join(format!("{sha256}.sqlite")),
    }
}

fn is_db_file_path(p: &Path) -> bool {
    matches!(
        p.extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("sqlite" | "sqlite3" | "db")
    )
}

fn configure(conn: &Connection) -> Result<()> {
    conn.busy_timeout(std::time::Duration::from_secs(30))?;
    conn.pragma_update(None, "foreign_keys", "OFF")?;
    Ok(())
}

/// A read transaction held while it lives (nothing, inside one already open): one snapshot
/// and one lock for a run of queries, instead of one per statement.
pub struct ReadSnapshot<'a>(Option<&'a Connection>);

impl Drop for ReadSnapshot<'_> {
    fn drop(&mut self) {
        if let Some(c) = self.0 {
            let _ = c.execute_batch("COMMIT");
        }
    }
}

impl BinDb {
    pub fn read_snapshot(&self) -> Result<ReadSnapshot<'_>> {
        if !self.conn.is_autocommit() {
            return Ok(ReadSnapshot(None));
        }
        self.conn.execute_batch("BEGIN")?;
        Ok(ReadSnapshot(Some(&self.conn)))
    }

    /// Load the binary, then open its index, building it on first use.
    pub fn open(binary: impl AsRef<Path>, opts: &OpenOptions) -> Result<Self> {
        let pe = PeBinary::load_with(binary.as_ref(), &opts.load)?;
        Self::open_loaded(pe, opts)
    }

    pub fn binary_meta(&self) -> BinaryMeta {
        BinaryMeta {
            path: self.pe.path.display().to_string(),
            sha256: self.sha256.clone(),
            size: self.pe.data.len() as u64,
            image_base: self.pe.image_base,
            layout: self.pe.layout,
        }
    }

    pub fn open_loaded(pe: PeBinary, opts: &OpenOptions) -> Result<Self> {
        let sha256 = sha256_hex(&pe.data);
        let path = db_path_for(opts.db.as_deref(), &sha256);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("failed to create {}", dir.display()))?;
        }
        if path.is_file() && !opts.force {
            let conn = Connection::open(&path)
                .with_context(|| format!("failed to open {}", path.display()))?;
            configure(&conn)?;
            if index_is_current(&conn, &pe)? {
                // Overlay tables added since the index was built.
                let roles: i64 = conn.query_row(
                    "SELECT count(*) FROM sqlite_master WHERE name='user_roles'",
                    [],
                    |r| r.get(0),
                )?;
                if roles == 0 {
                    conn.execute_batch(OVERLAY_SCHEMA)?;
                }
                return Ok(Self {
                    pe,
                    conn,
                    path,
                    sha256,
                    built: None,
                });
            }
        }
        let stats = build_into(&pe, &path, opts.pdb.as_deref(), &sha256)?;
        let conn = Connection::open(&path)
            .with_context(|| format!("failed to open {}", path.display()))?;
        configure(&conn)?;
        Ok(Self {
            pe,
            conn,
            path,
            sha256,
            built: Some(stats),
        })
    }

    pub fn info(&self) -> Result<IndexInfo> {
        let mut counts = Vec::new();
        for t in [
            "functions",
            "symbols",
            "imports",
            "exports",
            "xrefs",
            "strings",
            "consts",
            "rtti_types",
            "vtables",
            "vtable_slots",
            "vtable_installs",
            "icalls",
            "jump_tables",
            "user_symbols",
            "user_structs",
            "user_struct_fields",
            "user_roles",
        ] {
            let n: i64 = self
                .conn
                .query_row(&format!("SELECT count(*) FROM {t}"), [], |r| r.get(0))?;
            counts.push((t.to_string(), n));
        }
        Ok(IndexInfo {
            binary: self.pe.path.display().to_string(),
            db: self.path.display().to_string(),
            sha256: self.sha256.clone(),
            layout: self.pe.layout.as_str().to_string(),
            image_base: self.pe.image_base,
            header_image_base: self.pe.header_image_base,
            counts,
            built: self.built.clone(),
        })
    }

    pub fn meta(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM meta WHERE key=?1", [key], |r| r.get(0))
            .optional()?)
    }
}

/// The DB holds a complete index for this exact load (schema, layout, base).
fn index_is_current(conn: &Connection, pe: &PeBinary) -> Result<bool> {
    let get = |k: &str| -> Result<Option<String>> {
        Ok(conn
            .query_row("SELECT value FROM meta WHERE key=?1", [k], |r| r.get(0))
            .optional()
            .unwrap_or(None))
    };
    Ok(get("complete")?.as_deref() == Some("1")
        && get("schema")?.and_then(|v| v.parse::<i64>().ok()) == Some(SCHEMA_VERSION)
        && get("layout")?.as_deref() == Some(pe.layout.as_str())
        && get("image_base")?.and_then(|v| v.parse::<u64>().ok()) == Some(pe.image_base))
}

/// Build a fresh index in a temp file beside `path` and move it into place, carrying over the
/// user overlay from an existing DB.
fn build_into(pe: &PeBinary, path: &Path, pdb: Option<&Path>, sha256: &str) -> Result<IndexStats> {
    let tmp = path.with_extension(format!("building-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let result = (|| -> Result<IndexStats> {
        let conn = Connection::open(&tmp)
            .with_context(|| format!("failed to create {}", tmp.display()))?;
        conn.pragma_update(None, "journal_mode", "OFF")?;
        conn.pragma_update(None, "synchronous", "OFF")?;
        conn.pragma_update(None, "page_size", 8192)?;
        conn.execute_batch(INDEX_SCHEMA)?;
        conn.execute_batch(OVERLAY_SCHEMA)?;
        if path.is_file() {
            copy_overlay(&conn, path)?;
        }
        let t = Instant::now();
        let mut stats = index::build(&conn, pe, pdb)?;
        let ti = Instant::now();
        conn.execute_batch(INDEX_INDEXES)?;
        stats.ms_indexes = ti.elapsed().as_secs_f64() * 1e3;
        let meta: Vec<(&str, String)> = vec![
            ("schema", SCHEMA_VERSION.to_string()),
            ("sha256", sha256.to_string()),
            ("binary", pe.path.display().to_string()),
            ("layout", pe.layout.as_str().to_string()),
            ("image_base", pe.image_base.to_string()),
            ("header_image_base", pe.header_image_base.to_string()),
            ("size_of_image", pe.size_of_image.to_string()),
            ("is_64", (pe.is_64 as u8).to_string()),
            ("entry_rva", pe.entry_rva.to_string()),
            (
                "indexed_by",
                format!("occam-bin {}", env!("CARGO_PKG_VERSION")),
            ),
            ("stats", serde_json::to_string(&stats)?),
            ("complete", "1".to_string()),
        ];
        for (k, v) in meta {
            conn.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES (?1, ?2)",
                params![k, v],
            )?;
        }
        stats.ms_total = t.elapsed().as_secs_f64() * 1e3;
        conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES ('stats', ?1)",
            [serde_json::to_string(&stats)?],
        )?;
        conn.execute_batch("ANALYZE;")?;
        let mode: String = conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            bail!("failed to switch {} to WAL mode", tmp.display());
        }
        conn.close().map_err(|(_, e)| e)?;
        Ok(stats)
    })();
    let stats = match result {
        Ok(s) => s,
        Err(e) => {
            remove_db_files(&tmp);
            return Err(e);
        }
    };
    install(&tmp, path)?;
    Ok(stats)
}

/// Copy `user_*` tables from the DB at `old` into `conn`.
fn copy_overlay(conn: &Connection, old: &Path) -> Result<()> {
    conn.execute("ATTACH DATABASE ?1 AS old", [old.display().to_string()])?;
    let have: Vec<String> = {
        let mut st = conn.prepare(
            "SELECT name FROM old.sqlite_master WHERE type='table' AND name LIKE 'user_%'",
        )?;
        st.query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?
    };
    for t in [
        "user_symbols",
        "user_structs",
        "user_struct_fields",
        "user_roles",
    ] {
        if have.iter().any(|h| h == t) {
            conn.execute_batch(&format!(
                "INSERT OR REPLACE INTO main.{t} SELECT * FROM old.{t};"
            ))?;
        }
    }
    conn.execute_batch("DETACH DATABASE old;")?;
    Ok(())
}

/// Move a finished temp DB into place. A new DB is hard-linked so a concurrent builder that won
/// the race is kept; an existing one is replaced only after its WAL has been folded in.
fn install(tmp: &Path, path: &Path) -> Result<()> {
    if !path.exists() {
        match std::fs::hard_link(tmp, path) {
            Ok(()) => {
                remove_db_files(tmp);
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                remove_db_files(tmp);
                return Ok(());
            }
            Err(_) => {}
        }
    }
    {
        // Fold the old WAL so no stale -wal is applied to the new file.
        if path.exists() {
            let old = Connection::open(path)?;
            old.busy_timeout(std::time::Duration::from_secs(30))?;
            let _ = old.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
            old.close().map_err(|(_, e)| e)?;
        }
    }
    for side in ["-wal", "-shm"] {
        let p = PathBuf::from(format!("{}{side}", path.display()));
        if p.exists()
            && let Err(e) = std::fs::remove_file(&p)
        {
            remove_db_files(tmp);
            bail!(
                "cannot replace {}: {} is in use by another process ({e}); close other occam bin readers and retry",
                path.display(),
                p.display()
            );
        }
    }
    if let Err(e) = std::fs::rename(tmp, path) {
        remove_db_files(tmp);
        bail!(
            "cannot replace {} ({e}); is another process reading it?",
            path.display()
        );
    }
    Ok(())
}

fn remove_db_files(p: &Path) {
    let _ = std::fs::remove_file(p);
    for side in ["-wal", "-shm", "-journal"] {
        let _ = std::fs::remove_file(format!("{}{side}", p.display()));
    }
}
