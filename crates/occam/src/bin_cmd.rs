//! `occam bin` CLI: binary reverse engineering over a persistent SQLite index (`index`, `xrefs`,
//! `strings`, `rtti`, `const`, `graph`, `path`, `struct-access`, `data`, `disasm`, `decompile`,
//! `ir`, `trace`, `icall`, `vcalls`, `deps`, `impact`, `reachable`, `analyze`, `clusters`,
//! `couplings`, `seams`, `annotate`, `rename`, `struct`, `sql`) plus
//! index-free `sym`, `pe` and `scan`.

use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use occam_bin::{
    AccessFilter, Annotation, AobPattern, BinDb, DataRecord, Direction, DisasmOptions, EdgeOptions,
    FieldScanOptions, Layout, LayoutOptions, LayoutRoot, LoadOptions, OpenOptions, PeBinary,
    RawFile, ReadOptions, SourceOptions, StopReason, StructAccessOptions, SymbolIndex,
    UNBOUNDED_CAP, disassemble, disassemble_around, looks_like_pe, parse_field_spec,
    parse_hex_or_dec_u64, parse_schema, read_records, scan_aob, scan_records,
};
use occam_decomp::trace::{Start, TraceOptions};
use occam_decomp::{
    BinProgram, Decompiler, GhidraInstall, decompile_set, parse_signature, parse_type_decl,
};
use serde_json::json;

use crate::sql_cmd;

/// Which binary, where its index lives, and how to load it.
#[derive(Args, Clone)]
pub struct DbArgs {
    /// Path to the PE binary (`.exe`/`.dll`, or a memory-dumped image); `bin data` also reads
    /// any other file as plain bytes.
    pub binary: PathBuf,
    /// Index DB: a `.sqlite` file or a directory for `<sha256>.sqlite`
    /// (default `OCCAM_BIN_DB`, else `%LOCALAPPDATA%\occam\bin-db`).
    #[arg(long)]
    pub db: Option<PathBuf>,
    /// Explicit PDB path (auto-discovers adjacent/CodeView PDB if omitted).
    #[arg(long)]
    pub pdb: Option<PathBuf>,
    /// Section layout: `auto` detects memory dumps (raw offset == RVA); `raw` reads the file
    /// as plain bytes at file offsets (`bin data` only, which also picks it for non-PE files).
    #[arg(long, value_enum, default_value_t = LayoutArg::Auto)]
    pub layout: LayoutArg,
    /// Runtime image base for absolute pointers (a dump's load address).
    #[arg(long, value_parser = parse_u64)]
    pub image_base: Option<u64>,
    /// Detect the runtime base of a rebased image from its absolute pointers.
    #[arg(long)]
    pub rebased: bool,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum ImpactSort {
    /// The riskiest read first.
    Risk,
    /// Written closest to the given functions first.
    Depth,
    /// Fewest paths to the writers first.
    Paths,
    /// Writers used least elsewhere first.
    References,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum LayoutArg {
    Auto,
    File,
    Virtual,
    /// Plain file bytes at file offsets, no PE parsing (`bin data`).
    Raw,
}

/// `DISP[:WIDTH]`, hex or decimal, optionally negative.
fn parse_disp(s: &str) -> Result<(i64, Option<u32>), String> {
    let (d, w) = match s.split_once(':') {
        Some((d, w)) => (d, Some(w.trim().parse::<u32>().map_err(|e| e.to_string())?)),
        None => (s, None),
    };
    let d = d.trim();
    let (neg, d) = match d.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, d),
    };
    let v = parse_hex_or_dec_u64(d).map_err(|e| e.to_string())? as i64;
    Ok((if neg { -v } else { v }, w))
}

fn signed_hex(v: i64) -> String {
    if v < 0 {
        format!("-0x{:x}", -v)
    } else {
        format!("0x{v:x}")
    }
}

fn parse_hash_algo(s: &str) -> Result<occam_bin::HashAlgo, String> {
    s.parse().map_err(|e: anyhow::Error| e.to_string())
}

/// Case folding before hashing.
#[derive(Clone, Copy, ValueEnum)]
pub enum FoldArg {
    None,
    Lower,
    Upper,
}

fn parse_u64(s: &str) -> Result<u64, String> {
    parse_hex_or_dec_u64(s).map_err(|e| e.to_string())
}

/// A signed hex or decimal integer (`-8`, `-0x10`, `+4`).
fn parse_i64(s: &str) -> Result<i64, String> {
    let t = s.trim();
    let (neg, digits) = match t.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    let v = parse_hex_or_dec_u64(digits).map_err(|e| e.to_string())?;
    let v = i64::try_from(v).map_err(|_| format!("'{s}' is out of range"))?;
    Ok(if neg { -v } else { v })
}

impl DbArgs {
    fn open(&self, force: bool) -> Result<BinDb> {
        let layout = match self.layout {
            LayoutArg::Auto => None,
            LayoutArg::File => Some(Layout::File),
            LayoutArg::Virtual => Some(Layout::Virtual),
            LayoutArg::Raw => {
                bail!("`--layout raw` reads plain file bytes and works only with `bin data`")
            }
        };
        BinDb::open(
            &self.binary,
            &OpenOptions {
                db: self.db.clone(),
                load: LoadOptions {
                    layout,
                    image_base: self.image_base,
                    rebased: self.rebased,
                },
                pdb: self.pdb.clone(),
                force,
            },
        )
    }
}

/// Edges `graph` and `path` follow besides direct calls, and functions they do not expand.
#[derive(Args, Clone)]
pub struct EdgeArgs {
    /// Also follow vtables. `graph`: a function storing a vtable into an object links to every
    /// method in its slots. `path`: only real dispatch, a virtual call `call [vptr+slot*8]` in
    /// a function on the way reaches that slot of the vtables reached code installs, so a
    /// constructor or lazy-init getter reaches none of the methods it installs.
    #[arg(long)]
    include_vtables: bool,
    /// Also follow taken function addresses (`lea`, absolute immediates): callback
    /// registrations and function tables filled in code.
    #[arg(long)]
    include_data_refs: bool,
    /// Also follow calls through function pointers in globals (`call [g]`) to the functions
    /// stored into them (edges out of a function only: `--dir in` doesn't use them).
    #[arg(long)]
    include_globals: bool,
    /// Do not expand these functions (comma-separated or repeated): noise hubs such as
    /// allocators or error handlers.
    #[arg(long, value_delimiter = ',')]
    stop: Vec<String>,
}

impl EdgeArgs {
    fn options(&self, db: &BinDb) -> Result<EdgeOptions> {
        Ok(EdgeOptions {
            vtables: self.include_vtables,
            data_refs: self.include_data_refs,
            globals: self.include_globals,
            stop: self
                .stop
                .iter()
                .map(|s| Ok(db.thunk_final(db.resolve(s)?)))
                .collect::<Result<_>>()?,
        })
    }
}

#[derive(Clone, Copy, ValueEnum)]
pub enum DirArg {
    Callers,
    Callees,
    Both,
}

/// A `bin deps` finding category.
#[derive(Clone, Copy, PartialEq, ValueEnum)]
pub enum DepsCategory {
    /// The `functions[]` closure (JSON only).
    Functions,
    Tls,
    Imports,
    Indirect,
    Globals,
    Syscalls,
    Allocators,
    Stopped,
    /// String literals referenced in the closure.
    Strings,
}

impl DepsCategory {
    /// The report field holding the category.
    fn key(self) -> &'static str {
        match self {
            Self::Functions => "functions",
            Self::Tls => "tls",
            Self::Imports => "imports",
            Self::Indirect => "indirect",
            Self::Globals => "globals",
            Self::Syscalls => "syscalls",
            Self::Allocators => "allocators",
            Self::Stopped => "stopped",
            Self::Strings => "strings",
        }
    }
}

#[derive(Subcommand)]
pub enum StructOp {
    /// Create or replace a struct: `--field 0x10:float:health --field "0x18:Player *:owner"`.
    Add {
        name: String,
        #[arg(long, value_parser = parse_u64)]
        size: Option<u64>,
        #[arg(long)]
        comment: Option<String>,
        #[arg(long)]
        provenance: Option<String>,
        /// `OFFSET:TYPE:NAME[:COMMENT]` (repeatable).
        #[arg(long = "field")]
        fields: Vec<String>,
    },
    /// Change size/comment and add, replace (`--field`) or drop (`--remove-field OFFSET`) fields.
    Update {
        name: String,
        #[arg(long, value_parser = parse_u64)]
        size: Option<u64>,
        #[arg(long)]
        comment: Option<String>,
        #[arg(long)]
        provenance: Option<String>,
        #[arg(long = "field")]
        fields: Vec<String>,
        #[arg(long = "remove-field", value_parser = parse_u64)]
        remove: Vec<u64>,
    },
    /// List user structs.
    List,
    /// Show one struct's fields.
    Show { name: String },
    /// Delete a struct.
    Rm { name: String },
}

#[derive(Subcommand)]
pub enum BinCommand {
    /// Build (or report) the persistent index: functions, thunks, xrefs, strings, constants, imports/exports, PDB symbols, RTTI/vtables.
    Index {
        #[command(flatten)]
        db: DbArgs,
        /// Rebuild even if the index is current (user annotations and structs are kept).
        #[arg(long)]
        force: bool,
        #[arg(long)]
        json: bool,
    },
    /// Cross-references to an address, symbol or string (`--from` lists what a function references).
    Xrefs {
        #[command(flatten)]
        db: DbArgs,
        /// RVA/VA, symbol name, or a string literal substring.
        target: String,
        /// Treat the target as a string literal substring.
        #[arg(long)]
        string: bool,
        /// References made by the function containing the target instead of references to it.
        #[arg(long)]
        from: bool,
        /// Also reads and writes through a register holding the address of a global up to
        /// BYTES (default 0x100) below the target (`lea rcx, [g]` then `mov [rcx+8], eax`),
        /// here or in a callee it is passed to, elements of an array of records starting there
        /// that cover it (`[rcx+rax*8+0x10]`, `[rdx+rcx+0xc]` with either register holding the
        /// address) when no address between its start and the target is taken, and wider direct
        /// accesses covering it. Without `--base`, also elements of
        /// known stride of a table at the nearest global below whose address code takes,
        /// however far, when no address between them is taken (a ring `[rcx+rax+0x40]` after
        /// `imul rax, rax, 0x11e50`); `element` says which covers the target.
        #[arg(long, value_name = "BYTES", num_args = 0..=1, default_missing_value = "0x100", value_parser = parse_u64, conflicts_with = "from")]
        via_base: Option<u64>,
        /// As `--via-base`, also through the address of this global however far below the
        /// target (the start of a table holding it).
        #[arg(long, value_name = "ADDR", conflicts_with = "from")]
        base: Option<String>,
        /// Also every call to a getter of the target (a function of at most 64 bytes returning
        /// its address, its value, or a value loaded from it: `return g[i]->field`), listed as
        /// kind `getter` with the getter and what it returns.
        #[arg(long, conflicts_with = "from")]
        through_getters: bool,
        /// References listed (0: all). Capped output says `TRUNCATED: showing N of M` on
        /// stderr, keeping stdout to the rows; `--json` has `truncated`, `shown`, `total`.
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// List every reference (`--limit 0`).
        #[arg(long, conflicts_with = "limit")]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Indexed ASCII/UTF-16 strings by substring or regex, optionally with who references them.
    Strings {
        #[command(flatten)]
        db: DbArgs,
        /// Case-insensitive substring (or a regex with `--regex`); omit to list every string.
        pattern: Option<String>,
        /// Match `pattern` as a regex: case-sensitive unless `-i`.
        #[arg(long)]
        regex: bool,
        /// Match a `--regex` pattern case-insensitively (substrings always are).
        #[arg(short, long)]
        ignore_case: bool,
        /// Include up to N references per string (5 when N is omitted).
        #[arg(long, visible_alias = "refs", value_name = "N", num_args = 0..=1, default_missing_value = "5")]
        with_xrefs: Option<usize>,
        /// Strings listed (0: all). Capped output says `TRUNCATED: showing N of M` on stderr.
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// List every string (`--limit 0`).
        #[arg(long, conflicts_with = "limit")]
        all: bool,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long)]
        json: bool,
    },
    /// MSVC RTTI classes with base classes, and with `--vtables` their vtables (`--slots` for slot methods).
    ///
    /// With an address: what it is (a vtable, a slot inside one, the locator pointer before a
    /// vtable, a complete object locator, or a type descriptor), its class, each vtable's slot
    /// functions, and the functions that install the vtable (its constructors). `--json`
    /// (`occam.bin.rtti-at`): `rva`, `va`, `kind`, `slot?`, `class?`, `vtables[] {source,
    /// vtable {rva, va, name, offset, slot_count, slots[]}, installs[]}` (installs as in
    /// `icall --json`).
    Rtti {
        #[command(flatten)]
        db: DbArgs,
        /// An address in a vtable or RTTI record (RVA/VA or symbol).
        #[arg(conflicts_with = "filter")]
        at: Option<String>,
        #[arg(long)]
        filter: Option<String>,
        #[arg(long)]
        vtables: bool,
        #[arg(long)]
        slots: bool,
        /// Classes listed (0: all). Capped output says `TRUNCATED: showing N of M` on stderr.
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// List every class (`--limit 0`).
        #[arg(long, conflicts_with = "limit")]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Instructions using an immediate value, grouped by function (`--json`: `value`, `total`,
    /// `function_count`, `shown`, `truncated`, `functions[] {rva, va, name, outside?, hits[]
    /// {value, rva, va, width}}`).
    Const {
        #[command(flatten)]
        db: DbArgs,
        /// Value (hex `0x...` or decimal, negative allowed).
        value: String,
        /// Functions to list, each with all its uses (0: all). Capped output says `TRUNCATED:
        /// showing N of M` on stderr.
        #[arg(long, default_value_t = 100)]
        limit: usize,
        /// List every function (`--limit 0`).
        #[arg(long, conflicts_with = "limit")]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Hash names with a standard string hash and find each value in the binary at once: as a
    /// code immediate (as `const` finds it, a 32-bit value also sign-extended), as bytes in
    /// every section that isn't code (aligned to the hash's width; `--unaligned`: at any
    /// offset), and as the hash column of a table of records (`--table`). `--fold lower` hashes
    /// `Player_Name` as `player_name`. Hashes (`--algo`, comma-separated): `joaat` (Jenkins
    /// one-at-a-time), `fnv1-32`, `fnv1a-32`, `fnv1-64`, `fnv1a-64`, `murmur3-32`, `crc32`.
    /// With `--strings`, every indexed string is hashed too and those found are listed; a lone
    /// data hit can be chance in a large binary (one in 2^32 per offset checked).
    ///
    /// `--json` (`occam.bin.hash`): `algos[]`, `fold`, `seed?`, `hashed`, `found`, `total`,
    /// `shown`, `truncated`, `names[] {name, hashed?, string_rva?, hits, hashes[] {algo, value,
    /// code[] {rva, va, func_rva?, at, width}, data[] {rva, va, section, aligned, label},
    /// rows[] {index, rva, va}}}`, `table? {rva, va, stride, field, rows, matched, unmatched[]
    /// {index, rva, value}, unmatched_total}`.
    #[command(group(clap::ArgGroup::new("inputs").required(true).multiple(true).args(["names", "names_file", "strings"])))]
    Hash {
        #[command(flatten)]
        db: DbArgs,
        /// Names to hash.
        names: Vec<String>,
        /// More names, one per line, taken whole (`-` reads stdin; blank lines skipped).
        #[arg(long = "names", value_name = "PATH")]
        names_file: Option<PathBuf>,
        /// Also hash every indexed string, listing the ones found.
        #[arg(long)]
        strings: bool,
        /// Hashes to compute (comma-separated or repeated).
        #[arg(long, value_delimiter = ',', default_value = "joaat", value_parser = parse_hash_algo)]
        algo: Vec<occam_bin::HashAlgo>,
        /// Case folding before hashing (ASCII letters).
        #[arg(long, value_enum, default_value_t = FoldArg::None)]
        fold: FoldArg,
        /// Starting state: one-at-a-time's and FNV's initial hash, Murmur3's seed, CRC-32's
        /// initial register.
        #[arg(long, value_parser = parse_u64)]
        seed: Option<u64>,
        /// A table of records holding a hash column: its first record (RVA/VA or symbol).
        #[arg(long, value_name = "ADDR", requires = "stride")]
        table: Option<String>,
        /// Bytes from one record to the next.
        #[arg(long, value_parser = parse_u64, requires = "table")]
        stride: Option<u64>,
        /// Offset of the hash in each record.
        #[arg(long, default_value_t = 0, value_parser = parse_u64, requires = "table")]
        field: u64,
        /// Records in the table (default: up to the end of its section's bytes).
        #[arg(long, requires = "table")]
        count: Option<u32>,
        /// Look for data hits at every byte offset, not only aligned ones.
        #[arg(long)]
        unaligned: bool,
        /// List only the names found somewhere.
        #[arg(long)]
        found: bool,
        /// Names listed, and unmatched table records (0: all). Capped output says `TRUNCATED:
        /// showing N of M` on stderr.
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// List every name (`--limit 0`).
        #[arg(long, conflicts_with = "limit")]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Call graph around a function.
    Graph {
        #[command(flatten)]
        db: DbArgs,
        target: String,
        #[arg(long, default_value_t = 2)]
        depth: u32,
        #[arg(long, value_enum, default_value_t = DirArg::Callees)]
        dir: DirArg,
        /// Fold `jmp` thunks into their targets.
        #[arg(long)]
        collapse_thunks: bool,
        /// Stop adding nodes past this many (0: unlimited). Capped walks say `TRUNCATED: graph
        /// reached --max-nodes N` on stderr.
        #[arg(long, default_value_t = 200)]
        max_nodes: usize,
        #[command(flatten)]
        edges: EdgeArgs,
        #[arg(long)]
        json: bool,
    },
    /// Shortest call path between two functions (with `--include-vtables` /
    /// `--include-data-refs`, also through virtual calls into installed vtables and taken
    /// function addresses). A
    /// data target (a global) ends the path at the nearest function reading, writing or taking
    /// the address of it, then `=[read at F+0x..]=>` the global, the same edges `deps` walks
    /// to list it.
    Path {
        #[command(flatten)]
        db: DbArgs,
        from: String,
        to: String,
        #[arg(long, default_value_t = 10)]
        max_depth: u32,
        #[command(flatten)]
        edges: EdgeArgs,
        #[arg(long)]
        json: bool,
    },
    /// How one function reaches each of several targets: by calls alone (`direct`), only
    /// through a virtual call `[vptr+slot*8]` into a vtable that reached code installs
    /// (`vtable`; constructing an object alone reaches none of its methods), only through a
    /// function pointer stored in a global (`global`), only through a function
    /// address it takes, as when registering a callback (`callback`), or not at all (`none`).
    /// Each target gets the shortest path of its most direct kind.
    ///
    /// `--json` (`occam.bin.reachable`): `from`, `from_rva`, `max_depth`, `targets[] {to, va,
    /// name, how, path[]?}` with `path` as in `path --json`.
    Reachable {
        #[command(flatten)]
        db: DbArgs,
        /// The function to start from: RVA/VA or symbol.
        #[arg(long)]
        from: String,
        /// Targets (comma-separated or repeated).
        #[arg(long, value_delimiter = ',', required = true)]
        to: Vec<String>,
        #[arg(long, default_value_t = 10)]
        max_depth: u32,
        /// Do not expand these functions (comma-separated or repeated).
        #[arg(long, value_delimiter = ',')]
        stop: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Struct layout from how a function uses a pointer register: offsets, widths, int/float, load/store, constants, vcalls.
    StructAccess {
        #[command(flatten)]
        db: DbArgs,
        target: String,
        /// Register holding the pointer on entry.
        #[arg(long, default_value = "rcx")]
        reg: String,
        /// Call levels to follow when the pointer is passed on as an argument.
        #[arg(long, default_value_t = 1)]
        depth: u32,
        /// Levels of loaded pointer fields to follow.
        #[arg(long, default_value_t = 1)]
        deref: u32,
        /// Also list individual accesses (up to `--limit`).
        #[arg(long)]
        accesses: bool,
        /// Accesses (with `--accesses` or `--json`) and escape sites listed (0: all). Capped output says `TRUNCATED: showing N of M` on stderr.
        #[arg(long, default_value_t = 200)]
        limit: usize,
        /// List every access and escape site (`--limit 0`).
        #[arg(long, conflicts_with = "limit")]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// One struct layout merged across every function reaching the object: each reader of a global pointer, each virtual method of an RTTI class, or one function argument.
    #[command(group(clap::ArgGroup::new("root").required(true).args(["global", "rtti", "root_fn"])))]
    StructLayout {
        #[command(flatten)]
        db: DbArgs,
        /// A global pointer variable (RVA/VA or symbol); the object is what it points to.
        #[arg(long)]
        global: Option<String>,
        /// An MSVC RTTI class (exact or unique substring): `this` in every vtable method.
        #[arg(long)]
        rtti: Option<String>,
        /// `function[:reg]`: the pointer in `reg` (default rcx) on entry to the function.
        #[arg(long)]
        root_fn: Option<String>,
        /// Call levels to follow from each walked function.
        #[arg(long, default_value_t = 1)]
        depth: u32,
        /// Levels of loaded pointer fields to follow.
        #[arg(long, default_value_t = 1)]
        deref: u32,
        /// Functions one walk may visit before the pointer counts as escaped.
        #[arg(long, default_value_t = 256)]
        max_functions: usize,
        #[arg(long)]
        json: bool,
    },
    /// Pointer-sized values from an address (vtable slots, function tables, object fields),
    /// each with what it points to: function, import, vtable, string, object or label.
    ///
    /// `--json` (`occam.bin.ptrs`): `rva`, `va`, `width`, `pointers[] {index, rva, value,
    /// target_rva?, what?}`, `stopped?` (why fewer than `--count` were read).
    Ptrs {
        #[command(flatten)]
        db: DbArgs,
        /// Address to read from (RVA/VA or symbol).
        target: String,
        #[arg(long, default_value_t = 16)]
        count: u32,
        #[arg(long)]
        json: bool,
    },
    /// Read typed records from a PE image or any binary file: `--schema "id:u32,name:ptr"` or
    /// `--schema @UserStruct`.
    ///
    /// A file that is not a PE (or `--layout raw`) is read as plain bytes: targets are file
    /// offsets, and pointers are not resolved.
    ///
    /// Schema: `name:type[:hex|:bin|:BITS][@off],...`; offsets follow sequentially and `@off`
    /// pins one from the record start. Types: `u8`..`u64`, `i8`..`i64`, `f32`, `f64` (append
    /// `be` for big-endian: `u32be`), `ptr`, `rva`, `char[N]`/`cstr[N]` (fixed, cut at NUL),
    /// `cstr` (inline, up to and past its NUL), `off_cstr`/`off_cstr64` (u32/u64 file offset of
    /// a NUL-terminated string, plus `--str-base`), `rel_cstr`/`rel_cstr64` (signed offset from
    /// the field itself), `lenstr8`/`lenstr16`/`lenstr32` (length-prefixed), `bytes[N]` (hex),
    /// `skip[N]`/`pad[N]` (stepped over, not shown), `T[N]` (hex bytes), `T *` (pointer).
    /// `:hex`/`:bin` show an integer in hex or binary; `:N` makes it an N-bit field, and
    /// consecutive ones pack into one integer C-style (`lo:u8:4,hi:u8:4`). A schema with
    /// `cstr` or `lenstrN` has variable-size records, read back to back unless `--stride`.
    ///
    /// `--scan-magic` decodes a record at every non-overlapping match of a byte pattern
    /// instead (a PE's section bytes, or the whole raw file): `--offset-delta` from the match,
    /// from `target` (default: the start).
    ///
    /// `--json`: `rva`/`va` (PE) or `file`, `layout: "raw"`, `offset`; `record_size`,
    /// `variable`, `records[] {index, rva?, va?, offset?, size, magic_at?, fields[] {name,
    /// offset, type, value, desc?}}`, `stopped?`; sequential reads add `requested`; scans add
    /// `pattern`, `offset_delta`, `shown`, `total`, `truncated`.
    Data {
        #[command(flatten)]
        db: DbArgs,
        /// First record: RVA/VA or symbol in a PE, a file offset in a raw file. With
        /// `--scan-magic`, where the scan starts.
        #[arg(required_unless_present = "scan_magic")]
        target: Option<String>,
        #[arg(long)]
        schema: String,
        #[arg(long, default_value_t = 1, conflicts_with = "scan_magic")]
        count: u32,
        /// Record stride (default: each record's size).
        #[arg(long, value_parser = parse_u64, conflicts_with = "scan_magic")]
        stride: Option<u64>,
        /// Decode a record at every match of this byte pattern (`"52 43 ?? 01"` or
        /// `"5243??01"`, `??` any byte).
        #[arg(long, value_name = "HEX")]
        scan_magic: Option<String>,
        /// Where each scanned record starts relative to its match (`-8`, `0x10`).
        #[arg(long, default_value_t = 0, value_parser = parse_i64, allow_hyphen_values = true, requires = "scan_magic")]
        offset_delta: i64,
        /// Scanned records shown (0: all); every match is counted. Capped output says
        /// `TRUNCATED: showing N of M` on stderr.
        #[arg(long, default_value_t = 100, requires = "scan_magic")]
        limit: usize,
        /// Show every scanned record (same as `--limit 0`).
        #[arg(long, requires = "scan_magic")]
        all: bool,
        /// File offset added to every `off_cstr` (a string table's start).
        #[arg(long, default_value_t = 0, value_parser = parse_u64)]
        str_base: u64,
        #[arg(long, conflicts_with = "plain")]
        json: bool,
        /// One tab-separated line per record: its address, then each field value.
        #[arg(long)]
        plain: bool,
    },
    /// Index-annotated disassembly of a function to its end (or from an address: one inside an
    /// instruction starts at that instruction); `--around` shows the instructions around one
    /// or more sites, aligned to instruction starts. A listing cut short says so
    /// (`TRUNCATED` line; JSON `truncated`, `stop_reason`).
    Disasm {
        #[command(flatten)]
        db: DbArgs,
        /// RVAs/VAs or symbols (comma-separated or repeated) to disassemble from.
        #[arg(value_delimiter = ',', required_unless_present_any = ["around", "around_file"])]
        targets: Vec<String>,
        /// Sites to show in context (`0x1234,0x5678`): `--insns` instructions before and after
        /// the instruction holding each site. With targets, a decimal count instead
        /// (`0x1234 --around 15`) shows that many instructions around each target.
        #[arg(long, value_delimiter = ',', value_name = "RVA,...")]
        around: Vec<String>,
        /// More `--around` sites, one per line or comma-separated (`-` reads stdin; blank
        /// lines and `#` comments skipped), for more than a command line holds.
        #[arg(long, value_name = "PATH")]
        around_file: Option<PathBuf>,
        /// Context instructions on each side for `--around`.
        #[arg(long, default_value_t = 8)]
        insns: usize,
        /// Bytes to disassemble from each target, all of them (the last instruction whole),
        /// ignoring function bounds.
        #[arg(long, value_parser = parse_u64)]
        len: Option<u64>,
        /// At most this many instructions from each target; inside a function, also stops at
        /// its end unless `--past-end`. Without `--count` or `--len`: the whole function, or
        /// 256 instructions from an address outside any function.
        #[arg(long)]
        count: Option<usize>,
        /// With `--count`: keep going past the end of the function.
        #[arg(long, requires = "count", conflicts_with = "len")]
        past_end: bool,
        /// One target without `--around` prints one object; otherwise an array.
        #[arg(long)]
        json: bool,
    },
    /// Decompile with Ghidra's native decompiler (no JVM, no project), using index names, user signatures and structs.
    Decompile {
        #[command(flatten)]
        db: DbArgs,
        /// One or more RVAs/VAs or symbols.
        #[arg(required = true)]
        targets: Vec<String>,
        /// Also decompile callees up to this depth.
        #[arg(long, default_value_t = 0)]
        depth: u32,
        /// Omit inference details (argument widths, switch targets, tail calls). Keep warnings.
        #[arg(long)]
        no_evidence: bool,
        /// Stop after this many characters of C.
        #[arg(long)]
        max_chars: Option<usize>,
        /// Stop after roughly this many tokens of C (4 chars each).
        #[arg(long, conflicts_with = "max_chars")]
        max_tokens: Option<usize>,
        /// Ghidra install root (else GHIDRA_INSTALL_DIR, %USERPROFILE%\tools\ghidra*, PATH).
        #[arg(long)]
        ghidra_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// A function as typed bit-vector SSA over its CFG, from Ghidra's SLEIGH p-code (no JVM), for SMT and Verus tools (`docs/json-schemas.md`).
    Ir {
        #[command(flatten)]
        db: DbArgs,
        /// Function: RVA/VA or symbol.
        target: String,
        /// Fail beyond this many reachable instructions.
        #[arg(long, default_value_t = 50_000)]
        max_insns: usize,
        /// Keep pure values nothing uses (flag computations etc.).
        #[arg(long)]
        keep_dead: bool,
        /// Inline direct callees up to this call depth (0: the function alone).
        #[arg(long, default_value_t = 0)]
        inline_depth: u32,
        /// Unroll every loop to N iterations; a `loop_bound_exceeded` exit marks where
        /// iteration N+1 would start (0: keep loops).
        #[arg(long, default_value_t = 0, value_name = "N")]
        unroll_loops: u32,
        /// Keep only what can affect the return registers (and tail-call state).
        #[arg(long, conflicts_with = "slice_store")]
        slice_ret: bool,
        /// Keep only what can affect `ADDR[:BYTES]` (default 8 bytes) in memory at every exit,
        /// or, when ADDR is a store instruction of the function, what that store writes.
        #[arg(long, value_name = "ADDR[:BYTES]")]
        slice_store: Option<String>,
        /// Ghidra install root holding `x86-64.sla` (else GHIDRA_INSTALL_DIR, %USERPROFILE%\tools\ghidra*, PATH).
        #[arg(long)]
        ghidra_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Follow a value across functions: backward to every place it can come from (the default),
    /// with the condition under which each wins and where the trace lost track, or `--forward`
    /// to everything it reaches (`docs/json-schemas.md`, `occam.bin.trace`).
    Trace {
        #[command(flatten)]
        db: DbArgs,
        /// An instruction (the value it loads, or stores), a function with `--ret`, or a global
        /// with `--global`: RVA/VA or symbol.
        target: String,
        /// Follow the value forward (where it is stored, read, passed, returned, compared).
        #[arg(long)]
        forward: bool,
        /// Trace this register just before the instruction instead (`rcx`, `eax`, `xmm1`).
        #[arg(long)]
        reg: Option<String>,
        /// Trace the function's return value (`rax`, or `xmm0` with `--float`).
        #[arg(long, conflicts_with = "reg")]
        ret: bool,
        #[arg(long, requires = "ret")]
        float: bool,
        /// With `--forward`: TARGET is a global variable of this many bytes; follow every reader.
        #[arg(long, value_name = "BYTES", value_parser = parse_u64, requires = "forward", conflicts_with_all = ["reg", "ret"])]
        global: Option<u64>,
        /// Function boundaries a path may cross (into callees and out to callers).
        #[arg(long, default_value_t = 3)]
        depth: u32,
        /// Stop past this many nodes (the report is then truncated).
        #[arg(long, default_value_t = 400)]
        max_nodes: usize,
        /// Callers, writers or candidate targets followed per step.
        #[arg(long, default_value_t = 12)]
        max_callers: usize,
        /// Ghidra install root holding `x86-64.sla` (else GHIDRA_INSTALL_DIR, %USERPROFILE%\tools\ghidra*, PATH).
        #[arg(long)]
        ghidra_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Evidence for an indirect call: the vtable slot or code pointer, the traced vtables and
    /// the constructors that install them, and whether the target is certain or one of several
    /// (`occam.bin.icall`).
    Icall {
        #[command(flatten)]
        db: DbArgs,
        /// The `call`/`jmp` instruction: RVA/VA or symbol+offset.
        site: String,
        /// Function boundaries the vtable-pointer trace may cross.
        #[arg(long, default_value_t = 2)]
        depth: u32,
        /// Targets listed (0: all). Capped output says `TRUNCATED: showing N of M` on stderr.
        #[arg(long, default_value_t = 32)]
        limit: usize,
        /// List every target (`--limit 0`).
        #[arg(long, conflicts_with = "limit")]
        all: bool,
        /// Vtables listed per target.
        #[arg(long, default_value_t = 2)]
        vtables: usize,
        /// Installs (constructors, destructors) listed per vtable.
        #[arg(long, default_value_t = 1)]
        installs: usize,
        /// Leave the vtable-pointer trace out of the output.
        #[arg(long)]
        no_trace: bool,
        #[arg(long)]
        ghidra_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Indirect call sites through one vtable slot (`call [reg+OFFSET]` or through guard dispatch), and the functions
    /// every indexed vtable (RTTI or stripped) holds in that slot.
    ///
    /// Each listed site says which vtables its receiver (the object whose vtable is read) can
    /// have, when the calling function shows it: `installed` (it stores the vtable into the
    /// object), `constructed` (a callee given the object installs it: a constructor),
    /// `returned` (a factory returns the object), `global` (a global object a vtable is
    /// installed into), `stored` (the object pointer is loaded from a global; the vtables of the
    /// objects stored there), or `this` (`this` of the calling virtual method: every vtable
    /// holding it, and their derived vtables). `--vtable` and `--func` keep only the sites whose
    /// receiver can have an accepted vtable; sites with no such evidence are counted, and listed
    /// with `--untyped`.
    ///
    /// `--json` (`occam.bin.vcalls` v2): `offset`, `slot`, `total_sites`, `filter? {vtables[],
    /// func?, exact, accepted[], matched, other, untyped}`, `sites[] {rva, va, func_rva, at,
    /// kind, form, base, idx?, disp?, receiver? {how, object, via, vptr, vtables[] {rva, name},
    /// total_vtables, partial?}, matched?}`, `total`, `shown`, `truncated`, `total_vtables`,
    /// `total_targets`, `targets[] {func_rva, va, func, vtables[] {rva, name, source}}`.
    Vcalls {
        #[command(flatten)]
        db: DbArgs,
        /// Slot byte offset (`0x258`); `--slot` takes an index instead. With `--func` and
        /// neither, the slot holding that function.
        #[arg(value_parser = parse_u64, required_unless_present_any = ["slot", "func"])]
        offset: Option<u64>,
        #[arg(long, conflicts_with = "offset")]
        slot: Option<u32>,
        /// Keep the sites whose receiver can have this vtable, or one of a class derived from
        /// its class (RTTI). Comma-separated or repeated: any of them.
        #[arg(long, value_delimiter = ',', value_name = "ADDR")]
        vtable: Vec<String>,
        /// Keep the sites whose receiver can have a vtable holding this function in the slot
        /// (with `--vtable`, one of those vtables).
        #[arg(long, value_name = "ADDR")]
        func: Option<String>,
        /// `--vtable` names exactly the vtables to accept, not their derived ones.
        #[arg(long, requires = "vtable")]
        exact: bool,
        /// With `--vtable`/`--func`: also list the sites whose receiver isn't traced, after the
        /// matched ones.
        #[arg(long)]
        untyped: bool,
        /// Call sites and targets listed, each (0: all). Capped output says `TRUNCATED: showing N of M` on stderr.
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// List every site and target (`--limit 0`).
        #[arg(long, conflicts_with = "limit")]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// What a function's direct call closure depends on: TLS (`gs:`/`fs:`), imports, indirect
    /// calls, writable globals, system calls and allocators, each with the call chain to it, and
    /// the string literals it references.
    ///
    /// `--json` (`occam.bin.deps`): `root`, `root_rva`, `depth`, `functions[] {rva, va, name,
    /// depth, caller?}`, `tls[]`, `imports[]`, `indirect[]`, `syscalls[]`, `allocators[]` and
    /// `stopped[]` of findings `{rva, va, func_rva, at, insn, detail, path[], dll?, name?}`
    /// (`path` is the call chain from the root; `dll`/`name` are set on imports),
    /// `globals[] {rva, va, name, reads, writes, sites[]}`, `strings[] {rva, va, text, uses,
    /// depth, sites[]}`, `closure_truncated`, `self_contained`, and `filters` when
    /// `--only`/`--dll`/`--exclude-dll` dropped findings.
    ///
    /// Several targets (or `--targets-file`) print one summary line per root, plus the
    /// `--only` categories' findings, deduplicated, on one line each; `--json`
    /// (`occam.bin.deps-batch`) gives `roots[]` of the reports above.
    Deps {
        #[command(flatten)]
        db: DbArgs,
        /// Functions: RVA/VA or symbol.
        #[arg(required_unless_present = "targets_file")]
        targets: Vec<String>,
        /// More targets, one per line or comma-separated (`-` reads stdin; blank lines and `#`
        /// comments skipped).
        #[arg(long)]
        targets_file: Option<PathBuf>,
        /// Call levels below the function.
        #[arg(long, default_value_t = 16)]
        depth: u32,
        /// Stop walking past this many functions (0: unlimited). Capped walks say `TRUNCATED:
        /// closure reached --max-functions N` on stderr.
        #[arg(long, default_value_t = 4096)]
        max_functions: usize,
        /// Count calls to this function as allocator calls (repeatable), besides those declared
        /// with `annotate --role allocator`.
        #[arg(long = "allocator")]
        allocators: Vec<String>,
        /// Do not walk into this function (repeatable).
        #[arg(long = "stop")]
        stops: Vec<String>,
        /// Report only these categories (`imports,strings`); `functions` keeps the JSON closure
        /// list.
        #[arg(long, value_enum, value_delimiter = ',')]
        only: Vec<DepsCategory>,
        /// Keep only imports from DLLs whose name contains one of these (`xmem,d3d12_xs`,
        /// case-insensitive).
        #[arg(long, value_delimiter = ',')]
        dll: Vec<String>,
        /// Drop imports from DLLs whose name contains one of these (`api-ms-win-crt,VCRUNTIME140`).
        #[arg(long, value_delimiter = ',')]
        exclude_dll: Vec<String>,
        /// Findings listed per category in text output (0: all; `--json` lists every finding).
        /// Capped output says `TRUNCATED: showing N of M` on stderr.
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// List every finding (`--limit 0`).
        #[arg(long, conflicts_with = "limit")]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Functions that access `[reg+disp]` for every `--disp` through the same base register
    /// value (unwritten on every path between them, across branches), e.g. `--disp 0xc:2 --disp 0x18:8` for a
    /// word at +0xc and a qword at +0x18 of one object. One `--disp` lists every access to it
    /// (`--disp 0x194 --writes`: every store to `[reg+0x194]` in the binary).
    /// Each access shows its width, `read`/`write`/`read_write`/`address`, the mask an `and`
    /// applies to a loaded value, and `deref` when a loaded value is used as an address.
    /// Indexed accesses count (`[rcx+rax+0xb0]`, an array element in the object, under either
    /// register unless the index is scaled) and name the other register. `rsp`-based (stack)
    /// accesses are not fields.
    ///
    /// `--json` (`occam.bin.field-scan`): `disps[]`, `access?` (`reads`/`writes`),
    /// `functions_scanned`, `total`, `shown`, `truncated` (`--limit` cut `matches` short),
    /// `accesses` (listed over `matches`), `matches[] {func_rva, func, base, accesses[] {rva, va,
    /// disp, insn, width, access, mask?, deref, index?}}`.
    FieldScan {
        #[command(flatten)]
        db: DbArgs,
        /// A displacement, optionally with the access width in bytes (`0x18`, `0xc:2`, `-0x8`);
        /// repeatable, all required.
        #[arg(long = "disp", required = true, value_parser = parse_disp)]
        disps: Vec<(i64, Option<u32>)>,
        /// Only accesses through this base register (`rcx`).
        #[arg(long)]
        base: Option<String>,
        /// Only these functions (comma-separated or repeated).
        #[arg(long = "in", value_delimiter = ',')]
        funcs: Vec<String>,
        /// Only accesses reading the field: loads, compares, read-modify-writes (`add [rcx+8],
        /// eax`). Not `lea`.
        #[arg(long, conflicts_with = "writes")]
        reads: bool,
        /// Only accesses writing the field: stores and read-modify-writes. Not `lea`.
        #[arg(long)]
        writes: bool,
        /// Matching functions listed (0: all). Capped output says `TRUNCATED: showing N of M` on stderr.
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// List every match (`--limit 0`).
        #[arg(long, conflicts_with = "limit")]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Virtual calls on objects from given sources: calls through a vtable slot (`call
    /// [[obj+vptr]+slot]`, or the slot loaded then called) where `obj` came from a function's
    /// return (`--returns`), a global (`--globals`: the object stored in it, or the global
    /// itself), or the TLS block (`--tls [OFF,...]`), possibly through field loads
    /// (`[[DAT_x]+0x40]`). Values are followed through registers, copies, offsets and field
    /// loads, into callees through register arguments (`--depth` calls deep) and back through
    /// returns; not through stack slots or values stored to memory and loaded elsewhere.
    ///
    /// `--json` (`occam.bin.vcall-sources`): `functions_followed`, `total`, `shown`,
    /// `truncated`, `calls[] {rva, va, func_rva, at, insn, object, vptr, slot, from?}`.
    VcallSources {
        #[command(flatten)]
        db: DbArgs,
        /// Objects returned by these functions (comma-separated or repeated).
        #[arg(long, value_delimiter = ',')]
        returns: Vec<String>,
        /// Objects stored in (or located at) these globals.
        #[arg(long, value_delimiter = ',')]
        globals: Vec<String>,
        /// Objects in the TLS block: at these offsets (`0x10,0x18`), or anywhere when given
        /// without values.
        #[arg(long, value_delimiter = ',', num_args = 0.., value_parser = parse_u64)]
        tls: Option<Vec<u64>>,
        /// Only calls through this vtable offset in bytes (`0x18`).
        #[arg(long, value_parser = parse_u64)]
        slot: Option<u64>,
        /// Calls deep to follow objects passed as arguments.
        #[arg(long, default_value_t = 3)]
        depth: u32,
        /// Calls listed (0: all). Capped output says `TRUNCATED: showing N of M` on stderr.
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// List every call (`--limit 0`).
        #[arg(long, conflicts_with = "limit")]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// What cutting functions leaves unset: globals code outside the cut reads that only the
    /// cut writes (or takes the address of), that only the cut sets nonzero (a singleton
    /// pointer a shutdown outside clears), or that only the cut sets to a constant an outside
    /// read compares with (`while (g != 1) Sleep(1)`).
    /// Each outside read is judged: in a loop, in a loop that waits (`Sleep`, `WaitFor...`,
    /// `pause`), dereferenced as a pointer, called through, or compared.
    ///
    /// The cut is the given functions plus the functions only they call; `--exact` keeps just
    /// the given ones, and `--reach N` adds everything they reach in N steps (calls, vtables
    /// they install, function addresses they take), shared or not. `--stop` keeps shared
    /// helpers (timers, allocators, loggers) out of the cut and unwalked.
    ///
    /// Each global says how its cut writers were reached: the shallowest `depth`, the shortest
    /// `paths` to them, and the fewest `references` one of them has (callers, address takes,
    /// vtable and table slots, calls through globals holding it), high when only shared
    /// helpers write it. `--sort depth|paths|references` lists the lowest first.
    ///
    /// Writes and reads are byte ranges, direct or through a pointer to the global (a `lea`,
    /// a copy, an added offset, an argument passed to a callee, a getter's return), so a field
    /// set through `&g` matches a read of `[g+8]`.
    ///
    /// A global code outside also writes is still listed (`non_zero_exclusive`) when each of
    /// those writes stores constant 0, or has an unknown index (`[g+rax*8]`,
    /// `indexed_outside`) while the cut writes the global at a fixed address. Any other
    /// outside write, or its address let go outside, makes it shared.
    ///
    /// `--json` (`occam.bin.impact`): `cut[] {rva, va, name, given, depth, paths}`, `mode`,
    /// `cut_truncated` (`--max-functions` stopped the cut),
    /// `skipped[] {rva, va, name, references}`, `globals[] {rva, va, name, size, initial, exclusive,
    /// non_zero_exclusive, zeroed_outside, indexed_outside, writes[], only_cut_values[], reads[]
    /// {rva, va, func_rva, at, field?, via?, stride?, insn, flags[], waits[], compared?}, total_reads,
    /// depth, paths, references}`,
    /// `shown`, `total`, `truncated` (of `globals`), `shared`, `unread` and `completeness {complete,
    /// unresolved_indirect_calls, table_dispatches, tail_jumps, callback_escapes}` (each
    /// `{count, sites[] {rva, va, func_rva, at, detail}}`, up to `--limit` sites).
    ///
    /// The indirect edges leaving the cut (`call reg`, vtable and function-table calls, indirect
    /// tail jumps, function addresses taken) are always listed: writes beyond them are not seen,
    /// so with any of them 0 globals is no proof that the cut changes nothing.
    Impact {
        #[command(flatten)]
        db: DbArgs,
        /// Functions to cut: RVA/VA or symbol.
        #[arg(required = true)]
        targets: Vec<String>,
        /// Cut only these functions, not also the functions only they call.
        #[arg(long, conflicts_with = "reach")]
        exact: bool,
        /// Cut everything these functions reach in this many steps, shared or not.
        #[arg(long, value_name = "DEPTH")]
        reach: Option<u32>,
        /// Keep these functions out of the cut and don't walk into them (comma-separated or
        /// repeated): shared helpers.
        #[arg(long, value_delimiter = ',')]
        stop: Vec<String>,
        /// Order globals by this, lowest first (ties keep the riskiest first).
        #[arg(long, value_enum, default_value_t = ImpactSort::Risk)]
        sort: ImpactSort,
        /// Stop growing the cut past this many functions (0: unlimited). Capped cuts say
        /// `TRUNCATED: cut reached --max-functions N` on stderr.
        #[arg(long, default_value_t = 20_000)]
        max_functions: usize,
        /// Globals listed, and indirect-edge sites per kind (0: all). Capped output says `TRUNCATED: showing N of M` on stderr.
        #[arg(long, default_value_t = 30)]
        limit: usize,
        /// List every global and site (`--limit 0`).
        #[arg(long, conflicts_with = "limit")]
        all: bool,
        /// Reads listed per global.
        #[arg(long, default_value_t = 4)]
        reads: usize,
        #[arg(long)]
        json: bool,
    },
    /// Every read of one global, judged as `impact` judges reads outside a cut: in a loop, in
    /// a loop that waits, dereferenced (`pointer`), called through (`call`), compared, tested
    /// for null first (`null_checked`), or dereferenced or called unchecked where the file
    /// holds 0 (`null_pointer`). Also its writers and where its address escapes. Accesses are
    /// direct or through a pointer to it (a `lea` of it or of an address up to 0x400 below, or
    /// of `--base`, a copy, an added offset, an argument passed to a callee, a getter's
    /// return), and elements of an array of records starting there that cover it for some
    /// index (`[rcx+rax*8+0x10]`, `[rdx+rcx+0xc]`; `stride` says how far apart, `element`
    /// which one covers it) when no address between the array's start and the global is taken
    /// (another object starts there: a neighbouring array's elements are no reads of the global
    /// after it; `--base` skips this check). Without `--base`, the nearest global further below whose address
    /// the code takes is followed as a table start for elements of known stride, however far,
    /// unless an address between them is taken (another object starts there): a ring of
    /// records `[rcx+rax+0x40]` after `imul rax, rax, 0x11e50`, slots `[r9+rax*8+0x1a0]`. It
    /// is named: as followed, or with no write found as a `--base` to try
    /// (which also takes elements of unknown stride).
    /// Also judges the use of a global pointer returned by a getter at each direct call.
    ///
    /// `--json` (`occam.bin.reads` v2): `rva`, `va`, `name`, `size`, `initial`, `writes[] {rva,
    /// va, func_rva, at, field?, width, value?, via?, stride?, element?}`, `escapes[]`,
    /// `reads[]` (as in `impact`, plus `stride?`, `element?`), `total_reads`, `getters[] {rva,
    /// va, name, returns, how, loads, callers[], total_callers}`, `nearest_base? {rva, va,
    /// name, distance, leas, followed}`.
    ///
    /// Also lists its getters: side-effect-free functions of at most 64 bytes returning its
    /// address, its value or a value loaded from it (`return g[i]->field`), with their callers.
    Reads {
        #[command(flatten)]
        db: DbArgs,
        /// The global: RVA/VA or symbol.
        target: String,
        /// Bytes of it to cover (8: a pointer or qword).
        #[arg(long, default_value_t = 8, value_parser = parse_u64)]
        size: u64,
        /// Also accesses through the address of this global however far below the target (the
        /// start of a struct or table holding it).
        #[arg(long, value_name = "ADDR")]
        base: Option<String>,
        /// Reads listed, the riskiest first, and callers per getter (0: all). Capped output says `TRUNCATED: showing N of M` on stderr.
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// List every read and getter caller (`--limit 0`).
        #[arg(long, conflicts_with = "limit")]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Where a global's value goes, a few hops out: the functions loading it (directly, as an
    /// indexed element, or through a pointer to it), getters returning it or a value loaded
    /// from it (`return g[i]->field`) and their callers, globals the value is stored into and
    /// their readers, and a callback stored next to such a global (a job `{fn, ..., value}`
    /// handed to a queue) reading the field from the object it is given. Each site says what
    /// happens to the value there: loaded, dereferenced at an offset, called through, stored,
    /// passed as an argument, returned.
    ///
    /// Readers are swept in address order: registers, copies and stack spills carry the value;
    /// registers are forgotten after a call (but for a getter's result), a `ret` or a jump out.
    ///
    /// `--json` (`occam.bin.flow`): `rva`, `va`, `name`, `size`, `hops`, `nodes_truncated`
    /// (`--max-nodes` stopped it), `nodes[] {id, hop, kind, label, rva, va, width, parent?,
    /// how?, functions, sites[] {rva, va, func_rva, at, insn, what, node?}, total_sites}`, and
    /// `shown`, `total`, `truncated` over the sites of every node.
    Flow {
        #[command(flatten)]
        db: DbArgs,
        /// The global: RVA/VA or symbol.
        target: String,
        /// Hops out: a getter, a store into another global, a callback's field each count one.
        #[arg(long, default_value_t = 4)]
        hops: u32,
        /// Bytes of the global (8: a pointer).
        #[arg(long, default_value_t = 8, value_parser = parse_u64)]
        size: u64,
        /// Stop adding nodes past this many (0: unlimited). Capped walks say `TRUNCATED: flow
        /// reached --max-nodes N` on stderr.
        #[arg(long, default_value_t = 64)]
        max_nodes: usize,
        /// Sites listed per node, those leading to another node first (0: all). Capped output says `TRUNCATED: showing N of M` on stderr.
        #[arg(long, default_value_t = 12)]
        limit: usize,
        /// List every site (`--limit 0`).
        #[arg(long, conflicts_with = "limit")]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// The arguments of each call a function makes, in program order: what `rcx`, `rdx`, `r8`,
    /// `r9` and the stack argument slots `[rsp+0x20]`... hold at the call (Win64), to read
    /// registration and builder tables (`register(id, "name", &handler)` hundreds of times).
    ///
    /// A forward dataflow over the function's blocks follows immediates (`mov`, `xor r, r`),
    /// addresses (`lea r, [rip+x]`: functions, strings, data), values loaded from globals,
    /// copies, constant offsets, the stack pointer and stack slots written with a register or
    /// an immediate; where paths meet, a value survives only if every path agrees. A call
    /// overwrites the volatile registers and leaves a token for its result in `rax`, so a later
    /// call passing it on shows `call#k` (the k-th listed call) or `ret@0x<call rva>`. Also
    /// 8- to 64-bit immediates, sign and zero extension, constant `or`/`and`/`shl`/`inc`, the
    /// function's own arguments narrowed (`(u32)arg1`, `(i32)arg2`) and fields loaded through an
    /// argument, a call's result or a global pointer (`dword[arg0+0x10]`, `[call#1+0x48]`); an 8-
    /// or 16-bit write (`mov r8b, 1`) knows only its low bytes. Register arguments are trimmed
    /// to what the callee reads when that is known, and trailing ones still holding what an
    /// earlier call left are dropped; stack arguments are shown for callees taking four or more.
    /// `xmm` arguments are not followed (`?`).
    ///
    /// `--json` (`occam.bin.call-args` v2): `rva`, `va`, `function`, `instructions`, `callees[]
    /// {rva, va, name}`, `depth`, `calls[] {index, rva, va, kind, callee_rva?, callee_va?,
    /// callee, args[] {index, loc, kind, value?, width?, signed?, base?, rva?, va?, target?,
    /// string?, call_rva?, call?, param?, offset?, fields[]?, callers[]? {rva, va, func_rva, func,
    /// arg}, callers_total?, text}, resolved}`, `args_total`, `args_resolved`, `calls_resolved`.
    CallArgs {
        #[command(flatten)]
        db: DbArgs,
        /// The function (RVA/VA or symbol; an address inside it works too).
        func: String,
        /// Only calls to these functions or imports (RVA/VA or symbol, comma-separated); omit
        /// to list every call (direct, through an import slot, or through a register holding a
        /// known function).
        #[arg(long, value_delimiter = ',')]
        callee: Vec<String>,
        /// Follow the function's own arguments (`arg1`) into its callers, this many levels
        /// up: each lists what every caller passes there (`arg1 <- {0x10 x3, ?}`, at most 64
        /// call sites).
        #[arg(long, default_value_t = 0)]
        depth: u32,
        #[arg(long)]
        json: bool,
    },
    /// Which direct callees of a function bring in given imports or internal sinks: each
    /// callee's call closure (direct calls and tail jumps, as `deps` walks it) is `pure` (no
    /// import matching `--by`, no `--sink`) or `tainted`, with its entries (functions calling
    /// matching imports themselves, and the sinks it reaches) and the deepest function every
    /// call path to them passes through (`cut`: the one call to remove to drop them all). The
    /// same chain is given over the whole closure. Each callee counts the indirect edges
    /// leaving its closure, which `pure` cannot vouch for. Give `--by`, `--sink` or both.
    ///
    /// `--json` (`occam.bin.split-imports`): `root`, `root_rva`, `by[]`, `sinks[]`, `depth`,
    /// `functions`, `closure_truncated`, `shown`/`total`/`truncated` (entries over the callees),
    /// `pure`, `tainted`, `callees[] {rva, va, name, class,
    /// functions, indirect, imports[] {dll, name, sites}, sinks[], entries[] {rva, va, name,
    /// sink, imports[]}, total_entries, cut?, cut_chain[]}`, `cut?`, `cut_chain[]`,
    /// `completeness` (as in `impact`).
    #[command(group(clap::ArgGroup::new("matches").required(true).multiple(true).args(["by", "sink"])))]
    SplitImports {
        #[command(flatten)]
        db: DbArgs,
        /// The function: RVA/VA or symbol.
        target: String,
        /// Imports to split by: an import matches when its DLL or name contains one
        /// (`d3d12,dxgi`, case-insensitive).
        #[arg(long, value_delimiter = ',')]
        by: Vec<String>,
        /// Internal functions that taint like a matching import, not walked into: RVA/VA or
        /// symbol (comma-separated or repeated; `@file` reads them from a file, one or more
        /// per line, `#` comments).
        #[arg(long, value_delimiter = ',')]
        sink: Vec<String>,
        /// Call levels below the function.
        #[arg(long, default_value_t = 16)]
        depth: u32,
        /// Stop walking past this many functions (0: unlimited). Capped walks say `TRUNCATED:
        /// closure reached --max-functions N` on stderr.
        #[arg(long, default_value_t = 4096)]
        max_functions: usize,
        /// Do not walk into this function: taint does not cross it (comma-separated, repeated
        /// or `@file`).
        #[arg(long, value_delimiter = ',')]
        stop: Vec<String>,
        /// Entries and imports listed per callee, and indirect sites per kind for the whole
        /// closure (0: all). Capped output says `TRUNCATED: showing N of M` on stderr.
        #[arg(long, default_value_t = 8)]
        limit: usize,
        /// List every entry, import and site (`--limit 0`).
        #[arg(long, conflicts_with = "limit")]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Run the whole-binary structural pass once and store it beside the index (`an_*`
    /// tables, see `sql --schema`): thin getters and setters, callback registrations (function
    /// addresses stored into globals, objects or passed to calls), lock and atomic operations
    /// on globals (also through wrappers given their address), subsystem clusters (Louvain over
    /// call, callback, shared-global, vtable and string edges, hubs with 100+ callers or 300+
    /// callees left out, communities over 1500 functions split again), each labeled by its
    /// most specific RTTI class, string or import, with the DLLs it uses (directly, and
    /// through calls passing no hub and entering no function called from 8+ other clusters
    /// from outside its own), and the couplings between clusters. `clusters`, `couplings` and `seams` run it first when it is missing.
    ///
    /// `--json` (`occam.bin.analyze`): the counts and timings (see docs/json-schemas.md).
    Analyze {
        #[command(flatten)]
        db: DbArgs,
        /// Worker threads (default: every core).
        #[arg(long, default_value_t = 0)]
        threads: usize,
        /// Rebuild the analysis even when it is current.
        #[arg(long)]
        force: bool,
        #[arg(long)]
        json: bool,
    },
    /// The subsystems `analyze` found, largest first: size, label, cohesion, the strings, RTTI
    /// classes and imports most specific to each, the DLLs it uses (directly and through
    /// non-hub calls), and the members most called from outside it.
    ///
    /// `--json` (`occam.bin.clusters`): `analysis`, `total`, `clusters[] {id, label, size,
    /// internal_calls, external_calls, cohesion, strings[], rtti[], imports[], taint[],
    /// entries[]}`.
    Clusters {
        #[command(flatten)]
        db: DbArgs,
        /// Only clusters using a DLL containing one of these (`d3d12_xs,xg_xs`).
        #[arg(long, value_delimiter = ',')]
        taint: Vec<String>,
        /// Only clusters whose label or a tag contains this text.
        #[arg(long)]
        filter: Option<String>,
        /// Clusters listed (0: all). Capped output says `TRUNCATED: showing N of M` on stderr.
        #[arg(long, default_value_t = 30)]
        limit: usize,
        /// List every cluster (`--limit 0`).
        #[arg(long, conflicts_with = "limit")]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Cross-cluster couplings, highest signal first: globals written in one cluster and read
    /// in another (directly or through a getter), locks taken in one and given in another,
    /// and callbacks one registers into another; with the locks whose operations are
    /// one-sided (`dec without inc`) or shared by several clusters. `crosses` marks edges
    /// between clusters using the boundary DLLs and clusters that do not (`--taint`, default
    /// d3d12, xg_xs, xmem, AcpHal, xapu, chad, XboxBvh, FidelityFX); with `--taint`, only
    /// those are listed.
    ///
    /// `--json` (`occam.bin.couplings`): `boundary[]`, `crossing_only`, `cluster?`, `total`,
    /// `couplings[]`, `total_locks`, `locks[]`.
    Couplings {
        #[command(flatten)]
        db: DbArgs,
        /// Only couplings touching this cluster: an id, or text in its label.
        #[arg(long)]
        cluster: Option<String>,
        /// The boundary DLLs; given, only couplings and locks crossing it are listed.
        #[arg(long, value_delimiter = ',')]
        taint: Vec<String>,
        /// Only lock couplings.
        #[arg(long)]
        locks_only: bool,
        /// Couplings and locks listed, each (0: all). Capped output says `TRUNCATED: showing N of M` on stderr.
        #[arg(long, default_value_t = 25)]
        limit: usize,
        /// List every coupling and lock (`--limit 0`).
        #[arg(long, conflicts_with = "limit")]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Whole-binary cut points towards given imports or internal sinks: gates every call
    /// path from many functions to a matching import or sink passes through (replace the gate
    /// and they, and the pure code they call, are free of them), largest first, with the
    /// chains from the biggest gated roots down to each gate; and the largest match-free call
    /// trees called from tainted code (`pure_roots`). Over direct calls and tail jumps only.
    /// Give `--by`, `--sink` or both.
    ///
    /// `--json` (`occam.bin.seams`): `by[]`, `sinks[]`, `stop[]`, `min_size`, `functions`,
    /// `tainted`, `entries`, `gates[]`, `total_gates`, `pure_roots[]`, `total_pure_roots`.
    #[command(group(clap::ArgGroup::new("matches").required(true).multiple(true).args(["by", "sink"])))]
    Seams {
        #[command(flatten)]
        db: DbArgs,
        /// Imports to cut towards: an import matches when its DLL or name contains one
        /// (`d3d12,dxgi`, case-insensitive).
        #[arg(long, value_delimiter = ',')]
        by: Vec<String>,
        /// Internal functions that taint like a matching import, their own calls dropped:
        /// RVA/VA or symbol (comma-separated, repeated or `@file`).
        #[arg(long, value_delimiter = ',')]
        sink: Vec<String>,
        /// Treat these functions as absent (comma-separated, repeated or `@file`): an
        /// allocator or logger every subsystem calls.
        #[arg(long, value_delimiter = ',')]
        stop: Vec<String>,
        /// Leave out gates and pure roots separating fewer functions.
        #[arg(long, default_value_t = 20)]
        min_size: usize,
        /// Gates and pure roots listed, each (0: all, measuring every candidate). Capped output
        /// says `TRUNCATED` on stderr.
        #[arg(long, default_value_t = 15)]
        limit: usize,
        /// List every gate and pure root (`--limit 0`).
        #[arg(long, conflicts_with = "limit")]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Record a name, C signature and/or comment at an address (persisted in the index's overlay).
    Annotate {
        #[command(flatten)]
        db: DbArgs,
        target: String,
        #[arg(long)]
        name: Option<String>,
        /// C prototype, e.g. `float __fastcall Player::Tick(Player *this, float dt)`; for data, a type like `Player *`.
        #[arg(long)]
        sig: Option<String>,
        #[arg(long)]
        comment: Option<String>,
        #[arg(long)]
        provenance: Option<String>,
        #[arg(long)]
        confidence: Option<f64>,
        /// Declare what the function is (repeatable); kept with the overlay. `allocator`: `deps`
        /// counts calls to it as allocator calls, as with `--allocator`.
        #[arg(long, value_enum)]
        role: Vec<Role>,
        /// Withdraw a declared role (repeatable).
        #[arg(long, value_enum)]
        remove_role: Vec<Role>,
        /// Delete the annotation at the target.
        #[arg(long, conflicts_with_all = ["name", "sig", "comment"])]
        remove: bool,
        #[arg(long)]
        json: bool,
    },
    /// Rename an address (shorthand for `annotate --name`).
    Rename {
        #[command(flatten)]
        db: DbArgs,
        target: String,
        name: String,
        #[arg(long)]
        provenance: Option<String>,
        #[arg(long)]
        confidence: Option<f64>,
    },
    /// User struct definitions used by `decompile` and `data`.
    Struct {
        #[command(flatten)]
        db: DbArgs,
        #[command(subcommand)]
        op: StructOp,
        #[arg(long, global = true)]
        json: bool,
    },
    /// Read-only SQL over the binary's index; `--schema` lists each table's columns and what
    /// their values mean.
    #[command(long_about = sql_long_about())]
    Sql {
        #[command(flatten)]
        db: DbArgs,
        #[arg(required_unless_present = "schema")]
        query: Option<String>,
        /// List the index tables, their columns and what the values mean instead of querying.
        #[arg(long, conflicts_with = "query")]
        schema: bool,
        #[command(flatten)]
        rows: sql_cmd::RowArgs,
    },
    /// Resolve one or more RVAs/VAs to `fn+off` + `file:line` (PDB, then PE exports, then the
    /// containing `.pdata` function as `FUN_<va>+off`), or search symbols by `--find`. `--json`:
    /// `[[rva, {symbol, symbol_rva, offset, function_rva, name, raw_name, source, file, line} | null]]`;
    /// with `--find`: `query`, `shown`, `total`, `truncated`, `symbols[]`.
    Sym {
        /// Path to PE binary (`.exe`/`.dll`) or standalone `.pdb`.
        binary: PathBuf,
        /// Explicit PDB path (auto-discovers adjacent/CodeView PDB if omitted).
        #[arg(long)]
        pdb: Option<PathBuf>,
        /// Search symbols by substring instead of resolving RVAs.
        #[arg(long)]
        find: Option<String>,
        /// Matches listed for `--find` (0: all). Capped output says `TRUNCATED: showing N of M` on stderr.
        #[arg(long, default_value_t = 30)]
        limit: usize,
        /// List every `--find` match (`--limit 0`).
        #[arg(long, conflicts_with = "limit")]
        all: bool,
        /// Skip PDB line-table lookup for faster batch symbolization.
        #[arg(long)]
        no_lines: bool,
        /// Emit structured JSON.
        #[arg(long)]
        json: bool,
        /// One or more RVAs or VAs, hex with or without `0x`.
        addrs: Vec<String>,
    },
    /// Inspect PE headers, sections, data directories (TLS, load config, ...), CodeView PDB GUID,
    /// `.pdata` count, exports, and imports.
    Pe {
        /// Path to PE binary (`.exe`/`.dll`).
        binary: PathBuf,
        /// Include full export list.
        #[arg(long)]
        exports: bool,
        /// Include full import list.
        #[arg(long)]
        imports: bool,
        /// Filter exports/imports by substring.
        #[arg(long)]
        filter: Option<String>,
        /// Emit structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Fast AOB byte-pattern scan (`"48 8B 05 ?? ?? ?? ?? 48 85 C0"`) with section and symbol
    /// attribution (`FUN_<va>+off` inside unnamed `.pdata` functions). `--json`: `pattern`,
    /// `shown`, `total`, `truncated`, `hits[] {file_offset, rva, va, section, function_rva?,
    /// symbol?, symbol_rva?, offset?}`.
    Scan {
        /// Path to PE binary (`.exe`/`.dll`).
        binary: PathBuf,
        /// Byte pattern with `??` / `?` wildcards.
        pattern: String,
        /// Restrict scan to a single section name (e.g. `.text`).
        #[arg(long)]
        section: Option<String>,
        /// Explicit PDB path for symbol attribution.
        #[arg(long)]
        pdb: Option<PathBuf>,
        /// Matches listed (0: all); every match is counted. Capped output says `TRUNCATED: showing N of M` on stderr.
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// List every match (`--limit 0`).
        #[arg(long, conflicts_with = "limit")]
        all: bool,
        /// Emit structured JSON.
        #[arg(long)]
        json: bool,
    },
}

fn print_disasm(out: &mut impl Write, res: &occam_bin::DisasmResult) -> Result<()> {
    let site = match (res.site_rva, res.site_insn_rva) {
        (Some(s), Some(i)) if s != i => format!(" | around 0x{s:x} (inside 0x{i:x})"),
        (Some(s), _) => format!(" | around 0x{s:x}"),
        _ => String::new(),
    };
    writeln!(
        out,
        "DISASM {} | 0x{:x}..0x{:x}{} | {}{site}",
        res.path,
        res.start_rva,
        res.end_rva,
        if res.bounded_by_function {
            ""
        } else {
            " (unbounded)"
        },
        res.symbol.as_deref().unwrap_or("<unknown>")
    )?;
    if let Some(s) = &res.signature {
        writeln!(out, "  // {s}")?;
    }
    if let Some(c) = &res.comment {
        writeln!(out, "  // {c}")?;
    }
    for ins in &res.instructions {
        let mark = if res.site_insn_rva == Some(ins.rva) {
            ">"
        } else {
            " "
        };
        match &ins.annotation {
            Some(note) => writeln!(
                out,
                " {mark}0x{:<8x}  {:<26}  {:<36} ; {}",
                ins.rva, ins.bytes, ins.text, note
            )?,
            None => writeln!(
                out,
                " {mark}0x{:<8x}  {:<26}  {}",
                ins.rva, ins.bytes, ins.text
            )?,
        }
    }
    if res.truncated {
        let why = match res.stop_reason {
            StopReason::Count => "--count reached".to_string(),
            StopReason::Cap => format!(
                "{UNBOUNDED_CAP}-instruction cap outside any known function (pass --count or --len)"
            ),
            StopReason::EndOfData => "section bytes ended".to_string(),
            r => r.as_str().to_string(),
        };
        let rest = match res.function_end_rva {
            Some(end) if end > res.end_rva => format!(", function continues to 0x{end:x}"),
            _ => String::new(),
        };
        writeln!(
            out,
            "  TRUNCATED at 0x{:x} after {} instructions: {why}{rest}",
            res.end_rva,
            res.instructions.len()
        )?;
    } else if !res.bounded_by_function
        && let Some(end) = res.function_end_rva
        && res.end_rva > end
    {
        writeln!(out, "  // ran past the function end 0x{end:x}")?;
    }
    Ok(())
}

fn print_icall(out: &mut impl Write, ev: &occam_decomp::trace::IcallEvidence) -> Result<()> {
    writeln!(
        out,
        "ICALL 0x{:x} in {} | {} | {}",
        ev.rva, ev.func, ev.insn, ev.shape
    )?;
    if let (Some(slot), Some(off)) = (ev.slot, ev.slot_offset) {
        writeln!(
            out,
            "  slot {slot} (+0x{off:x}) of the {}",
            ev.object.as_deref().unwrap_or("object")
        )?;
    }
    writeln!(out, "  certainty: {} ({})", ev.certainty, ev.reason)?;
    writeln!(out, "  targets ({} total):", ev.total_targets)?;
    for t in &ev.targets {
        writeln!(out, "    0x{:<8x} {}", t.func_rva, t.func)?;
        for c in t.conditions.iter().take(4) {
            writeln!(out, "        when {c}")?;
        }
        for v in &t.vtables {
            writeln!(out, "        in {} ({}) @0x{:x}", v.name, v.source, v.rva)?;
            for i in &v.installed_by {
                writeln!(
                    out,
                    "          installed by {} (0x{:x}) into {}",
                    i.at, i.rva, i.object
                )?;
            }
            if v.total_installs > v.installed_by.len() {
                writeln!(
                    out,
                    "          ... {} more install(s) (raise --installs)",
                    v.total_installs - v.installed_by.len()
                )?;
            }
        }
        if t.total_vtables > t.vtables.len() {
            writeln!(
                out,
                "        ... in {} more vtable(s) (raise --vtables)",
                t.total_vtables - t.vtables.len()
            )?;
        }
    }
    if let Some(t) = &ev.trace {
        let r = occam_decomp::trace::TraceReport {
            direction: "backward",
            start: if ev.shape == "vtable" {
                "vtable pointer".into()
            } else {
                "code pointer".into()
            },
            start_rva: ev.rva,
            depth: 0,
            root: t.clone(),
            leaves: Vec::new(),
            lost: Vec::new(),
            assumptions: Vec::new(),
            functions: Vec::new(),
            truncated: false,
            complete: false,
        };
        let text = occam_decomp::trace::to_text(&r);
        writeln!(out, "  trace:")?;
        for l in text.lines().skip(1) {
            writeln!(out, "  {l}")?;
        }
    }
    Ok(())
}

/// A path as `a -> b =[vtable vftable_x+0x88]=> c`: calls as arrows, other edges by kind.
/// What a function is declared to be (`annotate --role`).
#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Role {
    Allocator,
}

impl Role {
    fn as_str(self) -> &'static str {
        match self {
            Self::Allocator => "allocator",
        }
    }
}

/// Targets listed in a file (`-`: stdin), one per line or comma-separated; blank lines and `#`
/// comments are skipped.
fn read_targets_file(path: &Path) -> Result<Vec<String>> {
    let text = if path.as_os_str() == "-" {
        std::io::read_to_string(std::io::stdin())?
    } else {
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?
    };
    Ok(text
        .lines()
        .map(|l| l.split('#').next().unwrap_or(""))
        .flat_map(|l| l.split(','))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(String::from)
        .collect())
}

/// An `impact`/`reads` read: site, instruction and what it does with the value.
/// The indirect edges leaving a set of functions, loudest when the result looks like a proof
/// of nothing (`empty`).
/// Resolve function specs (RVA/VA or symbol); `@path` reads more from a file: separated by
/// commas or whitespace, `#` starting a comment.
fn resolve_list(db: &occam_bin::BinDb, specs: &[String]) -> Result<Vec<u32>> {
    let mut out = Vec::new();
    for spec in specs {
        let spec = spec.trim();
        if let Some(path) = spec.strip_prefix('@') {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("reading function list {path}"))?;
            for line in text.lines() {
                let line = line.split('#').next().unwrap_or("");
                for s in line.split(|c: char| c == ',' || c.is_whitespace()) {
                    if !s.is_empty() {
                        out.push(db.resolve(s).with_context(|| format!("{path}: {s}"))?);
                    }
                }
            }
        } else if !spec.is_empty() {
            out.push(db.resolve(spec)?);
        }
    }
    Ok(out)
}

/// `--by` filters and sink names for a report header.
fn match_label<'a>(by: &[String], sinks: impl Iterator<Item = &'a str>) -> String {
    let mut parts: Vec<String> = by.to_vec();
    parts.extend(sinks.map(|s| format!("sink {s}")));
    parts.join(",")
}

fn print_completeness(
    out: &mut dyn Write,
    c: &occam_bin::Completeness,
    what: &str,
    empty: bool,
) -> Result<()> {
    if c.complete {
        writeln!(out, "  complete: no indirect edge leaves {what}")?;
        return Ok(());
    }
    writeln!(
        out,
        "  INCOMPLETE: {} leave {what} unfollowed{}",
        c.summary(),
        if empty {
            "; 0 found is NOT proof of no effect"
        } else {
            "; effects beyond them are not seen"
        }
    )?;
    for (name, list) in [
        ("unresolved", &c.unresolved_indirect_calls),
        ("dispatch", &c.table_dispatches),
        ("tail jump", &c.tail_jumps),
        ("callback", &c.callback_escapes),
    ] {
        for site in &list.sites {
            writeln!(
                out,
                "    {name:<10} 0x{:<8x} {:<36} {}",
                site.rva, site.at, site.detail
            )?;
        }
    }
    let (shown, total) = completeness_counts(c);
    truncated_notice(shown, total, "indirect-edge sites");
    Ok(())
}

fn print_getter(out: &mut dyn Write, g: &occam_bin::Getter) -> Result<()> {
    let callers: std::collections::BTreeSet<&str> = g
        .callers
        .iter()
        .map(|c| c.at.split('+').next().unwrap_or(&c.at))
        .collect();
    writeln!(
        out,
        "  getter {} returns {} in {}: {} call(s){}",
        g.name,
        g.returns,
        g.how,
        g.total_callers,
        if callers.is_empty() {
            String::new()
        } else {
            format!(
                " from {}{}",
                callers.into_iter().collect::<Vec<_>>().join(", "),
                if g.total_callers > g.callers.len() {
                    " ..."
                } else {
                    ""
                }
            )
        }
    )?;
    Ok(())
}

/// ` [indexed, stride 0x58]` for an element of an array of records, else nothing.
fn indexed_text(stride: u32, element: Option<u64>) -> String {
    match (stride, element) {
        (0, _) => String::new(),
        (s, Some(e)) => format!(" [indexed, stride 0x{s:x}, element {e}]"),
        (s, None) => format!(" [indexed, stride 0x{s:x}]"),
    }
}

fn read_text(rd: &occam_bin::impact::ImpactRead) -> String {
    let mut why = rd
        .flags
        .iter()
        .map(|f| match (f.as_str(), rd.compared) {
            ("compare", Some(c)) => format!("compare with 0x{c:x}"),
            _ => f.clone(),
        })
        .collect::<Vec<_>>()
        .join(", ");
    if !rd.waits.is_empty() {
        why.push_str(&format!(" ({})", rd.waits.join(", ")));
    }
    let field = if rd.field > 0 {
        format!(" [+0x{:x}]", rd.field)
    } else {
        String::new()
    };
    let via = rd
        .via
        .as_ref()
        .map(|v| format!(" (pointer from {v})"))
        .unwrap_or_default();
    let stride = indexed_text(rd.stride, rd.element);
    format!("{:<36} [{}]{field}{stride}  {why}{via}", rd.at, rd.insn)
        .trim_end()
        .to_string()
}

fn path_text(nodes: &[occam_bin::GraphNode]) -> String {
    let mut text = nodes[0].name.clone();
    for n in &nodes[1..] {
        match n.via.as_deref() {
            Some("call" | "jmp" | "icall" | "ijmp") | None => {
                text.push_str(&format!(" -> {}", n.name))
            }
            Some(via) => text.push_str(&format!(" =[{via}]=> {}", n.name)),
        }
    }
    text
}

/// A `bin sql` error naming a missing column or table, with the columns of the tables the
/// query names (or every table's name).
fn sql_error_hint(e: anyhow::Error, query: &str) -> anyhow::Error {
    let msg = format!("{e:#}");
    let no_table = msg.contains("no such table");
    if !no_table && !msg.contains("no such column") {
        return e;
    }
    let words: std::collections::HashSet<String> = query
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .map(|w| w.to_ascii_lowercase())
        .collect();
    let tables = occam_bin::schema_tables();
    let named: Vec<String> = tables
        .iter()
        .filter(|t| words.contains(&t.name))
        .map(|t| {
            let cols: Vec<&str> = t.columns.iter().map(|(n, _)| n.as_str()).collect();
            format!("  {}({})", t.name, cols.join(", "))
        })
        .collect();
    let mut hint = msg;
    if no_table || named.is_empty() {
        let names: Vec<&str> = tables.iter().map(|t| t.name.as_str()).collect();
        hint.push_str(&format!("\ntables: {}", names.join(", ")));
    }
    if !named.is_empty() {
        hint.push_str("\ncolumns:\n");
        hint.push_str(&named.join("\n"));
    }
    hint.push_str("\n(`occam bin sql <binary> --schema` explains every column)");
    anyhow::anyhow!(hint)
}

/// `bin sql --help`: the tables and their columns, from the index schema.
fn sql_long_about() -> String {
    let mut s = String::from(
        "Read-only SQL over the binary's index (bounded by --limit). `--schema` adds column types \
         and what the values mean.\n\nTables:",
    );
    for t in occam_bin::schema_tables() {
        let cols: Vec<&str> = t.columns.iter().map(|(n, _)| n.as_str()).collect();
        s.push_str(&format!("\n  {}({})", t.name, cols.join(", ")));
    }
    s
}

/// A versioned report (`docs/json-schemas.md`): `schema`, `schema_version` and `binary` lead,
/// followed by the payload's fields.
/// One `deps` root on a line: its category counts and verdict; with `list`, the shown
/// categories' findings (deduplicated, up to `limit`) on one line each.
fn print_deps_summary(
    out: &mut impl Write,
    r: &occam_bin::DepsReport,
    shown: &dyn Fn(DepsCategory) -> bool,
    list: bool,
    limit: usize,
) -> Result<()> {
    let found = |v: &[occam_bin::deps::Finding]| -> Vec<String> {
        v.iter()
            .map(|f| match (&f.dll, &f.name) {
                (Some(d), Some(n)) => format!("{d}!{n}"),
                _ => f.detail.clone(),
            })
            .collect()
    };
    let cats: [(DepsCategory, Vec<String>); 8] = [
        (DepsCategory::Tls, found(&r.tls)),
        (DepsCategory::Imports, found(&r.imports)),
        (DepsCategory::Indirect, found(&r.indirect)),
        (
            DepsCategory::Globals,
            r.globals
                .iter()
                .map(|g| format!("{}{}", g.name, if g.writes > 0 { " (w)" } else { "" }))
                .collect(),
        ),
        (DepsCategory::Syscalls, found(&r.syscalls)),
        (DepsCategory::Allocators, found(&r.allocators)),
        (DepsCategory::Stopped, found(&r.stopped)),
        (
            DepsCategory::Strings,
            r.strings.iter().map(|s| s.text.clone()).collect(),
        ),
    ];
    let written = r.globals.iter().filter(|g| g.writes > 0).count();
    let counts: Vec<String> = cats
        .iter()
        .filter(|(c, _)| shown(*c))
        .map(|(c, items)| match c {
            DepsCategory::Globals => format!("globals {} ({written} written)", items.len()),
            _ => format!("{} {}", c.key(), items.len()),
        })
        .collect();
    writeln!(
        out,
        "0x{:<8x} {} | {} fn{} | {} | {}",
        r.root_rva,
        r.root,
        r.functions.len(),
        if r.closure_truncated {
            " (walk stopped at --max-functions)"
        } else {
            ""
        },
        counts.join(", "),
        if r.self_contained {
            "self-contained"
        } else {
            "has external dependencies"
        }
    )?;
    if !list {
        return Ok(());
    }
    for (c, items) in &cats {
        if !shown(*c) || items.is_empty() {
            continue;
        }
        let mut seen = std::collections::HashSet::new();
        let uniq: Vec<&str> = items
            .iter()
            .map(String::as_str)
            .filter(|i| seen.insert(*i))
            .collect();
        writeln!(
            out,
            "    {}: {}{}",
            c.key(),
            uniq[..uniq.len().min(limit)].join(", "),
            if uniq.len() > limit {
                format!(" (+{} more)", uniq.len() - limit)
            } else {
                String::new()
            }
        )?;
    }
    Ok(())
}

fn report(db: &BinDb, schema: &str, version: u32, body: serde_json::Value) -> serde_json::Value {
    let mut m = serde_json::Map::new();
    m.insert("schema".into(), json!(format!("occam.bin.{schema}")));
    m.insert("schema_version".into(), json!(version));
    m.insert("binary".into(), json!(db.binary_meta()));
    if let serde_json::Value::Object(o) = body {
        m.extend(o);
    }
    serde_json::Value::Object(m)
}

fn json_out(out: &mut impl Write, v: &impl serde::Serialize) -> Result<()> {
    writeln!(out, "{}", serde_json::to_string_pretty(v)?)?;
    Ok(())
}

/// Where the record after the last one read would start, when fewer than `count` were read.
fn next_record(recs: &[DataRecord], stride: Option<u64>, count: u32) -> Option<u64> {
    if recs.len() >= count as usize {
        return None;
    }
    let last = recs.last()?;
    let at = last.offset.or(last.rva.map(u64::from))?;
    at.checked_add(stride.unwrap_or(last.size).max(1))
}

/// `--limit N` (0: no limit) or `--all` as a row cap.
fn row_cap(limit: usize, all: bool) -> usize {
    if all || limit == 0 { usize::MAX } else { limit }
}

/// Rows were cut short by `--limit`: says so on stderr, so stdout stays the rows alone.
fn truncated_notice(shown: usize, total: usize, what: &str) {
    if shown < total {
        eprintln!("TRUNCATED: showing {shown} of {total} {what} (pass --all or --limit 0 for all)");
    }
}

/// A walk stopped at its `--max-functions`/`--max-nodes` cap: says so on stderr, like
/// [`truncated_notice`].
fn walk_cap_notice(hit: bool, what: &str, flag: &str, cap: usize) {
    if hit {
        eprintln!(
            "TRUNCATED: {what} reached {flag} {cap} (pass {flag} N or {flag} 0 for unlimited)"
        );
    }
}

/// A JSON report with the `--limit` fields of its main list: `shown`, `total` and `truncated`.
fn with_cap(mut v: serde_json::Value, shown: usize, total: usize) -> serde_json::Value {
    if let serde_json::Value::Object(m) = &mut v {
        m.insert("shown".into(), json!(shown));
        m.insert("total".into(), json!(total));
        m.insert("truncated".into(), json!(shown < total));
    }
    v
}

/// Shown and total sites over the categories of a completeness report.
fn completeness_counts(c: &occam_bin::Completeness) -> (usize, usize) {
    [
        &c.unresolved_indirect_calls,
        &c.table_dispatches,
        &c.tail_jumps,
        &c.callback_escapes,
    ]
    .iter()
    .fold((0, 0), |(s, t), l| (s + l.sites.len(), t + l.count))
}

fn parse_value(s: &str) -> Result<u64> {
    let s = s.trim();
    match s.strip_prefix('-') {
        Some(rest) => Ok((parse_hex_or_dec_u64(rest)? as i64).wrapping_neg() as u64),
        None => parse_hex_or_dec_u64(s),
    }
}

/// Validate a signature or data type against the overlay's structs before storing it.
fn check_signature(db: &BinDb, sig: &str) -> Result<()> {
    let program = BinProgram::new(db);
    let resolve = |n: &str| program.user_type(n);
    if sig.contains('(') {
        parse_signature(sig, &resolve)?;
    } else {
        parse_type_decl(sig, &resolve)?;
    }
    Ok(())
}

pub fn run(cmd: BinCommand, out: &mut impl Write) -> Result<()> {
    match cmd {
        BinCommand::Index { db, force, json } => {
            let t = std::time::Instant::now();
            let db = db.open(force)?;
            let info = db.info()?;
            if json {
                return json_out(
                    out,
                    &report(
                        &db,
                        "index",
                        1,
                        json!({ "info": info, "ms": t.elapsed().as_secs_f64() * 1e3 }),
                    ),
                );
            }
            writeln!(
                out,
                "INDEX {} | sha256={} | layout={} base=0x{:x}{} | {:.0} ms{}",
                info.binary,
                &info.sha256[..16],
                info.layout,
                info.image_base,
                if info.image_base != info.header_image_base {
                    format!(" (header 0x{:x})", info.header_image_base)
                } else {
                    String::new()
                },
                t.elapsed().as_secs_f64() * 1e3,
                if info.built.is_some() {
                    " (built)"
                } else {
                    " (cached)"
                }
            )?;
            writeln!(out, "DB {}", info.db)?;
            let counts: Vec<String> = info
                .counts
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            writeln!(out, "{}", counts.join(" "))?;
            if let Some(s) = &info.built {
                writeln!(
                    out,
                    "build: rtti+ptrs {:.0} ms, decode {:.0} ms ({} insns, {} threads), strings {:.0} ms, symbols {:.0} ms, insert {:.0} ms, indexes {:.0} ms",
                    s.ms_rtti_ptrs,
                    s.ms_decode,
                    s.instructions,
                    s.threads,
                    s.ms_strings,
                    s.ms_symbols,
                    s.ms_insert,
                    s.ms_indexes
                )?;
                if let Some(p) = &s.pdb {
                    writeln!(out, "pdb: {p}")?;
                }
            }
        }
        BinCommand::Xrefs {
            db,
            target,
            string,
            from,
            via_base,
            base,
            through_getters,
            limit,
            all,
            json,
        } => {
            let limit = row_cap(limit, all);
            let db = db.open(false)?;
            let base = base.map(|b| db.resolve(&b)).transpose()?;
            let resolved = if string {
                None
            } else {
                db.resolve(&target).ok()
            };
            match resolved {
                Some(rva) => {
                    let (mut hits, mut total) = if from {
                        db.xrefs_from(rva, limit)?
                    } else {
                        db.xrefs_to(rva, limit)?
                    };
                    if via_base.is_some() || base.is_some() {
                        let reach = via_base.unwrap_or(0x100) as u32;
                        let extra = db.xrefs_via_base(rva, reach, base)?;
                        total += extra.len();
                        let room = limit.saturating_sub(hits.len());
                        hits.extend(extra.into_iter().take(room));
                    }
                    if through_getters {
                        let extra = db.xrefs_through_getters(rva)?;
                        total += extra.len();
                        let room = limit.saturating_sub(hits.len());
                        hits.extend(extra.into_iter().take(room));
                    }
                    if json {
                        // Distinct functions holding the listed references (code refs only).
                        let mut callers: Vec<(String, u32)> = hits
                            .iter()
                            .filter_map(|h| h.func_rva)
                            .collect::<std::collections::BTreeSet<_>>()
                            .into_iter()
                            .map(|f| (db.func_label(f), f))
                            .collect();
                        callers.sort();
                        let callers: Vec<_> = callers
                            .into_iter()
                            .map(|(name, rva)| json!({ "name": name, "rva": rva, "va": db.pe.image_base + rva as u64 }))
                            .collect();
                        return json_out(
                            out,
                            &report(
                                &db,
                                "xrefs",
                                2,
                                json!({
                                    "target_kind": "address",
                                    "target": db.label(rva),
                                    "rva": rva,
                                    "va": db.pe.image_base + rva as u64,
                                    "direction": if from { "from" } else { "to" },
                                    "total": total,
                                    "shown": hits.len(),
                                    "truncated": hits.len() < total,
                                    "xrefs": hits,
                                    "functions": callers,
                                }),
                            ),
                        );
                    }
                    writeln!(
                        out,
                        "XREFS {} {} (0x{rva:x}): {total}",
                        if from { "from" } else { "to" },
                        db.label(rva)
                    )?;
                    for h in &hits {
                        let what = if from { &h.to } else { &h.from };
                        let base = h
                            .base
                            .as_ref()
                            .map(|b| match (h.stride, h.element) {
                                (Some(s), Some(e)) => {
                                    format!(" (via {b}, indexed, stride 0x{s:x}, element {e})")
                                }
                                (Some(s), None) => format!(" (via {b}, indexed, stride 0x{s:x})"),
                                (None, _) => format!(" (via {b})"),
                            })
                            .unwrap_or_default();
                        writeln!(
                            out,
                            "  0x{:<8x} {:<6} {what}{base}",
                            if from { h.to_rva } else { h.from_rva },
                            h.kind,
                        )?;
                    }
                    truncated_notice(hits.len(), total, "references");
                }
                None => {
                    // Up to 20 matching strings, each with up to `--limit` references.
                    let max_strings = if limit == usize::MAX { usize::MAX } else { 20 };
                    let (strs, total) =
                        db.strings(Some(&target), false, false, limit, max_strings, 0)?;
                    if strs.is_empty() {
                        bail!("'{target}' is not an address, symbol or indexed string");
                    }
                    let refs_total: usize = strs.iter().map(|s| s.xref_count.unwrap_or(0)).sum();
                    let refs_shown: usize = strs.iter().map(|s| s.xrefs.len()).sum();
                    let truncated = strs.len() < total || refs_shown < refs_total;
                    if json {
                        return json_out(
                            out,
                            &report(
                                &db,
                                "xrefs",
                                2,
                                json!({
                                    "target_kind": "string",
                                    "string": target,
                                    "total_strings": total,
                                    "shown": strs.len(),
                                    "truncated": truncated,
                                    "strings": strs,
                                }),
                            ),
                        );
                    }
                    for s in &strs {
                        writeln!(out, "STRING 0x{:<8x} {:?}", s.rva, s.text)?;
                        for h in &s.xrefs {
                            writeln!(out, "  0x{:<8x} {:<6} {}", h.from_rva, h.kind, h.from)?;
                        }
                        if s.xrefs.is_empty() {
                            writeln!(out, "  (no references)")?;
                        }
                    }
                    truncated_notice(strs.len(), total, "strings");
                    truncated_notice(refs_shown, refs_total, "references to the listed strings");
                }
            }
        }
        BinCommand::Strings {
            db,
            pattern,
            regex,
            ignore_case,
            with_xrefs,
            limit,
            all,
            offset,
            json,
        } => {
            let db = db.open(false)?;
            let (hits, total) = db.strings(
                pattern.as_deref(),
                regex,
                ignore_case,
                with_xrefs.unwrap_or(0),
                row_cap(limit, all),
                offset,
            )?;
            // Strings from `--offset` on: `total` counts them all.
            let after = total.saturating_sub(offset);
            if json {
                let mut v = with_cap(json!({ "offset": offset }), hits.len(), after);
                v["total"] = json!(total);
                v["strings"] = json!(hits);
                return json_out(out, &v);
            }
            writeln!(out, "STRINGS {total} match")?;
            for s in &hits {
                let text: String = s.text.chars().take(160).collect();
                writeln!(
                    out,
                    "  0x{:<8x} {} {:?}",
                    s.rva,
                    if s.enc == "utf16" { "W" } else { " " },
                    text
                )?;
                for h in &s.xrefs {
                    writeln!(
                        out,
                        "      <- 0x{:<8x} {:<5} {}",
                        h.from_rva, h.kind, h.from
                    )?;
                }
            }
            if offset > 0 {
                truncated_notice(
                    hits.len(),
                    after,
                    &format!("strings past --offset {offset}"),
                );
            } else {
                truncated_notice(hits.len(), total, "strings");
            }
        }
        BinCommand::Rtti {
            db,
            at: Some(at),
            json,
            ..
        } => {
            let db = db.open(false)?;
            let rva = db.resolve(&at)?;
            let Some(l) = db.rtti_at(rva)? else {
                bail!(
                    "0x{rva:x} ({}) is not in an indexed vtable or RTTI record",
                    db.label(rva)
                );
            };
            if json {
                return json_out(out, &report(&db, "rtti-at", 1, json!(l)));
            }
            let class = l
                .class
                .as_ref()
                .map(|c| {
                    let bases: Vec<&str> = c.bases.iter().map(|b| b.name.as_str()).collect();
                    if bases.is_empty() {
                        c.name.clone()
                    } else {
                        format!("{} : {}", c.name, bases.join(", "))
                    }
                })
                .unwrap_or_else(|| "no RTTI class".into());
            let what = match (l.kind.as_str(), l.slot) {
                ("slot", Some(s)) => format!("slot {s}"),
                ("vtable", _) => "vtable start".into(),
                ("col_pointer", _) => "locator pointer before the vtable".into(),
                ("col", _) => "complete object locator".into(),
                (k, _) => k.replace('_', " "),
            };
            writeln!(out, "RTTI 0x{:x}: {what} of {class}", l.rva)?;
            for v in &l.vtables {
                writeln!(
                    out,
                    "  vtable 0x{:x} {} ({}, offset 0x{:x}, {} slots)",
                    v.vtable.rva, v.vtable.name, v.source, v.vtable.offset, v.vtable.slot_count
                )?;
                if v.installs.is_empty() {
                    writeln!(out, "    installed by: none indexed")?;
                }
                for i in &v.installs {
                    writeln!(out, "    installed by {} into {}", i.at, i.object)?;
                }
                for s in &v.vtable.slots {
                    let mark = if l.slot == Some(s.slot) && v.vtable.rva <= l.rva {
                        ">"
                    } else {
                        " "
                    };
                    writeln!(out, "   {mark}[{:>3}] 0x{:<8x} {}", s.slot, s.rva, s.name)?;
                }
            }
        }
        BinCommand::Rtti {
            db,
            filter,
            vtables,
            slots,
            limit,
            all,
            json,
            ..
        } => {
            let db = db.open(false)?;
            let (classes, total) = db.rtti(
                filter.as_deref(),
                vtables || slots,
                slots,
                row_cap(limit, all),
            )?;
            if json {
                let mut v = with_cap(json!({}), classes.len(), total);
                v["classes"] = json!(classes);
                return json_out(out, &v);
            }
            writeln!(out, "RTTI {total} classes")?;
            for c in &classes {
                let bases: Vec<String> = c
                    .bases
                    .iter()
                    .map(|b| {
                        if b.mdisp != 0 {
                            format!("{}@0x{:x}", b.name, b.mdisp)
                        } else {
                            b.name.clone()
                        }
                    })
                    .collect();
                writeln!(
                    out,
                    "  {}{}  td=0x{:x}",
                    c.name,
                    if bases.is_empty() {
                        String::new()
                    } else {
                        format!(" : {}", bases.join(", "))
                    },
                    c.td_rva
                )?;
                for v in &c.vtables {
                    writeln!(
                        out,
                        "    vtable 0x{:<8x} off=0x{:x} slots={} {}",
                        v.rva, v.offset, v.slot_count, v.name
                    )?;
                    for s in &v.slots {
                        writeln!(out, "      [{:>3}] 0x{:<8x} {}", s.slot, s.rva, s.name)?;
                    }
                }
            }
            truncated_notice(classes.len(), total, "classes");
        }
        BinCommand::Const {
            db,
            value,
            limit,
            all,
            json,
        } => {
            let db = db.open(false)?;
            let v = parse_value(&value)?;
            let (funcs, total, count) = db.consts(v, row_cap(limit, all))?;
            if json {
                return json_out(
                    out,
                    &json!({
                        "value": v,
                        "total": total,
                        "function_count": count,
                        "shown": funcs.len(),
                        "truncated": funcs.len() < count,
                        "functions": funcs,
                    }),
                );
            }
            writeln!(out, "CONST 0x{v:x}: {total} use(s) in {count} function(s)")?;
            for f in &funcs {
                let sites: Vec<String> = f
                    .hits
                    .iter()
                    .map(|h| {
                        let w = if h.width == f.hits[0].width {
                            String::new()
                        } else {
                            format!(" w={}", h.width)
                        };
                        format!("+0x{:x}{w}", h.rva - f.rva)
                    })
                    .collect();
                writeln!(
                    out,
                    "  0x{:<8x} {} ({}, w={}): {}",
                    f.rva,
                    f.name,
                    f.hits.len(),
                    f.hits[0].width,
                    sites.join(" ")
                )?;
            }
            truncated_notice(funcs.len(), count, "functions");
        }
        BinCommand::Hash {
            db,
            mut names,
            names_file,
            strings,
            algo,
            fold,
            seed,
            table,
            stride,
            field,
            count,
            unaligned,
            found,
            limit,
            all,
            json,
        } => {
            let db = db.open(false)?;
            if let Some(path) = names_file {
                let text = if path.as_os_str() == "-" {
                    std::io::read_to_string(std::io::stdin())?
                } else {
                    std::fs::read_to_string(&path)
                        .with_context(|| format!("reading {}", path.display()))?
                };
                names.extend(
                    text.lines()
                        .map(|l| l.trim())
                        .filter(|l| !l.is_empty())
                        .map(String::from),
                );
            }
            let table = match table {
                Some(t) => Some(occam_bin::HashTable {
                    rva: db.resolve(&t)?,
                    stride: u32::try_from(stride.unwrap_or(0)).context("--stride too large")?,
                    field: u32::try_from(field).context("--field too large")?,
                    count,
                }),
                None => None,
            };
            let fold = match fold {
                FoldArg::None => occam_bin::Fold::None,
                FoldArg::Lower => occam_bin::Fold::Lower,
                FoldArg::Upper => occam_bin::Fold::Upper,
            };
            let r = db.hash_lookup(&occam_bin::HashOptions {
                algos: algo,
                fold,
                seed,
                names,
                strings,
                table,
                unaligned,
                found_only: found,
                limit: row_cap(limit, all),
            })?;
            if json {
                let v = report(&db, "hash", 1, json!(r));
                return json_out(out, &with_cap(v, r.names.len(), r.total));
            }
            let fold = match r.fold {
                occam_bin::Fold::None => String::new(),
                occam_bin::Fold::Lower => " (lowercased)".into(),
                occam_bin::Fold::Upper => " (uppercased)".into(),
            };
            let seed = r
                .seed
                .as_ref()
                .map_or(String::new(), |s| format!(" seed {s}"));
            writeln!(
                out,
                "HASH {}{fold}{seed} | {} of {} name(s) found",
                r.algos.join(","),
                r.found,
                r.hashed
            )?;
            let width = r
                .names
                .iter()
                .map(|n| n.name.len())
                .max()
                .unwrap_or(0)
                .min(40);
            for n in &r.names {
                let hashes: Vec<String> = n
                    .hashes
                    .iter()
                    .map(|h| format!("{}={}", h.algo, h.value))
                    .collect();
                let at = n
                    .string_rva
                    .map_or(String::new(), |s| format!(" (string 0x{s:x})"));
                writeln!(
                    out,
                    "  {:<width$}  {}{at}{}",
                    n.name,
                    hashes.join(" "),
                    if n.hits == 0 { "  -" } else { "" }
                )?;
                for h in n
                    .hashes
                    .iter()
                    .filter(|h| !(h.code.is_empty() && h.data.is_empty() && h.rows.is_empty()))
                {
                    let few = |v: Vec<String>| -> String {
                        let more = v.len().saturating_sub(6);
                        let mut s: Vec<String> = v.into_iter().take(6).collect();
                        if more > 0 {
                            s.push(format!("+{more}"));
                        }
                        s.join(", ")
                    };
                    let tag = if n.hashes.len() > 1 {
                        format!("{} ", h.algo)
                    } else {
                        String::new()
                    };
                    if !h.code.is_empty() {
                        let v = h.code.iter().map(|c| c.at.clone()).collect();
                        writeln!(out, "    {tag}code {}: {}", h.code.len(), few(v))?;
                    }
                    if !h.data.is_empty() {
                        let v = h
                            .data
                            .iter()
                            .map(|d| {
                                format!(
                                    "{} 0x{:x} {}{}",
                                    d.section,
                                    d.rva,
                                    d.label,
                                    if d.aligned { "" } else { " (unaligned)" }
                                )
                            })
                            .collect();
                        writeln!(out, "    {tag}data {}: {}", h.data.len(), few(v))?;
                    }
                    if !h.rows.is_empty() {
                        let v = h.rows.iter().map(|x| format!("#{}", x.index)).collect();
                        writeln!(out, "    {tag}rows {}: {}", h.rows.len(), few(v))?;
                    }
                }
            }
            if let Some(t) = &r.table {
                let un: Vec<String> = t
                    .unmatched
                    .iter()
                    .map(|u| format!("#{}={}", u.index, u.value))
                    .collect();
                writeln!(
                    out,
                    "TABLE 0x{:x} stride 0x{:x} field 0x{:x} | {} row(s), {} matched, {} unmatched{}{}",
                    t.rva,
                    t.stride,
                    t.field,
                    t.rows,
                    t.matched,
                    t.unmatched_total,
                    if un.is_empty() { "" } else { ": " },
                    un.join(" ")
                )?;
                truncated_notice(
                    t.unmatched.len(),
                    t.unmatched_total as usize,
                    "unmatched rows",
                );
            }
            truncated_notice(r.names.len(), r.total, "names");
        }
        BinCommand::Graph {
            db,
            target,
            depth,
            dir,
            collapse_thunks,
            max_nodes,
            edges,
            json,
        } => {
            let db = db.open(false)?;
            let eo = edges.options(&db)?;
            let root = db.resolve(&target)?;
            let root = db.function_containing(root).map(|f| f.rva).unwrap_or(root);
            let dir = match dir {
                DirArg::Callers => Direction::Callers,
                DirArg::Callees => Direction::Callees,
                DirArg::Both => Direction::Both,
            };
            let g = db.graph(root, depth, dir, collapse_thunks, max_nodes, &eo)?;
            if json {
                return json_out(out, &g);
            }
            walk_cap_notice(g.truncated, "graph", "--max-nodes", max_nodes);
            let name = |r: u32| {
                g.nodes
                    .iter()
                    .find(|n| n.rva == r)
                    .map(|n| n.name.clone())
                    .unwrap_or_else(|| format!("0x{r:x}"))
            };
            writeln!(
                out,
                "GRAPH {} nodes={} edges={}{}",
                name(g.root),
                g.nodes.len(),
                g.edges.len(),
                if g.truncated {
                    " (truncated: raise --max-nodes)"
                } else {
                    ""
                }
            )?;
            for n in &g.nodes {
                let outs: Vec<String> = g
                    .edges
                    .iter()
                    .filter(|e| e.from == n.rva)
                    .map(|e| match (e.kind.as_str(), &e.detail) {
                        ("call" | "jmp" | "icall" | "ijmp", _) => name(e.to),
                        (k, Some(d)) => format!("{} [{k} {d}]", name(e.to)),
                        (k, None) => format!("{} [{k}]", name(e.to)),
                    })
                    .collect();
                if outs.is_empty() {
                    continue;
                }
                writeln!(out, "  [{}] {} -> {}", n.depth, n.name, outs.join(", "))?;
            }
        }
        BinCommand::Path {
            db,
            from,
            to,
            max_depth,
            edges,
            json,
        } => {
            let db = db.open(false)?;
            let eo = edges.options(&db)?;
            let (a, b) = (db.resolve(&from)?, db.resolve(&to)?);
            let p = db.path(a, b, max_depth, 200_000, &eo)?;
            if json {
                return json_out(out, &json!({ "from": a, "to": b, "path": p }));
            }
            match p {
                Some(nodes) => {
                    writeln!(out, "PATH ({} hops) {}", nodes.len() - 1, path_text(&nodes))?
                }
                None => writeln!(out, "PATH none within {max_depth} hops")?,
            }
        }
        BinCommand::Reachable {
            db,
            from,
            to,
            max_depth,
            stop,
            json,
        } => {
            let db = db.open(false)?;
            let a = db.resolve(&from)?;
            let targets = to
                .iter()
                .map(|t| db.resolve(t))
                .collect::<Result<Vec<_>>>()?;
            let stop = stop
                .iter()
                .map(|s| Ok(db.thunk_final(db.resolve(s)?)))
                .collect::<Result<_>>()?;
            let r = db.reachable(a, &targets, max_depth, 200_000, &stop)?;
            if json {
                return json_out(
                    out,
                    &report(
                        &db,
                        "reachable",
                        1,
                        json!({
                            "from": db.func_label(a),
                            "from_rva": a,
                            "max_depth": max_depth,
                            "targets": r,
                        }),
                    ),
                );
            }
            writeln!(
                out,
                "REACHABLE from {} (max depth {max_depth})",
                db.func_label(a)
            )?;
            for t in &r {
                let to = match t.thunk_to {
                    Some(f) => format!("0x{:x} (thunk -> 0x{f:x})", t.to),
                    None => format!("0x{:x}", t.to),
                };
                match &t.path {
                    Some(p) => writeln!(
                        out,
                        "  {to:<10} {:<28} {:<8} ({} hops) {}",
                        t.name,
                        t.how,
                        p.len() - 1,
                        path_text(p)
                    )?,
                    None => writeln!(out, "  {to:<10} {:<28} none", t.name)?,
                }
            }
        }
        BinCommand::StructAccess {
            db,
            target,
            reg,
            depth,
            deref,
            accesses,
            limit,
            all,
            json,
        } => {
            let limit = row_cap(limit, all);
            let db = db.open(false)?;
            let rva = db.resolve(&target)?;
            let opts = StructAccessOptions {
                reg,
                depth,
                deref,
                max_accesses: if accesses || json { limit } else { 0 },
                ..Default::default()
            };
            let sa = db.struct_access(rva, &opts)?;
            if json {
                let v = report(&db, "struct-access", 1, json!(sa));
                return json_out(out, &with_cap(v, sa.accesses.len(), sa.total_accesses));
            }
            writeln!(
                out,
                "STRUCT-ACCESS {} via {} ({} accesses in {} functions: {})",
                sa.root,
                sa.reg,
                sa.total_accesses,
                sa.functions.len(),
                sa.functions.join(", ")
            )?;
            for f in &sa.fields {
                let widths: Vec<String> = f.widths.iter().map(|w| w.to_string()).collect();
                let mut extra = String::new();
                if !f.values.is_empty() {
                    let v: Vec<String> = f.values.iter().map(|v| format!("0x{v:x}")).collect();
                    extra.push_str(&format!(" vals={}", v.join(",")));
                }
                if !f.vcall_slots.is_empty() {
                    let v: Vec<String> = f.vcall_slots.iter().map(|s| s.to_string()).collect();
                    extra.push_str(&format!(" vcall_slots={}", v.join(",")));
                }
                writeln!(
                    out,
                    "  {:<18} w={:<5} {:<14} {:<9} n={:<3}{extra}",
                    f.field,
                    widths.join("/"),
                    f.access.join(","),
                    f.ty.join(","),
                    f.count
                )?;
            }
            for a in &sa.accesses {
                writeln!(
                    out,
                    "    0x{:<8x} {:<18} {:<6} {}  ({})",
                    a.rva, a.field, a.access, a.insn, a.func
                )?;
            }
            if !sa.complete {
                writeln!(
                    out,
                    "  INCOMPLETE: the pointer escapes at {} sites",
                    sa.escapes.len()
                )?;
                for e in sa.escapes.iter().take(limit) {
                    writeln!(
                        out,
                        "    0x{:<8x} {:<18} {:<17} {} {}  ({})",
                        e.rva, e.field, e.kind, e.reg, e.insn, e.func
                    )?;
                }
                truncated_notice(
                    sa.escapes.len().min(limit),
                    sa.escapes.len(),
                    "escape sites",
                );
            }
            if accesses {
                truncated_notice(sa.accesses.len(), sa.total_accesses, "accesses");
            }
        }
        BinCommand::Ir {
            db,
            target,
            max_insns,
            keep_dead,
            inline_depth,
            unroll_loops,
            slice_ret,
            slice_store,
            ghidra_dir,
            json,
        } => {
            let db = db.open(false)?;
            if !db.pe.is_64 {
                bail!("ir supports x86-64 binaries only");
            }
            let rva = db.resolve(&target)?;
            let g = GhidraInstall::discover(ghidra_dir.as_deref())?;
            let lifter = occam_decomp::x86_64_lifter(&g)?;
            let opts = occam_decomp::ir::IrOptions {
                max_insns,
                keep_dead,
                inline_depth,
                unroll_loops,
            };
            let crit = match (slice_ret, slice_store) {
                (true, _) => Some(occam_decomp::ir::Criterion::Ret),
                (false, Some(spec)) => {
                    let (addr, bytes) = match spec.rsplit_once(':') {
                        Some((a, b)) => (a, parse_hex_or_dec_u64(b)?),
                        None => (spec.as_str(), 8),
                    };
                    let addr = db.va(db.resolve(addr)?);
                    Some(occam_decomp::ir::Criterion::Store { addr, bytes })
                }
                (false, None) => None,
            };
            let mut f = occam_decomp::ir::lift_indexed(&lifter, &db, rva, &opts)?;
            if let Some(c) = &crit {
                f = occam_decomp::ir::slice(&f, c)?;
            }
            if json {
                return json_out(out, &report(&db, "ir", f.schema_version, json!(f)));
            }
            write!(out, "{}", occam_decomp::ir::to_text(&f))?;
        }
        BinCommand::Trace {
            db,
            target,
            forward,
            reg,
            ret,
            float,
            global,
            depth,
            max_nodes,
            max_callers,
            ghidra_dir,
            json,
        } => {
            let db = db.open(false)?;
            if !db.pe.is_64 {
                bail!("trace supports x86-64 binaries only");
            }
            let rva = db.resolve(&target)?;
            let g = GhidraInstall::discover(ghidra_dir.as_deref())?;
            let lifter = occam_decomp::x86_64_lifter(&g)?;
            let program = BinProgram::new(&db);
            let mut builder = occam_decomp::ir::Builder::new(&lifter, &program)?;
            let start = match (reg, ret, global) {
                (Some(r), _, _) => Start::Reg(rva, r),
                (_, true, _) => Start::Ret(rva, float),
                (_, _, Some(b)) => Start::Global(rva, b as u32),
                _ => Start::Site(rva),
            };
            let opts = TraceOptions {
                depth,
                max_nodes,
                max_callers,
                ..Default::default()
            };
            let r = if forward {
                occam_decomp::trace::trace_forward(&mut builder, &db, &start, &opts)?
            } else {
                occam_decomp::trace::trace_backward(&mut builder, &db, &start, &opts)?
            };
            if json {
                return json_out(
                    out,
                    &report(&db, "trace", occam_decomp::trace::SCHEMA_VERSION, json!(r)),
                );
            }
            write!(out, "{}", occam_decomp::trace::to_text(&r))?;
        }
        BinCommand::Icall {
            db,
            site,
            depth,
            limit,
            all,
            vtables,
            installs,
            no_trace,
            ghidra_dir,
            json,
        } => {
            let db = db.open(false)?;
            if !db.pe.is_64 {
                bail!("icall supports x86-64 binaries only");
            }
            let rva = db.resolve(&site)?;
            let g = GhidraInstall::discover(ghidra_dir.as_deref())?;
            let lifter = occam_decomp::x86_64_lifter(&g)?;
            let program = BinProgram::new(&db);
            let mut builder = occam_decomp::ir::Builder::new(&lifter, &program)?;
            let opts = TraceOptions {
                depth,
                ..Default::default()
            };
            let limits = occam_decomp::trace::IcallLimits {
                targets: row_cap(limit, all),
                vtables,
                installs,
            };
            let mut ev =
                occam_decomp::trace::icall_evidence(&mut builder, &db, rva, &opts, limits)?;
            if no_trace {
                ev.trace = None;
            }
            if json {
                let v = report(
                    &db,
                    "icall",
                    occam_decomp::trace::ICALL_SCHEMA_VERSION,
                    json!(ev),
                );
                return json_out(out, &with_cap(v, ev.targets.len(), ev.total_targets));
            }
            print_icall(out, &ev)?;
            truncated_notice(ev.targets.len(), ev.total_targets, "targets");
        }
        BinCommand::Vcalls {
            db,
            offset,
            slot,
            vtable,
            func,
            exact,
            untyped,
            limit,
            all,
            json,
        } => {
            let limit = row_cap(limit, all);
            let db = db.open(false)?;
            let func = func.map(|f| db.resolve(&f)).transpose()?;
            let mut vtables = Vec::new();
            for v in &vtable {
                let rva = db.resolve(v)?;
                if !db.is_vtable(rva)? {
                    bail!("{v} is not an indexed vtable (`occam bin rtti` lists them)");
                }
                vtables.push(rva);
            }
            let off = match (offset, slot, func) {
                (Some(o), _, _) => o,
                (_, Some(s), _) => s as u64 * 8,
                (_, _, Some(f)) => {
                    let slots: std::collections::BTreeSet<u32> =
                        db.vtable_slots_of(f)?.iter().map(|s| s.slot).collect();
                    match slots.len() {
                        0 => bail!("{} is in no indexed vtable", db.func_label(f)),
                        1 => *slots.first().unwrap() as u64 * 8,
                        _ => bail!(
                            "{} is in slots {}: give the offset or --slot",
                            db.func_label(f),
                            slots
                                .iter()
                                .map(|s| format!("{s} (+0x{:x})", s * 8))
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                    }
                }
                _ => bail!("give a slot offset, --slot or --func"),
            };
            if off % 8 != 0 {
                bail!("slot offset 0x{off:x} is not a multiple of 8");
            }
            let r = db.vcalls(&occam_bin::VcallsOptions {
                offset: off as i64,
                vtables,
                func,
                exact,
                untyped,
                limit,
            })?;
            let truncated = r.sites.len() < r.total || r.targets.len() < r.total_targets;
            if json {
                let mut v = report(&db, "vcalls", 2, json!(r));
                if let serde_json::Value::Object(m) = &mut v {
                    m.insert("shown".into(), json!(r.sites.len()));
                    m.insert("truncated".into(), json!(truncated));
                }
                return json_out(out, &v);
            }
            writeln!(
                out,
                "VCALLS slot {} (+0x{off:x}) | {} call site(s), {} vtable(s), {} distinct target(s)",
                r.slot, r.total_sites, r.total_vtables, r.total_targets
            )?;
            if let Some(f) = &r.filter {
                let mut asked: Vec<String> = f.vtables.iter().map(|v| v.name.clone()).collect();
                if let Some(func) = &f.func {
                    asked.push(format!("a vtable holding {func}"));
                }
                writeln!(
                    out,
                    "filter: receiver can have {}{} ({} vtable(s) accepted): {} matched, {} on other vtables only, {} not traced{}",
                    asked.join(" or "),
                    if f.exact || f.vtables.is_empty() {
                        ""
                    } else {
                        " or a derived vtable"
                    },
                    f.accepted.len(),
                    f.matched,
                    f.other,
                    f.untyped,
                    if f.untyped > 0 && !untyped {
                        " (list them with --untyped)"
                    } else {
                        ""
                    }
                )?;
            }
            writeln!(out, "sites:")?;
            for s in &r.sites {
                let c = &s.site;
                let recv = match &s.receiver {
                    Some(x) => {
                        let mut names: Vec<String> =
                            x.vtables.iter().take(3).map(|v| v.name.clone()).collect();
                        if x.total_vtables > names.len() {
                            names.push(format!("+{} more", x.total_vtables - names.len()));
                        }
                        format!(
                            "  <- {} {} ({}{}): {}",
                            x.how,
                            x.object,
                            x.via,
                            if x.partial { ", partial" } else { "" },
                            names.join(", ")
                        )
                    }
                    None if r.filter.is_some() => "  <- not traced".into(),
                    None => String::new(),
                };
                writeln!(
                    out,
                    "  0x{:<8x} {:<4} [{}+0x{:x}]  {}{}{recv}",
                    c.rva,
                    c.kind,
                    c.base,
                    c.disp.unwrap_or(0),
                    c.at,
                    if c.form == "dispatch_mem" {
                        " via guard dispatch"
                    } else {
                        ""
                    }
                )?;
            }
            writeln!(out, "targets:")?;
            for t in &r.targets {
                let names: Vec<String> = t
                    .vtables
                    .iter()
                    .take(4)
                    .map(|v| format!("{} ({})", v.name, v.source))
                    .collect();
                writeln!(
                    out,
                    "  0x{:<8x} {}  in {}{}",
                    t.func_rva,
                    t.func,
                    names.join(", "),
                    if t.vtables.len() > 4 {
                        format!(" +{} more", t.vtables.len() - 4)
                    } else {
                        String::new()
                    }
                )?;
            }
            truncated_notice(r.sites.len(), r.total, "call sites");
            truncated_notice(r.targets.len(), r.total_targets, "targets");
        }
        BinCommand::Deps {
            db,
            mut targets,
            targets_file,
            depth,
            max_functions,
            allocators,
            stops,
            only,
            dll,
            exclude_dll,
            limit,
            all,
            json,
        } => {
            let limit = row_cap(limit, all);
            let db = db.open(false)?;
            let batch = targets_file.is_some() || targets.len() > 1;
            if let Some(path) = targets_file {
                targets.extend(read_targets_file(&path)?);
            }
            let mut roots = Vec::new();
            let mut bad = Vec::new();
            for t in &targets {
                match db.resolve(t) {
                    Ok(rva) => roots.push(rva),
                    Err(e) => bad.push(format!("{t}: {e}")),
                }
            }
            if !bad.is_empty() {
                bail!(
                    "{} target(s) not resolved:\n  {}",
                    bad.len(),
                    bad.join("\n  ")
                );
            }
            if roots.is_empty() {
                bail!("no targets");
            }
            let opts = occam_bin::DepsOptions {
                depth,
                max_functions,
                allocators: allocators
                    .iter()
                    .map(|a| db.resolve(a))
                    .collect::<Result<_>>()?,
                stop: stops.iter().map(|a| db.resolve(a)).collect::<Result<_>>()?,
                leaves: Vec::new(),
            };
            let shown = |c: DepsCategory| only.is_empty() || only.contains(&c);
            let filters =
                (!only.is_empty() || !dll.is_empty() || !exclude_dll.is_empty()).then(|| {
                    let only: Vec<&str> = only.iter().map(|c| c.key()).collect();
                    json!({ "only": only, "dll": dll, "exclude_dll": exclude_dll })
                });
            // The report's JSON without the categories `--only` leaves out.
            let body = |r: &occam_bin::DepsReport| {
                let mut v = json!(r);
                if let serde_json::Value::Object(m) = &mut v {
                    for c in DepsCategory::value_variants() {
                        if !shown(*c) {
                            m.remove(c.key());
                        }
                    }
                }
                v
            };
            let with_filters = |mut v: serde_json::Value| {
                if let (Some(f), serde_json::Value::Object(m)) = (&filters, &mut v) {
                    m.insert("filters".into(), f.clone());
                }
                v
            };
            if batch {
                let mut reports = Vec::with_capacity(roots.len());
                for &rva in &roots {
                    let mut r = db.deps(rva, &opts)?;
                    r.filter_dlls(&dll, &exclude_dll);
                    reports.push(r);
                }
                if json {
                    let roots: Vec<_> = reports.iter().map(body).collect();
                    let v = report(
                        &db,
                        "deps-batch",
                        2,
                        json!({ "depth": depth, "roots": roots }),
                    );
                    return json_out(out, &with_filters(v));
                }
                let capped = reports.iter().filter(|r| r.closure_truncated).count();
                walk_cap_notice(
                    capped > 0,
                    &format!("closure of {capped} of {} root(s)", reports.len()),
                    "--max-functions",
                    max_functions,
                );
                writeln!(out, "DEPS {} root(s) to depth {depth}", reports.len())?;
                for r in &reports {
                    print_deps_summary(out, r, &shown, !only.is_empty(), limit)?;
                }
                return Ok(());
            }
            let mut r = db.deps(roots[0], &opts)?;
            r.filter_dlls(&dll, &exclude_dll);
            if json {
                return json_out(out, &with_filters(report(&db, "deps", 2, body(&r))));
            }
            walk_cap_notice(
                r.closure_truncated,
                "closure",
                "--max-functions",
                max_functions,
            );
            writeln!(
                out,
                "DEPS {} | {} function(s) to depth {}{} | {}",
                r.root,
                r.functions.len(),
                r.depth,
                if r.closure_truncated {
                    " (walk stopped at --max-functions)"
                } else {
                    ""
                },
                if r.self_contained {
                    "self-contained"
                } else {
                    "has external dependencies"
                }
            )?;
            let cats: [(DepsCategory, &str, &Vec<occam_bin::deps::Finding>); 6] = [
                (DepsCategory::Tls, "TLS", &r.tls),
                (DepsCategory::Imports, "IMPORTS", &r.imports),
                (DepsCategory::Indirect, "INDIRECT", &r.indirect),
                (DepsCategory::Syscalls, "SYSCALLS", &r.syscalls),
                (DepsCategory::Allocators, "ALLOCATORS", &r.allocators),
                (DepsCategory::Stopped, "NOT WALKED", &r.stopped),
            ];
            for (cat, name, list) in cats {
                if !shown(cat) {
                    continue;
                }
                writeln!(out, "{name}: {}", list.len())?;
                for f in list.iter().take(limit) {
                    writeln!(
                        out,
                        "  0x{:<8x} {:<36} {}  [{}]",
                        f.rva, f.at, f.detail, f.insn
                    )?;
                    if f.path.len() > 1 {
                        writeln!(out, "      via {}", f.path.join(" > "))?;
                    }
                }
                truncated_notice(
                    list.len().min(limit),
                    list.len(),
                    &format!("{} findings", cat.key()),
                );
            }
            if shown(DepsCategory::Globals) {
                let writes = r.globals.iter().filter(|g| g.writes > 0).count();
                writeln!(out, "GLOBALS: {} ({} written)", r.globals.len(), writes)?;
                for g in r.globals.iter().take(limit) {
                    writeln!(
                        out,
                        "  0x{:<8x} {:<28} {} read(s), {} write(s)  {}",
                        g.rva,
                        g.name,
                        g.reads,
                        g.writes,
                        g.sites.first().cloned().unwrap_or_default()
                    )?;
                }
                truncated_notice(r.globals.len().min(limit), r.globals.len(), "globals");
            }
            if shown(DepsCategory::Strings) {
                writeln!(out, "STRINGS: {}", r.strings.len())?;
                for s in r.strings.iter().take(limit) {
                    writeln!(
                        out,
                        "  0x{:<8x} depth {:<2} {}  at {}{}",
                        s.rva,
                        s.depth,
                        s.text,
                        s.sites[0],
                        if s.uses > 1 {
                            format!(" (+{} more)", s.uses - 1)
                        } else {
                            String::new()
                        }
                    )?;
                }
                truncated_notice(r.strings.len().min(limit), r.strings.len(), "strings");
            }
        }
        BinCommand::VcallSources {
            db,
            returns,
            globals,
            tls,
            slot,
            depth,
            limit,
            all,
            json,
        } => {
            let db = db.open(false)?;
            if returns.is_empty() && globals.is_empty() && tls.is_none() {
                bail!("give a source: --returns, --globals and/or --tls");
            }
            let resolve =
                |v: &[String]| v.iter().map(|t| db.resolve(t)).collect::<Result<Vec<_>>>();
            let r = db.vcall_sources(&SourceOptions {
                returns: resolve(&returns)?,
                globals: resolve(&globals)?,
                tls: tls.map(|t| t.into_iter().map(|o| o as i64).collect()),
                slot: slot.map(|s| s as i64),
                depth,
                limit: row_cap(limit, all),
            })?;
            if json {
                let v = report(&db, "vcall-sources", 1, json!(r));
                return json_out(out, &with_cap(v, r.calls.len(), r.total));
            }
            writeln!(
                out,
                "VCALL-SOURCES | {} call(s) | {} function(s) followed",
                r.total, r.functions_followed
            )?;
            for c in &r.calls {
                let from = c
                    .from
                    .as_ref()
                    .map(|f| format!("  (from {f})"))
                    .unwrap_or_default();
                writeln!(
                    out,
                    "  0x{:<8x} {:<28} {}  vtable +0x{:x} slot +0x{:x} ({})  [{}]{from}",
                    c.rva,
                    c.at,
                    c.object,
                    c.vptr,
                    c.slot,
                    c.slot / 8,
                    c.insn
                )?;
            }
            truncated_notice(r.calls.len(), r.total, "calls");
        }
        BinCommand::FieldScan {
            db,
            disps,
            base,
            funcs,
            reads,
            writes,
            limit,
            all,
            json,
        } => {
            let db = db.open(false)?;
            let funcs = funcs
                .iter()
                .map(|f| {
                    let r = db.resolve(f)?;
                    Ok(db.function_containing(r).map(|x| x.rva).unwrap_or(r))
                })
                .collect::<Result<Vec<_>>>()?;
            let base = base
                .map(|b| {
                    occam_bin::field_scan::parse_gpr64(&b)
                        .ok_or_else(|| anyhow::anyhow!("'{b}' is not a 64-bit register"))
                })
                .transpose()?;
            let access = match (reads, writes) {
                (true, _) => Some(AccessFilter::Reads),
                (_, true) => Some(AccessFilter::Writes),
                _ => None,
            };
            let r = db.field_scan(&FieldScanOptions {
                disps,
                base,
                funcs,
                access,
                limit: row_cap(limit, all),
            })?;
            if json {
                let v = report(&db, "field-scan", 1, json!(r));
                return json_out(out, &with_cap(v, r.matches.len(), r.total));
            }
            let disps: Vec<String> = r.disps.iter().map(|&d| signed_hex(d)).collect();
            let only = match r.access {
                Some(AccessFilter::Reads) => " reads",
                Some(AccessFilter::Writes) => " writes",
                None => "",
            };
            writeln!(
                out,
                "FIELD-SCAN [reg+{}]{only} | {} match(es) in {} function(s)",
                disps.join("], [reg+"),
                r.total,
                r.functions_scanned
            )?;
            for m in &r.matches {
                writeln!(out, "  {} ({})", m.func, m.base)?;
                for a in &m.accesses {
                    let mut extra = String::new();
                    if let Some(k) = a.mask {
                        extra.push_str(&format!("  & 0x{k:x}"));
                    }
                    if a.deref {
                        extra.push_str("  deref");
                    }
                    if let Some(x) = &a.index {
                        extra.push_str(&format!("  indexed by {x}"));
                    }
                    writeln!(
                        out,
                        "    0x{:<8x} {:<10} {:>2}  {}{extra}",
                        a.rva, a.access, a.width, a.insn
                    )?;
                }
            }
            truncated_notice(r.matches.len(), r.total, "matching functions");
        }
        BinCommand::Impact {
            db,
            targets,
            exact,
            reach,
            stop,
            sort,
            max_functions,
            limit,
            all,
            reads,
            json,
        } => {
            let limit = row_cap(limit, all);
            let db = db.open(false)?;
            let given = targets
                .iter()
                .map(|t| db.resolve(t))
                .collect::<Result<Vec<_>>>()?;
            let mut r = db.impact(
                &given,
                &occam_bin::ImpactOptions {
                    exact,
                    reach,
                    stop: stop
                        .iter()
                        .map(|s| {
                            let f = db.resolve(s)?;
                            Ok([f, db.thunk_final(f)])
                        })
                        .collect::<Result<Vec<_>>>()?
                        .concat(),
                    max_functions,
                    indirect_sites: limit,
                },
            )?;
            match sort {
                ImpactSort::Risk => {}
                ImpactSort::Depth => r.globals.sort_by_key(|g| g.depth),
                ImpactSort::Paths => r.globals.sort_by_key(|g| g.paths),
                ImpactSort::References => r.globals.sort_by_key(|g| g.references),
            }
            let total = r.globals.len();
            r.globals.truncate(limit);
            for g in &mut r.globals {
                g.reads.truncate(reads);
            }
            if json {
                let v = report(&db, "impact", 3, json!(r));
                return json_out(out, &with_cap(v, r.globals.len(), total));
            }
            walk_cap_notice(r.cut_truncated, "cut", "--max-functions", max_functions);
            let n_given = r.cut.iter().filter(|f| f.given).count();
            let added = match r.mode.as_str() {
                "reach" => "reached from them",
                "exclusive" => "only called from them",
                _ => "added",
            };
            writeln!(
                out,
                "IMPACT {} function(s) cut ({} given, {} {added}{}) | {} global(s) left unset \
                 that others read ({} also set elsewhere, {} unread elsewhere)",
                r.cut.len(),
                n_given,
                r.cut.len() - n_given,
                if r.cut_truncated {
                    ", stopped at --max-functions"
                } else {
                    ""
                },
                total,
                r.shared,
                r.unread
            )?;
            print_completeness(out, &r.completeness, "the cut", total == 0)?;
            let extra: Vec<&str> = r
                .cut
                .iter()
                .filter(|f| !f.given)
                .take(limit)
                .map(|f| f.name.as_str())
                .collect();
            if !extra.is_empty() {
                writeln!(
                    out,
                    "  also cut: {}{}",
                    extra.join(", "),
                    if r.cut.len() - n_given > extra.len() {
                        format!(" (+{} more)", r.cut.len() - n_given - extra.len())
                    } else {
                        String::new()
                    }
                )?;
            }
            if !r.skipped.is_empty() {
                let shown: Vec<String> = r
                    .skipped
                    .iter()
                    .take(limit)
                    .map(|s| format!("{} ({} references)", s.name, s.references))
                    .collect();
                writeln!(
                    out,
                    "  kept out: {}{}",
                    shown.join(", "),
                    if r.skipped.len() > shown.len() {
                        format!(" (+{} more)", r.skipped.len() - shown.len())
                    } else {
                        String::new()
                    }
                )?;
            }
            for g in &r.globals {
                let init = match g.initial {
                    Some(v) => format!("initial 0x{v:x}"),
                    None => "initial 0 (zero-initialized)".to_string(),
                };
                let why = if g.exclusive {
                    "only the cut sets it".to_string()
                } else if g.non_zero_exclusive && g.indexed_outside {
                    "only the cut sets it nonzero (the rest writes 0 or by index, maybe elsewhere)"
                        .to_string()
                } else if g.non_zero_exclusive {
                    "only the cut sets it nonzero (the rest writes 0)".to_string()
                } else if g.only_cut_values.is_empty() {
                    "only the cut sets a pointer in it that others dereference".to_string()
                } else {
                    let v: Vec<String> = g
                        .only_cut_values
                        .iter()
                        .map(|v| format!("0x{v:x}"))
                        .collect();
                    format!("only the cut sets it to {}", v.join("/"))
                };
                writeln!(out, "  0x{:<8x} {:<28} {init} | {why}", g.rva, g.name)?;
                writeln!(out, "      by {}", g.writes.join(", "))?;
                writeln!(
                    out,
                    "      writers at depth {}, {} path(s), fewest references {}",
                    g.depth, g.paths, g.references
                )?;
                for rd in &g.reads {
                    writeln!(out, "      read {}", read_text(rd))?;
                }
                if g.total_reads > g.reads.len() {
                    writeln!(
                        out,
                        "      ... {} more read(s) (raise --reads)",
                        g.total_reads - g.reads.len()
                    )?;
                }
            }
            truncated_notice(r.globals.len(), total, "globals");
        }
        BinCommand::Reads {
            db,
            target,
            size,
            base,
            limit,
            all,
            json,
        } => {
            let db = db.open(false)?;
            let rva = db.resolve(&target)?;
            let base = base.map(|b| db.resolve(&b)).transpose()?;
            if let Some(b) = base.filter(|&b| b > rva) {
                bail!("--base 0x{:x} is above the target", db.va(b));
            }
            let r = db.reads(rva, size as u32, row_cap(limit, all), base)?;
            if json {
                let v = report(&db, "reads", 2, json!(r));
                return json_out(out, &with_cap(v, r.reads.len(), r.total_reads));
            }
            let init = match r.initial {
                Some(v) => format!("file 0x{v:x}"),
                None => "file zero".into(),
            };
            writeln!(
                out,
                "READS {} (0x{:x}, {} bytes, {init}): {} read(s), {} write(s)",
                r.name,
                r.rva,
                r.size,
                r.total_reads,
                r.writes.len()
            )?;
            for w in &r.writes {
                let field = if w.field > 0 {
                    format!(" [+0x{:x}]", w.field)
                } else {
                    String::new()
                };
                let value = w.value.map(|v| format!(" = 0x{v:x}")).unwrap_or_default();
                let via = w
                    .via
                    .as_ref()
                    .map(|v| format!(" (pointer from {v})"))
                    .unwrap_or_default();
                let stride = indexed_text(w.stride, w.element);
                writeln!(out, "  write {}{field}{value}{stride}{via}", w.at)?;
            }
            for e in &r.escapes {
                writeln!(out, "  address escapes at {e}")?;
            }
            for rd in &r.reads {
                writeln!(out, "  read {}", read_text(rd))?;
            }
            truncated_notice(r.reads.len(), r.total_reads, "reads");
            for g in &r.getters {
                print_getter(out, g)?;
            }
            match &r.nearest_base {
                Some(n) if n.followed > 0 => writeln!(
                    out,
                    "  base: {} access(es) above are elements of a table at {} (0x{:x}, 0x{:x} below), the nearest global below whose address is taken",
                    n.followed, n.name, n.va, n.distance
                )?,
                Some(n) => writeln!(
                    out,
                    "  hint: no write found; {} (0x{:x}, 0x{:x} below) has its address taken {} time(s): try --base 0x{:x}",
                    n.name, n.va, n.distance, n.leas, n.va
                )?,
                None => {}
            }
        }
        BinCommand::CallArgs {
            db,
            func,
            callee,
            depth,
            json,
        } => {
            let db = db.open(false)?;
            let f = db.resolve(&func)?;
            let callees = callee
                .iter()
                .map(|c| db.resolve(c))
                .collect::<Result<Vec<_>>>()?;
            let started = std::time::Instant::now();
            let r = db.call_args(f, &occam_bin::CallArgsOptions { callees, depth })?;
            let elapsed = started.elapsed();
            if json {
                return json_out(out, &report(&db, "call-args", 2, json!(r)));
            }
            let to = if r.callees.is_empty() {
                String::new()
            } else {
                let names: Vec<&str> = r.callees.iter().map(|c| c.name.as_str()).collect();
                format!(" to {}", names.join(", "))
            };
            writeln!(
                out,
                "CALL-ARGS {} (0x{:x}): {} call(s){to} | args resolved {}/{} | {} of {} call(s) fully | {} insns, {:.2}s",
                r.function,
                r.rva,
                r.calls.len(),
                r.args_resolved,
                r.args_total,
                r.calls_resolved,
                r.calls.len(),
                r.instructions,
                elapsed.as_secs_f64(),
            )?;
            let width = r.calls.len().saturating_sub(1).to_string().len();
            for c in &r.calls {
                let args: Vec<&str> = c.args.iter().map(|a| a.text.as_str()).collect();
                writeln!(
                    out,
                    "  #{:<width$} 0x{:<8x} {}{}({})",
                    c.index,
                    c.rva,
                    if c.kind == "jmp" { "jmp " } else { "" },
                    c.callee,
                    args.join(", "),
                )?;
            }
        }
        BinCommand::Flow {
            db,
            target,
            hops,
            size,
            max_nodes,
            limit,
            all,
            json,
        } => {
            let db = db.open(false)?;
            let rva = db.resolve(&target)?;
            let r = db.flow(
                rva,
                &occam_bin::FlowOptions {
                    hops,
                    size: size as u32,
                    max_nodes,
                    sites: row_cap(limit, all),
                },
            )?;
            let (shown, total) = r
                .nodes
                .iter()
                .fold((0, 0), |(s, t), n| (s + n.sites.len(), t + n.total_sites));
            if json {
                let v = report(&db, "flow", 2, json!(r));
                return json_out(out, &with_cap(v, shown, total));
            }
            walk_cap_notice(r.nodes_truncated, "flow", "--max-nodes", max_nodes);
            writeln!(
                out,
                "FLOW {} (0x{:x}, {} bytes) | {} node(s) to {} hop(s){}",
                r.name,
                r.rva,
                r.size,
                r.nodes.len(),
                r.hops,
                if r.nodes_truncated {
                    " (stopped at --max-nodes)"
                } else {
                    ""
                }
            )?;
            // Depth-first from the root, children under their parent.
            let mut stack = vec![0usize];
            while let Some(id) = stack.pop() {
                let n = &r.nodes[id];
                let pad = "  ".repeat(n.hop as usize + 1);
                writeln!(
                    out,
                    "{pad}[{}] hop {} {} {}: {} function(s), {} site(s)",
                    n.id, n.hop, n.kind, n.label, n.functions, n.total_sites
                )?;
                if let Some(h) = &n.how {
                    writeln!(out, "{pad}    from [{}]: {h}", n.parent.unwrap_or(0))?;
                }
                for s in &n.sites {
                    let to = s.node.map(|c| format!(" -> [{c}]")).unwrap_or_default();
                    let insn = if s.insn.is_empty() {
                        String::new()
                    } else {
                        format!("  [{}]", s.insn)
                    };
                    writeln!(out, "{pad}    {:<36} {}{to}{insn}", s.at, s.what)?;
                }
                for c in r.nodes.iter().rev().filter(|c| c.parent == Some(id)) {
                    stack.push(c.id);
                }
            }
            truncated_notice(shown, total, "sites over the nodes");
        }
        BinCommand::SplitImports {
            db,
            target,
            by,
            sink,
            depth,
            max_functions,
            stop,
            limit,
            all,
            json,
        } => {
            let limit = row_cap(limit, all);
            let db = db.open(false)?;
            let root = db.resolve(&target)?;
            let r = db.split_imports(
                root,
                &occam_bin::SplitOptions {
                    by,
                    sinks: resolve_list(&db, &sink)?,
                    depth,
                    max_functions,
                    stop: resolve_list(&db, &stop)?,
                    limit,
                },
            )?;
            let (shown, total) = r.callees.iter().fold((0, 0), |(s, t), c| {
                (s + c.entries.len(), t + c.total_entries)
            });
            if json {
                let (sites_shown, sites_total) = completeness_counts(&r.completeness);
                let mut v = with_cap(report(&db, "split-imports", 2, json!(r)), shown, total);
                v["truncated"] = json!(shown < total || sites_shown < sites_total);
                return json_out(out, &v);
            }
            walk_cap_notice(
                r.closure_truncated,
                "closure",
                "--max-functions",
                max_functions,
            );
            writeln!(
                out,
                "SPLIT {} by {} | {} function(s) to depth {}{} | {} direct callee(s): {} pure, {} tainted",
                r.root,
                match_label(&r.by, r.sinks.iter().map(|f| f.name.as_str())),
                r.functions,
                r.depth,
                if r.closure_truncated {
                    " (walk stopped at --max-functions)"
                } else {
                    ""
                },
                r.callees.len(),
                r.pure,
                r.tainted
            )?;
            let chain = |c: &[occam_bin::split::SplitFunction]| {
                c.iter()
                    .map(|f| f.name.as_str())
                    .collect::<Vec<_>>()
                    .join(" > ")
            };
            if let Some(cut) = &r.cut {
                writeln!(
                    out,
                    "  every path to a match passes {} (cut: {} 0x{:x})",
                    chain(&r.cut_chain),
                    cut.name,
                    cut.rva
                )?;
            }
            for c in &r.callees {
                writeln!(
                    out,
                    "  {:<7} 0x{:<8x} {:<28} {} function(s), {} indirect edge(s), {} entr(ies)",
                    c.class, c.rva, c.name, c.functions, c.indirect, c.total_entries
                )?;
                if c.class == "pure" {
                    continue;
                }
                if !c.imports.is_empty() {
                    let imps: Vec<String> = c
                        .imports
                        .iter()
                        .take(limit)
                        .map(|i| format!("{}!{} x{}", i.dll, i.name, i.sites))
                        .collect();
                    writeln!(
                        out,
                        "      imports: {}{}",
                        imps.join(", "),
                        if c.imports.len() > imps.len() {
                            format!(" (+{} more)", c.imports.len() - imps.len())
                        } else {
                            String::new()
                        }
                    )?;
                }
                if !c.sinks.is_empty() {
                    let names: Vec<String> = c
                        .sinks
                        .iter()
                        .map(|f| format!("{} 0x{:x}", f.name, f.rva))
                        .collect();
                    writeln!(out, "      sinks: {}", names.join(", "))?;
                }
                if let Some(cut) = &c.cut {
                    writeln!(
                        out,
                        "      cut: {} 0x{:x} (every path: {})",
                        cut.name,
                        cut.rva,
                        chain(&c.cut_chain)
                    )?;
                }
                for e in &c.entries {
                    let mut what = e.imports.join(", ");
                    if e.sink {
                        what = if what.is_empty() {
                            "SINK".into()
                        } else {
                            format!("SINK, {what}")
                        };
                    }
                    writeln!(out, "      entry 0x{:<8x} {:<28} {}", e.rva, e.name, what)?;
                }
            }
            print_completeness(out, &r.completeness, "the closure", r.tainted == 0)?;
            truncated_notice(shown, total, "entries over the callees");
        }
        BinCommand::Analyze {
            db,
            threads,
            force,
            json,
        } => {
            let db = db.open(false)?;
            let r = db.analyze(&occam_bin::AnalyzeOptions { threads, force })?;
            if json {
                return json_out(out, &report(&db, "analyze", 1, json!(r)));
            }
            writeln!(
                out,
                "ANALYZE {} | {} function(s){} | {:.1} s (load {:.1}, scan {:.1} on {} threads, cluster {:.1}, write {:.1})",
                db.pe.path.display(),
                r.functions,
                if r.cached { " (cached)" } else { "" },
                r.ms_total / 1e3,
                r.ms_load / 1e3,
                r.ms_scan / 1e3,
                r.threads,
                r.ms_cluster / 1e3,
                r.ms_write / 1e3
            )?;
            writeln!(
                out,
                "  {} call edge(s), {} hub(s), {} shared; {} cluster(s) holding {} function(s), largest {}",
                r.call_edges,
                r.hubs,
                r.shared,
                r.clusters,
                r.clustered_functions,
                r.largest_cluster
            )?;
            writeln!(
                out,
                "  {} getter(s), {} setter(s), {} callback site(s), {} sync site(s) on {} global(s) ({} asymmetric)",
                r.getters, r.setters, r.callbacks, r.sync_sites, r.locks, r.asymmetric_locks
            )?;
            writeln!(
                out,
                "  {} coupling(s); {} object(s) shared by more than {} clusters left out as broadcast state",
                r.couplings,
                r.broadcast_objects,
                occam_bin::analyze::COUPLING_MAX_CLUSTERS
            )?;
        }
        BinCommand::Clusters {
            db,
            taint,
            filter,
            limit,
            all,
            json,
        } => {
            let db = db.open(false)?;
            let r = db.clusters(&occam_bin::ClustersOptions {
                taint,
                filter,
                limit: row_cap(limit, all),
            })?;
            if json {
                let v = report(&db, "clusters", 1, json!(r));
                return json_out(out, &with_cap(v, r.clusters.len(), r.total));
            }
            writeln!(
                out,
                "CLUSTERS {} | {} of {} cluster(s) shown, {} function(s) clustered, {} hub(s)",
                db.pe.path.display(),
                r.clusters.len(),
                r.total,
                r.analysis.clustered_functions,
                r.analysis.hubs
            )?;
            for c in &r.clusters {
                writeln!(
                    out,
                    "  #{:<5} {:>5} fn  cohesion {:.2}  {}",
                    c.id, c.size, c.cohesion, c.label
                )?;
                let tags = |v: &[occam_bin::structure::ClusterTag], n: usize| {
                    v.iter()
                        .take(n)
                        .map(|t| {
                            let s: String = t.text.chars().take(40).collect();
                            format!("{s} x{}", t.count)
                        })
                        .collect::<Vec<_>>()
                        .join(" | ")
                };
                if !c.rtti.is_empty() {
                    writeln!(out, "         rtti:    {}", tags(&c.rtti, 3))?;
                }
                if !c.strings.is_empty() {
                    writeln!(out, "         strings: {}", tags(&c.strings, 3))?;
                }
                if !c.imports.is_empty() {
                    writeln!(out, "         imports: {}", tags(&c.imports, 3))?;
                }
                if !c.taint.is_empty() {
                    let t: Vec<String> = c
                        .taint
                        .iter()
                        .take(8)
                        .map(|t| {
                            if t.functions > 0 {
                                format!("{} {}fn", t.dll, t.functions)
                            } else {
                                format!("{} (reach {})", t.dll, t.reach)
                            }
                        })
                        .collect();
                    writeln!(out, "         taint:   {}", t.join(", "))?;
                }
                let e: Vec<String> = c
                    .entries
                    .iter()
                    .take(3)
                    .map(|e| format!("0x{:x} ({} ext)", e.rva, e.ext_callers))
                    .collect();
                if !e.is_empty() {
                    writeln!(out, "         entries: {}", e.join(", "))?;
                }
            }
            truncated_notice(r.clusters.len(), r.total, "clusters");
        }
        BinCommand::Couplings {
            db,
            cluster,
            taint,
            locks_only,
            limit,
            all,
            json,
        } => {
            let db = db.open(false)?;
            let r = db.couplings(&occam_bin::CouplingsOptions {
                cluster,
                taint,
                locks_only,
                limit: row_cap(limit, all),
            })?;
            if json {
                let mut v = with_cap(
                    report(&db, "couplings", 1, json!(r)),
                    r.couplings.len(),
                    r.total,
                );
                v["truncated"] =
                    json!(r.couplings.len() < r.total || r.locks.len() < r.total_locks);
                return json_out(out, &v);
            }
            writeln!(
                out,
                "COUPLINGS {} | {} coupling(s){}, boundary {}{}",
                db.pe.path.display(),
                r.total,
                if r.crossing_only { " crossing it" } else { "" },
                r.boundary.join(","),
                r.cluster
                    .as_ref()
                    .map(|c| format!(" | cluster #{} {}", c.id, c.label))
                    .unwrap_or_default()
            )?;
            for c in &r.couplings {
                writeln!(
                    out,
                    "  {:<12} 0x{:<8x} {:<24} #{} {} -> #{} {}  ({}w/{}r, {} clusters{}{}{}){}",
                    c.kind,
                    c.rva,
                    c.name,
                    c.from.id,
                    c.from.label,
                    c.to.id,
                    c.to.label,
                    c.writers,
                    c.readers,
                    c.clusters,
                    if c.objects > 1 {
                        format!(", +{} like it", c.objects - 1)
                    } else {
                        String::new()
                    },
                    if c.crosses { ", CROSSES" } else { "" },
                    if c.asymmetric == Some(true) {
                        ", ASYMMETRIC"
                    } else {
                        ""
                    },
                    c.detail
                        .as_deref()
                        .map(|d| format!("  {d}"))
                        .unwrap_or_default()
                )?;
            }
            writeln!(out, "LOCKS {} listed of {}", r.locks.len(), r.total_locks)?;
            for l in &r.locks {
                let roles: Vec<String> = l.roles.iter().map(|(k, v)| format!("{k} {v}")).collect();
                writeln!(
                    out,
                    "  0x{:<8x} {:<24} {} fn [{}]{}{} initial {} | clusters {}",
                    l.rva,
                    l.name,
                    l.functions,
                    roles.join(", "),
                    if l.asymmetric {
                        format!(" ASYMMETRIC ({})", l.unpaired.join("; "))
                    } else {
                        String::new()
                    },
                    if l.crosses { " CROSSES" } else { "" },
                    l.initial.as_deref().unwrap_or("zero-filled"),
                    l.clusters
                        .iter()
                        .map(|c| format!("#{}", c.id))
                        .collect::<Vec<_>>()
                        .join(",")
                )?;
                for s in &l.sites {
                    writeln!(
                        out,
                        "      {:<8} {:<36} {}{}",
                        s.role,
                        s.at,
                        s.op,
                        s.via
                            .as_deref()
                            .map(|v| format!(" via {v}"))
                            .unwrap_or_default()
                    )?;
                }
                if l.total_sites > l.sites.len() {
                    writeln!(
                        out,
                        "      ... {} more site(s)",
                        l.total_sites - l.sites.len()
                    )?;
                }
            }
            truncated_notice(r.couplings.len(), r.total, "couplings");
            truncated_notice(r.locks.len(), r.total_locks, "locks");
        }
        BinCommand::Seams {
            db,
            by,
            sink,
            stop,
            min_size,
            limit,
            all,
            json,
        } => {
            let db = db.open(false)?;
            let r = db.seams(&occam_bin::SeamsOptions {
                by,
                sinks: resolve_list(&db, &sink)?,
                stop: resolve_list(&db, &stop)?,
                min_size,
                limit: row_cap(limit, all),
            })?;
            if json {
                let mut v = report(&db, "seams", 1, json!(r));
                v["shown"] = json!(r.gates.len() + r.pure_roots.len());
                return json_out(out, &v);
            }
            writeln!(
                out,
                "SEAMS {} by {} | {} of {} function(s) reach a match through direct calls, {} entr(ies)",
                db.pe.path.display(),
                match_label(&r.by, r.sinks.iter().map(|f| f.name.as_str())),
                r.tainted,
                r.functions,
                r.entries
            )?;
            writeln!(out, "GATES {} listed of {}", r.gates.len(), r.total_gates)?;
            for g in &r.gates {
                writeln!(
                    out,
                    "  0x{:<8x} {:<24} size {:>6} = {} gated + {} pure above | closure {}{}{}",
                    g.rva,
                    g.name,
                    g.size,
                    g.gated,
                    g.pure_above,
                    g.closure,
                    match (g.entry, g.sink) {
                        (_, true) => " | SINK",
                        (true, false) => " | ENTRY",
                        _ => "",
                    },
                    g.cluster
                        .as_ref()
                        .map(|c| format!(" | #{} {}", c.id, c.label))
                        .unwrap_or_default()
                )?;
                if !g.imports.is_empty() {
                    writeln!(out, "      imports: {}", g.imports.join(", "))?;
                }
                if !g.sinks.is_empty() {
                    let names: Vec<&str> = g.sinks.iter().map(|f| f.name.as_str()).collect();
                    writeln!(out, "      sinks: {}", names.join(", "))?;
                }
                for root in &g.roots {
                    let chain: Vec<&str> = root.chain.iter().map(|f| f.name.as_str()).collect();
                    writeln!(
                        out,
                        "      root ~{:<6} {}",
                        root.closure_estimate,
                        chain.join(" > ")
                    )?;
                }
                if g.total_roots > g.roots.len() {
                    writeln!(
                        out,
                        "      ... {} more root(s)",
                        g.total_roots - g.roots.len()
                    )?;
                }
            }
            writeln!(
                out,
                "PURE ROOTS {} listed of {} (match-free trees called from tainted code)",
                r.pure_roots.len(),
                r.total_pure_roots
            )?;
            for p in &r.pure_roots {
                writeln!(
                    out,
                    "  0x{:<8x} {:<24} closure {:>6} | {} tainted caller(s), e.g. {}{}",
                    p.rva,
                    p.name,
                    p.closure,
                    p.tainted_callers,
                    p.caller.name,
                    p.cluster
                        .as_ref()
                        .map(|c| format!(" | #{} {}", c.id, c.label))
                        .unwrap_or_default()
                )?;
            }
            if r.truncated {
                eprintln!(
                    "TRUNCATED: showing {} gates and {} pure roots; more may qualify (pass --all or --limit 0 for all)",
                    r.gates.len(),
                    r.pure_roots.len()
                );
            }
        }
        BinCommand::StructLayout {
            db,
            global,
            rtti,
            root_fn,
            depth,
            deref,
            max_functions,
            json,
        } => {
            let db = db.open(false)?;
            let root = match (global, rtti, root_fn) {
                (Some(g), _, _) => LayoutRoot::Global(db.resolve(&g)?),
                (_, Some(c), _) => LayoutRoot::Rtti(c),
                (_, _, Some(spec)) => {
                    let (f, reg) = match spec.rsplit_once(':') {
                        Some((f, r)) if occam_bin::struct_access::parse_gpr(r).is_ok() => {
                            (f.to_string(), r.to_string())
                        }
                        _ => (spec.clone(), "rcx".to_string()),
                    };
                    LayoutRoot::Function {
                        rva: db.resolve(&f)?,
                        reg,
                    }
                }
                _ => bail!("one of --global, --rtti or --root-fn is required"),
            };
            let opts = LayoutOptions {
                depth,
                deref,
                max_functions,
            };
            let l = db.struct_layout(&root, &opts)?;
            if json {
                return json_out(out, &report(&db, "struct-layout", 1, json!(l)));
            }
            writeln!(
                out,
                "STRUCT-LAYOUT {} {} ({} walks, {} functions, {} accesses){}",
                l.root_kind,
                l.root,
                l.walks.len(),
                l.functions.len(),
                l.total_accesses,
                if l.complete { " complete" } else { "" }
            )?;
            for f in &l.fields {
                let mut kinds = Vec::new();
                for (k, v) in [
                    ("load", &f.loads),
                    ("store", &f.stores),
                    ("rmw", &f.rmw),
                    ("addr", &f.addr),
                    ("vcall", &f.vcalls),
                ] {
                    if !v.is_empty() {
                        kinds.push(format!("{k}: {}", v.join(", ")));
                    }
                }
                let mut extra = String::new();
                if !f.const_writes.is_empty() {
                    let v: Vec<String> =
                        f.const_writes.iter().map(|v| format!("0x{v:x}")).collect();
                    extra.push_str(&format!(" writes={}", v.join(",")));
                }
                if !f.vcall_slots.is_empty() {
                    let v: Vec<String> = f.vcall_slots.iter().map(|s| s.to_string()).collect();
                    extra.push_str(&format!(" vcall_slots={}", v.join(",")));
                }
                writeln!(
                    out,
                    "  {:<18} w={:<2} {:<9}{extra}  {}",
                    f.field,
                    f.width,
                    f.ty.join(","),
                    kinds.join("; ")
                )?;
            }
            for e in &l.escapes {
                writeln!(
                    out,
                    "  ESCAPE 0x{:<8x} {:<18} {:<17} {} {}  ({})",
                    e.rva, e.field, e.kind, e.reg, e.insn, e.func
                )?;
            }
            for u in &l.unresolved {
                writeln!(out, "  UNRESOLVED {} {}: {}", u.kind, u.at, u.detail)?;
            }
        }
        BinCommand::Ptrs {
            db,
            target,
            count,
            json,
        } => {
            let db = db.open(false)?;
            let rva = db.resolve(&target)?;
            let width: u32 = if db.pe.is_64 { 8 } else { 4 };
            let mut ptrs = Vec::new();
            let mut stopped = None;
            for i in 0..count.min(100_000) {
                let at = rva + i * width;
                let value = if width == 8 {
                    db.pe.read_u64(at)
                } else {
                    db.pe.read_u32(at).map(u64::from)
                };
                let Some(value) = value else {
                    stopped = Some(
                        db.pe
                            .unbacked_reason(at)
                            .unwrap_or_else(|| format!("0x{at:x} is not mapped")),
                    );
                    break;
                };
                ptrs.push(json!({
                    "index": i,
                    "rva": at,
                    "value": value,
                    "target_rva": db.pe.ptr_to_rva(value),
                    "what": db.describe_pointer(value),
                }));
            }
            if json {
                return json_out(
                    out,
                    &report(
                        &db,
                        "ptrs",
                        1,
                        json!({ "rva": rva, "va": db.va(rva), "width": width, "pointers": ptrs, "stopped": stopped }),
                    ),
                );
            }
            writeln!(out, "PTRS {} (0x{rva:x}) x{}", db.label(rva), ptrs.len())?;
            for p in &ptrs {
                writeln!(
                    out,
                    "  [{:>3}] 0x{:<8x} 0x{:<16x} {}",
                    p["index"].as_u64().unwrap_or(0),
                    p["rva"].as_u64().unwrap_or(0),
                    p["value"].as_u64().unwrap_or(0),
                    p["what"].as_str().unwrap_or("-")
                )?;
            }
            if let Some(why) = &stopped {
                writeln!(out, "  stopped after {} of {count}: {why}", ptrs.len())?;
            }
        }
        BinCommand::Data {
            db,
            target,
            schema,
            count,
            stride,
            scan_magic,
            offset_delta,
            limit,
            all,
            str_base,
            json,
            plain,
        } => {
            let opts = ReadOptions { str_base };
            let pat = scan_magic.as_deref().map(AobPattern::parse).transpose()?;
            let cap = row_cap(limit, all);
            let data = std::fs::read(&db.binary)
                .with_context(|| format!("reading {}", db.binary.display()))?;
            let raw = match db.layout {
                LayoutArg::Raw => true,
                LayoutArg::Auto => !looks_like_pe(&data),
                LayoutArg::File | LayoutArg::Virtual => false,
            };
            // The records, the matches in all (scans), why a sequential read stopped short,
            // and the JSON fields saying where they were read.
            let (sch, recs, total, stopped, mut body, title) = if raw {
                if schema.trim_start().starts_with('@') {
                    bail!(
                        "user structs (`@Name`) live in a PE's index; give a raw file an inline schema"
                    );
                }
                let sch = parse_schema(&schema, 8)?;
                let file = RawFile { data };
                let start = match &target {
                    Some(t) => parse_hex_or_dec_u64(t)
                        .with_context(|| format!("'{t}': a raw file's target is a file offset"))?,
                    None => 0,
                };
                let path = db.binary.display().to_string();
                let body = json!({ "file": path, "layout": "raw", "offset": start });
                let title = format!("{path} @0x{start:x} (raw)");
                match &pat {
                    Some(p) => {
                        let (recs, total) =
                            scan_records(&file, &sch, p, start, offset_delta, cap, &opts);
                        (sch, recs, Some(total), None, body, title)
                    }
                    None => {
                        if let Some(why) = file.unbacked_reason(start) {
                            bail!("{why}");
                        }
                        let recs = read_records(&file, &sch, start, count, stride, &opts);
                        let stopped =
                            next_record(&recs, stride, count).and_then(|n| file.unbacked_reason(n));
                        (sch, recs, None, stopped, body, title)
                    }
                }
            } else {
                drop(data);
                let bdb = db.open(false)?;
                let sch = bdb.parse_schema(&schema)?;
                let rva = match &target {
                    Some(t) => bdb.resolve(t)?,
                    None => 0,
                };
                let body = json!({ "rva": rva, "va": bdb.va(rva) });
                let title = format!("{} (0x{rva:x})", bdb.label(rva));
                match &pat {
                    Some(p) => {
                        let (recs, total) = bdb.scan_data(&sch, p, rva, offset_delta, cap, &opts);
                        (sch, recs, Some(total), None, body, title)
                    }
                    None => {
                        let recs = bdb.read_data(rva, &sch, count, stride, &opts)?;
                        let stopped = next_record(&recs, stride, count)
                            .and_then(|n| u32::try_from(n).ok())
                            .and_then(|n| bdb.pe.unbacked_reason(n));
                        (sch, recs, None, stopped, body, title)
                    }
                }
            };
            if let serde_json::Value::Object(m) = &mut body {
                m.insert("record_size".into(), json!(sch.size));
                m.insert("variable".into(), json!(sch.variable));
                match (&pat, total) {
                    (Some(p), _) => {
                        m.insert("pattern".into(), json!(p.raw));
                        m.insert("offset_delta".into(), json!(offset_delta));
                    }
                    (None, _) => {
                        m.insert("requested".into(), json!(count));
                    }
                }
                m.insert("records".into(), json!(recs));
                m.insert("stopped".into(), json!(stopped));
            }
            if json {
                let body = match total {
                    Some(t) => with_cap(body, recs.len(), t),
                    None => body,
                };
                return json_out(out, &body);
            }
            let pos = |r: &DataRecord| r.offset.or(r.rva.map(u64::from)).unwrap_or(0);
            if plain {
                for r in &recs {
                    let mut cells = vec![format!("0x{:x}", pos(r))];
                    cells.extend(r.fields.iter().map(|f| sql_cmd::plain_cell(&f.value)));
                    writeln!(out, "{}", cells.join("\t"))?;
                }
                if let Some(why) = &stopped {
                    eprintln!("stopped after {} of {count}: {why}", recs.len());
                }
            } else {
                let size = if sch.variable {
                    format!("record_size>=0x{:x}", sch.size)
                } else {
                    format!("record_size=0x{:x}", sch.size)
                };
                match (&pat, total) {
                    (Some(p), Some(t)) => writeln!(
                        out,
                        "DATA {title} scan-magic='{}' delta={} {size} matches={t}",
                        p.raw,
                        signed_hex(offset_delta)
                    )?,
                    _ => writeln!(out, "DATA {title} {size} count={}", recs.len())?,
                }
                for r in &recs {
                    let fields: Vec<String> = r
                        .fields
                        .iter()
                        .map(|f| {
                            let v = match &f.value {
                                serde_json::Value::String(s) if f.text => {
                                    format!("\"{}\"", s.escape_debug())
                                }
                                serde_json::Value::String(s) => s.clone(),
                                v => v.to_string(),
                            };
                            match &f.desc {
                                Some(d) => format!("{}={v} ({d})", f.name),
                                None => format!("{}={v}", f.name),
                            }
                        })
                        .collect();
                    writeln!(
                        out,
                        "  [{}] 0x{:<8x} {}",
                        r.index,
                        pos(r),
                        fields.join(", ")
                    )?;
                }
                if let Some(why) = &stopped {
                    writeln!(out, "  stopped after {} of {count}: {why}", recs.len())?;
                }
            }
            if let Some(t) = total {
                truncated_notice(recs.len(), t, "records");
            }
        }
        BinCommand::Disasm {
            db,
            targets,
            mut around,
            around_file,
            insns,
            len,
            count,
            past_end,
            json,
        } => {
            let db = db.open(false)?;
            let opts = DisasmOptions {
                max_bytes: len.map(|l| l as usize),
                max_instructions: count,
                past_end,
            };
            // `<site> --around N`: N instructions of context around each target.
            let count_form = around_file.is_none();
            if let Some(path) = around_file {
                let sites = read_targets_file(&path)?;
                if sites.is_empty() {
                    bail!(
                        "--around-file {}: no sites read{}",
                        path.display(),
                        if path.as_os_str() == "-" {
                            " from stdin (pass the RVAs as the process input)"
                        } else {
                            ""
                        }
                    );
                }
                around.extend(sites);
            }
            let (targets, around, insns) = match around.as_slice() {
                [n] if count_form
                    && !targets.is_empty()
                    && n.bytes().all(|b| b.is_ascii_digit()) =>
                {
                    (Vec::new(), targets, n.parse()?)
                }
                _ => (targets, around, insns),
            };
            let mut results = Vec::new();
            for t in &targets {
                let rva = db.resolve(t)?;
                results.push(disassemble(&db, rva, &opts)?);
            }
            for t in &around {
                let rva = db.resolve(t)?;
                results.push(disassemble_around(&db, rva, insns)?);
            }
            if json {
                return if results.len() == 1 && around.is_empty() {
                    json_out(out, &results[0])
                } else {
                    json_out(out, &results)
                };
            }
            for (i, res) in results.iter().enumerate() {
                if i > 0 {
                    writeln!(out)?;
                }
                print_disasm(out, res)?;
            }
        }
        BinCommand::Decompile {
            db,
            targets,
            depth,
            no_evidence,
            max_chars,
            max_tokens,
            ghidra_dir,
            json,
        } => {
            let db = db.open(false)?;
            let mut roots = Vec::new();
            for t in &targets {
                roots.push(db.resolve(t)?);
            }
            let g = GhidraInstall::discover(ghidra_dir.as_deref())?;
            let t = std::time::Instant::now();
            let mut dec = Decompiler::start(&g)?;
            let start_ms = t.elapsed().as_secs_f64() * 1e3;
            let mut set = decompile_set(
                &mut dec,
                &db,
                &roots,
                depth,
                max_chars.or(max_tokens.map(|n| n * 4)),
            )?;
            if no_evidence {
                for f in &mut set.functions {
                    f.evidence.clear();
                }
            }
            if json {
                return json_out(
                    out,
                    &json!({ "ghidra": g.root, "ghidra_version": g.version(), "start_ms": start_ms, "result": set }),
                );
            }
            for f in &set.functions {
                writeln!(
                    out,
                    "// {} @ 0x{:x} (rva 0x{:x}) depth={} {:.1} ms",
                    f.name, f.va, f.rva, f.depth, f.ms
                )?;
                if let Some(e) = &f.error {
                    writeln!(out, "// error: {e}")?;
                }
                for w in &f.warnings {
                    writeln!(out, "// warning: {w}")?;
                }
                for detail in &f.evidence {
                    writeln!(out, "// {detail}")?;
                }
                writeln!(out, "{}", f.c.trim_end())?;
                writeln!(out)?;
            }
            if !set.skipped.is_empty() {
                writeln!(
                    out,
                    "// budget reached; not decompiled: {}",
                    set.skipped.join(", ")
                )?;
            }
        }
        BinCommand::Annotate {
            db,
            target,
            name,
            sig,
            comment,
            provenance,
            confidence,
            role,
            remove_role,
            remove,
            json,
        } => {
            let db = db.open(false)?;
            let rva = db.resolve(&target)?;
            for r in &role {
                db.set_role(rva, r.as_str(), true)?;
            }
            for r in &remove_role {
                db.set_role(rva, r.as_str(), false)?;
            }
            if remove {
                let removed = db.remove_annotation(rva)?;
                if json {
                    return json_out(out, &json!({ "rva": rva, "removed": removed }));
                }
                writeln!(
                    out,
                    "{} annotation at 0x{rva:x}",
                    if removed { "removed" } else { "no" }
                )?;
                return Ok(());
            }
            let roles_only = !role.is_empty() || !remove_role.is_empty();
            if name.is_none()
                && sig.is_none()
                && comment.is_none()
                && provenance.is_none()
                && confidence.is_none()
            {
                if !roles_only {
                    bail!("nothing to annotate: pass --name, --sig, --comment and/or --role");
                }
                let roles = db.roles_at(rva)?;
                if json {
                    return json_out(out, &json!({ "rva": rva, "roles": roles }));
                }
                writeln!(out, "roles of 0x{rva:x}: {}", roles.join(", "))?;
                return Ok(());
            }
            if let Some(s) = &sig {
                check_signature(&db, s)?;
            }
            db.annotate(
                rva,
                &Annotation {
                    name,
                    signature: sig,
                    comment,
                    provenance,
                    confidence,
                },
            )?;
            let u = db.user_symbol(rva);
            let roles = db.roles_at(rva)?;
            if json {
                let mut v = serde_json::to_value(&u)?;
                if let Some(o) = v.as_object_mut() {
                    o.insert("roles".into(), json!(roles));
                }
                return json_out(out, &v);
            }
            writeln!(out, "annotated 0x{rva:x}: {}", serde_json::to_string(&u)?)?;
            if !roles.is_empty() {
                writeln!(out, "  roles: {}", roles.join(", "))?;
            }
        }
        BinCommand::Rename {
            db,
            target,
            name,
            provenance,
            confidence,
        } => {
            let db = db.open(false)?;
            let rva = db.resolve(&target)?;
            let old = db.label(rva);
            db.annotate(
                rva,
                &Annotation {
                    name: Some(name.clone()),
                    provenance,
                    confidence,
                    ..Default::default()
                },
            )?;
            writeln!(out, "renamed 0x{rva:x}: {old} -> {name}")?;
        }
        BinCommand::Struct { db, op, json } => {
            let db = db.open(false)?;
            match op {
                StructOp::Add {
                    name,
                    size,
                    comment,
                    provenance,
                    fields,
                } => {
                    let fields = fields
                        .iter()
                        .map(|f| parse_field_spec(f))
                        .collect::<Result<Vec<_>>>()?;
                    db.struct_add(
                        &name,
                        size.map(|s| s as u32),
                        comment.as_deref(),
                        provenance.as_deref(),
                        &fields,
                    )?;
                    check_struct_types(&db, &name)?;
                    show_struct(&db, &name, json, out)?;
                }
                StructOp::Update {
                    name,
                    size,
                    comment,
                    provenance,
                    fields,
                    remove,
                } => {
                    let fields = fields
                        .iter()
                        .map(|f| parse_field_spec(f))
                        .collect::<Result<Vec<_>>>()?;
                    let remove: Vec<u32> = remove.iter().map(|&r| r as u32).collect();
                    db.struct_update(
                        &name,
                        size.map(|s| s as u32),
                        comment.as_deref(),
                        provenance.as_deref(),
                        &fields,
                        &remove,
                    )?;
                    check_struct_types(&db, &name)?;
                    show_struct(&db, &name, json, out)?;
                }
                StructOp::List => {
                    let all = db.struct_list()?;
                    if json {
                        return json_out(out, &all);
                    }
                    writeln!(out, "STRUCTS {}", all.len())?;
                    for s in &all {
                        writeln!(
                            out,
                            "  {} size={} fields={}",
                            s.name,
                            s.size
                                .map(|v| format!("0x{v:x}"))
                                .unwrap_or_else(|| "?".into()),
                            s.fields.len()
                        )?;
                    }
                }
                StructOp::Show { name } => show_struct(&db, &name, json, out)?,
                StructOp::Rm { name } => {
                    let removed = db.struct_remove(&name)?;
                    writeln!(
                        out,
                        "{} struct {name}",
                        if removed { "removed" } else { "no" }
                    )?;
                }
            }
        }
        BinCommand::Sql {
            db,
            query,
            schema,
            rows,
        } => {
            let Some(query) = query.filter(|_| !schema) else {
                let tables = occam_bin::schema_tables();
                if rows.json || rows.jsonl {
                    return json_out(out, &json!({ "tables": tables }));
                }
                for t in &tables {
                    let cols: Vec<String> = t
                        .columns
                        .iter()
                        .map(|(n, ty)| format!("{n} {ty}"))
                        .collect();
                    writeln!(out, "{}({})", t.name, cols.join(", "))?;
                    for n in &t.notes {
                        writeln!(out, "  -- {n}")?;
                    }
                }
                return Ok(());
            };
            let opened = db.open(false)?;
            let store = opened.path.clone();
            if rows.json {
                let conn = occam_timeline::open_readonly(&store)?;
                let page = rows
                    .page(&conn, &query)
                    .map_err(|e| sql_error_hint(e, &query))?;
                return json_out(out, &report(&opened, "sql", 1, sql_cmd::page_json(&page)));
            }
            drop(opened);
            let q = query.clone();
            sql_cmd::run_sql(sql_cmd::SqlArgs { store, query, rows }, out)
                .map_err(|e| sql_error_hint(e, &q))?;
        }
        BinCommand::Sym {
            binary,
            pdb,
            find,
            limit,
            all,
            no_lines,
            json,
            addrs,
        } => {
            let is_pdb_only = binary
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("pdb"));
            let (pe_opt, syms) = if is_pdb_only {
                (None, SymbolIndex::load_pdb_only(&binary)?)
            } else {
                let pe = PeBinary::load(&binary)?;
                let syms = SymbolIndex::load(&pe, pdb.as_deref())?;
                (Some(pe), syms)
            };

            if let Some(query) = find {
                let (matches, total) = syms.find_by_name(&query, row_cap(limit, all));
                if json {
                    let v = json!({ "query": query, "symbols": matches });
                    return json_out(out, &with_cap(v, matches.len(), total));
                }
                writeln!(
                    out,
                    "SYMBOLS matching '{}' ({} match(es), {} indexed):",
                    query,
                    total,
                    syms.symbol_count()
                )?;
                for m in &matches {
                    writeln!(out, "  0x{:<8x}  {:?}  {}", m.rva, m.source, m.name)?;
                }
                truncated_notice(matches.len(), total, "symbols");
                return Ok(());
            }

            if addrs.is_empty() {
                bail!("provide one or more RVAs/VAs or --find <substring>");
            }

            let mut rvas = Vec::with_capacity(addrs.len());
            for a in &addrs {
                let raw = occam_bin::parse_address(a)?;
                let rva = if let Some(ref pe) = pe_opt {
                    pe.normalize_to_rva(raw)?
                } else {
                    raw as u32
                };
                rvas.push(rva);
            }
            let resolved = syms.resolve_rvas_batch(&rvas, !no_lines);
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&resolved)?)?;
            } else {
                for (rva, sym_opt) in resolved {
                    match sym_opt {
                        Some(s) => {
                            let loc = match (&s.file, s.line) {
                                (Some(f), Some(l)) => format!(" ({f}:{l})"),
                                _ => String::new(),
                            };
                            writeln!(out, "0x{rva:<8x} -> {}{loc}", s.symbol)?;
                        }
                        None => {
                            let section = pe_opt
                                .as_ref()
                                .map(|pe| match pe.section_for_rva(rva) {
                                    Some(sec) => format!(" ({})", sec.name),
                                    None => " (not in a section)".to_string(),
                                })
                                .unwrap_or_default();
                            writeln!(out, "0x{rva:<8x} -> <unknown>{section}")?
                        }
                    }
                }
            }
        }
        BinCommand::Pe {
            binary,
            exports,
            imports,
            filter,
            json,
        } => {
            let pe = PeBinary::load(&binary)?;
            let mut sum = pe.summary(exports || imports || filter.is_some());
            if let Some(ref flt) = filter {
                let q = flt.to_ascii_lowercase();
                sum.exports
                    .retain(|e| e.name.to_ascii_lowercase().contains(&q));
                sum.imports.retain(|i| {
                    i.name.to_ascii_lowercase().contains(&q)
                        || i.dll.to_ascii_lowercase().contains(&q)
                });
            }
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&sum)?)?;
            } else {
                writeln!(
                    out,
                    "PE {} | {} | base=0x{:x} size=0x{:x} entry=0x{:x} pdata={} exports={} imports={} layout={}",
                    sum.path,
                    sum.machine,
                    sum.image_base,
                    sum.size_of_image,
                    sum.entry_rva,
                    sum.pdata_count,
                    sum.export_count,
                    sum.import_count,
                    pe.layout.as_str()
                )?;
                if let Some(ref p) = sum.pdb {
                    writeln!(out, "PDB: guid={} age={} path={}", p.guid, p.age, p.path)?;
                }
                writeln!(out, "\nSECTIONS:")?;
                for s in &sum.sections {
                    writeln!(
                        out,
                        "  {:<10} va=0x{:<8x} vsz=0x{:<8x} raw=0x{:<8x} rsz=0x{:<8x} {}",
                        s.name,
                        s.virtual_address,
                        s.virtual_size,
                        s.raw_offset,
                        s.raw_size,
                        s.flags
                    )?;
                }
                writeln!(out, "\nDATA DIRECTORIES:")?;
                for d in &sum.data_directories {
                    // SECURITY holds a file offset, not an RVA.
                    let at = if d.index == 4 { "file" } else { "rva" };
                    writeln!(
                        out,
                        "  [{:>2}] {:<14} {at}=0x{:<8x} size=0x{:<8x} {}",
                        d.index,
                        d.name,
                        d.rva,
                        d.size,
                        d.section.as_deref().unwrap_or("")
                    )?;
                }
                if exports || filter.is_some() {
                    writeln!(out, "\nEXPORTS ({}):", sum.exports.len())?;
                    for e in sum.exports.iter().take(200) {
                        writeln!(out, "  0x{:<8x}  {}", e.rva, e.name)?;
                    }
                }
                if imports || filter.is_some() {
                    writeln!(out, "\nIMPORTS ({}):", sum.imports.len())?;
                    for i in sum.imports.iter().take(200) {
                        writeln!(out, "  0x{:<8x}  {}!{}", i.iat_rva, i.dll, i.name)?;
                    }
                }
            }
        }
        BinCommand::Scan {
            binary,
            pattern,
            section,
            pdb,
            limit,
            all,
            json,
        } => {
            let pe = PeBinary::load(&binary)?;
            let syms = SymbolIndex::load(&pe, pdb.as_deref()).ok();
            let pat = AobPattern::parse(&pattern)?;
            let (hits, total) = scan_aob(
                &pe,
                syms.as_ref(),
                &pat,
                section.as_deref(),
                row_cap(limit, all),
            );
            if json {
                let v = json!({ "pattern": pat.raw, "hits": hits });
                return json_out(out, &with_cap(v, hits.len(), total));
            }
            writeln!(
                out,
                "SCAN {} | pattern='{}' | hits={total}",
                pe.path.display(),
                pat.raw,
            )?;
            for h in &hits {
                let sym = h.symbol.as_deref().unwrap_or("<unknown>");
                writeln!(
                    out,
                    "  rva=0x{:<8x} file=0x{:<8x} sec={:<8} {}",
                    h.rva, h.file_offset, h.section, sym
                )?;
            }
            truncated_notice(hits.len(), total, "hits");
        }
    }
    Ok(())
}

/// Every field type of a struct must parse (other user structs, pointers to anything, arrays).
fn check_struct_types(db: &BinDb, name: &str) -> Result<()> {
    let program = BinProgram::new(db);
    let resolve = |n: &str| {
        if n == name {
            None
        } else {
            program.user_type(n)
        }
    };
    if let Some(s) = db.struct_get(name)? {
        for f in &s.fields {
            if let Err(e) = parse_type_decl(&f.field_type, &resolve) {
                bail!(
                    "field {} at 0x{:x}: {e} (the struct was saved; fix it with `struct update`)",
                    f.field_name,
                    f.offset
                );
            }
        }
    }
    Ok(())
}

fn show_struct(db: &BinDb, name: &str, json: bool, out: &mut impl Write) -> Result<()> {
    let Some(s) = db.struct_get(name)? else {
        bail!("no user struct named '{name}'")
    };
    if json {
        return json_out(out, &s);
    }
    writeln!(
        out,
        "struct {} {{ // size {}{}",
        s.name,
        s.size
            .map(|v| format!("0x{v:x}"))
            .unwrap_or_else(|| "?".into()),
        s.comment
            .as_deref()
            .map(|c| format!(", {c}"))
            .unwrap_or_default()
    )?;
    for f in &s.fields {
        writeln!(
            out,
            "  /* 0x{:04x} */ {} {};{}",
            f.offset,
            f.field_type,
            f.field_name,
            f.comment
                .as_deref()
                .map(|c| format!(" // {c}"))
                .unwrap_or_default()
        )?;
    }
    writeln!(out, "}};")?;
    Ok(())
}
