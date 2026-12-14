//! `occam vk` + `occam fault-watch` + `occam fault`:
//! Native Vulkan capture, replay, verification, and zero-bloat GPU fault guard.

use crate::verdict;
use anyhow::{Context, Result, bail, ensure};
use clap::Subcommand;
use occam_vk_store::Store;
use rusqlite::{Params, types::ValueRef};
use serde_json::{Map, Value, json};
use std::{
    env, fs,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Subcommand)]
pub enum VkCommand {
    /// Launch a Vulkan application with Occam's capture layer. Supply its normal arguments after --.
    Capture {
        db: PathBuf,
        #[arg(long)]
        layer: Option<PathBuf>,
        #[arg(last = true, required = true)]
        application: Vec<std::ffi::OsString>,
    },
    /// List dispatches and recorded API event counts without loading any blobs.
    Inspect { db: PathBuf },
    /// Inspect a captured compute dispatch, its dependencies and checkpoint references.
    Dispatch { db: PathBuf, id: i64 },
    /// Save one compute dispatch with its input closure and captured checkpoints in a new database.
    Extract {
        db: PathBuf,
        id: i64,
        output: PathBuf,
    },
    /// Inspect the commands actually executed by a queue submission, including secondary command buffers.
    Submit { db: PathBuf, id: i64 },
    /// Inspect one executed draw and the pipeline, shader and push bindings in its recording.
    Draw {
        db: PathBuf,
        submit: i64,
        path: String,
        #[arg(long, default_value_t = 0)]
        batch: i64,
    },
    /// Resolve an address after an API journal sequence, including sparse rebinds and frees.
    AddressAt {
        db: PathBuf,
        sequence: i64,
        #[arg(value_parser = parse_u64)]
        address: u64,
    },
    /// Resolve a captured buffer device address at a specific dispatch.
    Address {
        db: PathBuf,
        #[arg(long)]
        dispatch: i64,
        #[arg(value_parser = parse_u64)]
        address: u64,
    },
    /// Export and integrity-check a captured input, shader or checkpoint by hash.
    Blob {
        db: PathBuf,
        hash: String,
        output: PathBuf,
    },
    /// Write freshly replayed compute buffer ranges or a mixed frame to a new output path.
    Replay {
        db: PathBuf,
        #[arg(long, required_unless_present = "frame", conflicts_with = "frame")]
        dispatch: Option<i64>,
        #[arg(long, required_unless_present = "dispatch")]
        frame: Option<i64>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify an operation that consumes captured GPU-written descriptor buffers.
    VerifyDescriptors { db: PathBuf, id: i64 },
    /// Execute the selected operation from the database and compare its GPU checkpoints.
    Verify {
        db: PathBuf,
        #[command(flatten)]
        selection: VerifySelection,
    },
    /// Run a read-only SQL statement against a Vulkan capture database and stream JSONL rows.
    Sql { db: PathBuf, query: String },
    /// Zero-bloat single-frame Vulkan visual debugger: zero overhead on frames 1..N-1,
    /// then dumps per-pass stats, NaN/Inf detection, pixel history, and optional PNGs on frame N.
    FrameDump {
        /// 1-based present frame(s) or range (e.g. 1800, 1201,1326, 1500-1502).
        #[arg(long, visible_alias = "frames", value_name = "FRAMES")]
        frame: String,
        /// Swapchain pixel coordinate(s) X,Y to track across every pass (repeatable; scales proportionally for half/quarter-res targets).
        #[arg(long = "pixel", value_name = "X,Y")]
        pixels: Vec<String>,
        /// Output directory for frame_dump.json, summary.txt, and optional pngs/.
        #[arg(long, default_value = "occam_frame_dump")]
        out: PathBuf,
        /// Write tonemapped PNGs (sRGB/UNORM direct, Reinhard+gamma for HDR, NaN=magenta / Inf=cyan overlay).
        #[arg(long)]
        dump_pngs: bool,
        /// Disable bright magenta NaN / cyan Inf highlight pixels on dumped PNGs.
        #[arg(long)]
        no_nan_overlay: bool,
        /// Skip images whose max(width, height) is smaller than this threshold (0 = capture all sizes).
        #[arg(long, default_value_t = 256)]
        min_extent: u32,
        /// Capture granularity: `passes` (default, coalesces duplicate compute barrier snapshots) or `all-writes`.
        #[arg(long, default_value = "passes")]
        mode: String,
        /// Maximum target image captures per dumped frame (0 = unlimited).
        #[arg(long, default_value_t = 512)]
        max_captures: usize,
        /// Skip depth attachments during rendering pass readback.
        #[arg(long)]
        no_depth: bool,
        /// Exit the target process cleanly right after the last requested frame is dumped.
        #[arg(long)]
        auto_exit: bool,
        /// Keep VK_KHR_unified_image_layouts exposed instead of hiding it (by default hidden so engines emit per-image VkImageMemoryBarrier2 for compute writes).
        #[arg(long)]
        allow_unified_layouts: bool,
        /// Explicit path to VkLayer_occam.json or its containing directory.
        #[arg(long)]
        layer: Option<PathBuf>,
        /// Target Vulkan application and arguments after `--`.
        #[arg(last = true, required = true)]
        application: Vec<std::ffi::OsString>,
    },
    /// Query and filter a `frame-dump` directory or `frame_dump.json` (NaN/Inf, pixel history, shader filter).
    FrameSummary {
        /// Frame dump directory or direct `frame_dump.json` file.
        dir: PathBuf,
        /// Filter to a specific 1-based frame index in multi-frame dumps.
        #[arg(long)]
        frame: Option<u64>,
        /// Filter pixel history to a single tracked coordinate X,Y.
        #[arg(long, value_name = "X,Y")]
        pixel: Option<String>,
        /// Show only passes/captures with NaN or Inf values.
        #[arg(long)]
        only_nan: bool,
        /// Show only passes/captures where a tracked pixel value changed.
        #[arg(long)]
        only_changes: bool,
        /// Case-insensitive substring filter on shader or pipeline debug name.
        #[arg(long)]
        shader: Option<String>,
        /// Emit full report(s) as JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(clap::Args)]
#[group(required = true, multiple = false)]
pub struct VerifySelection {
    #[arg(long)]
    dispatch: Option<i64>,
    #[arg(long)]
    graphics: Option<i64>,
    #[arg(long)]
    descriptors: Option<i64>,
    #[arg(long)]
    blit_frame: Option<i64>,
    #[arg(long)]
    frame: Option<i64>,
}

fn parse_u64(s: &str) -> Result<u64, String> {
    if let Some(hex) = s.strip_prefix("0x") {
        u64::from_str_radix(hex, 16)
    } else {
        s.parse()
    }
    .map_err(|e| e.to_string())
}

fn query(store: &Store, sql: &str, params: impl Params, out: &mut impl Write) -> Result<()> {
    let mut stmt = store.db.prepare(sql)?;
    ensure!(stmt.readonly(), "inspection requires a read-only statement");
    let columns: Vec<String> = stmt.column_names().map(str::to_owned).collect();
    let mut rows = stmt.query(params)?;
    while let Some(row) = rows.next()? {
        let mut object = Map::new();
        for (i, key) in columns.iter().enumerate() {
            let value = match row.get_ref(i)? {
                ValueRef::Null => Value::Null,
                ValueRef::Integer(x) => json!(x),
                ValueRef::Real(x) => json!(x),
                ValueRef::Text(x) => json!(std::str::from_utf8(x)?),
                ValueRef::Blob(x) => json!({"byte_length": x.len()}),
            };
            ensure!(
                object.insert(key.clone(), value).is_none(),
                "duplicate result column {key}; use an SQL alias"
            );
        }
        serde_json::to_writer(&mut *out, &object)?;
        writeln!(out)?;
    }
    Ok(())
}

fn inspect_manifest(manifest: &Path) -> Result<(PathBuf, String, PathBuf)> {
    let manifest = std::path::absolute(manifest)?;
    let directory = manifest
        .parent()
        .context("missing manifest directory")?
        .to_owned();
    let config: Value = serde_json::from_slice(
        &fs::read(&manifest)
            .with_context(|| format!("failed to read layer manifest {}", manifest.display()))?,
    )?;
    let desc = &config["layer"];
    let layer_name = desc["name"]
        .as_str()
        .context("missing layer.name in manifest")?
        .to_owned();
    let library = directory.join(
        desc["library_path"]
            .as_str()
            .context("missing layer library_path")?,
    );
    Ok((directory, layer_name, library))
}

struct LayerSearchEnv {
    occam_layer_dir: Option<std::ffi::OsString>,
    vk_layer_path: Option<std::ffi::OsString>,
    cargo_manifest_dir: Option<std::ffi::OsString>,
}

impl LayerSearchEnv {
    fn from_process() -> Self {
        Self {
            occam_layer_dir: env::var_os("OCCAM_LAYER_DIR"),
            vk_layer_path: env::var_os("VK_LAYER_PATH"),
            cargo_manifest_dir: env::var_os("CARGO_MANIFEST_DIR"),
        }
    }

    #[cfg(test)]
    fn empty() -> Self {
        Self {
            occam_layer_dir: None,
            vk_layer_path: None,
            cargo_manifest_dir: None,
        }
    }
}

fn default_layer_candidates(
    exe_path: Option<&Path>,
    cwd: &Path,
    search_env: &LayerSearchEnv,
) -> Vec<PathBuf> {
    let manifest_name = "VkLayer_occam.json";
    let mut candidates: Vec<PathBuf> = Vec::new();
    let mut push_unique = |p: PathBuf| {
        let abs = std::path::absolute(&p).unwrap_or(p);
        if !candidates.iter().any(|existing| existing == &abs) {
            candidates.push(abs);
        }
    };

    if let Some(exe_dir) = exe_path.and_then(Path::parent) {
        // 1. Directly beside occam.exe (installed bundle / target/occam)
        push_unique(exe_dir.join(manifest_name));
        // 2. Sibling `occam/` under target/ when running target/release/occam.exe or target/debug/occam.exe
        if let Some(parent) = exe_dir.parent() {
            push_unique(parent.join("occam").join(manifest_name));
        }
        // 3. Ancestor workspace roots (target/occam and crates/occam-vk-layer)
        for anc in exe_dir.ancestors().skip(1).take(4) {
            push_unique(anc.join("target").join("occam").join(manifest_name));
            push_unique(
                anc.join("crates")
                    .join("occam-vk-layer")
                    .join(manifest_name),
            );
        }
    }

    // 4. Explicit environment overrides (runtime only — zero compile-time user paths)
    if let Some(ref val) = search_env.occam_layer_dir {
        let p = PathBuf::from(val);
        if p.is_dir() {
            push_unique(p.join(manifest_name));
        } else {
            push_unique(p);
        }
    }
    if let Some(ref val) = search_env.vk_layer_path {
        for dir in env::split_paths(val) {
            push_unique(dir.join(manifest_name));
        }
    }
    if let Some(ref val) = search_env.cargo_manifest_dir {
        let base = PathBuf::from(val);
        push_unique(base.join(manifest_name));
        push_unique(base.join("target").join("occam").join(manifest_name));
        push_unique(
            base.join("crates")
                .join("occam-vk-layer")
                .join(manifest_name),
        );
        if let Some(parent) = base.parent() {
            push_unique(parent.join("occam-vk-layer").join(manifest_name));
            push_unique(parent.join("target").join("occam").join(manifest_name));
            if let Some(grand) = parent.parent() {
                push_unique(grand.join("target").join("occam").join(manifest_name));
            }
        }
    }

    // 5. CWD-relative fallbacks
    push_unique(cwd.join("target").join("occam").join(manifest_name));
    push_unique(
        cwd.join("crates")
            .join("occam-vk-layer")
            .join(manifest_name),
    );
    candidates
}

fn resolve_layer_directory_with_context(
    layer: Option<&Path>,
    exe_path: Option<&Path>,
    cwd: &Path,
    search_env: &LayerSearchEnv,
) -> Result<(PathBuf, String)> {
    let manifest_name = "VkLayer_occam.json";
    if let Some(path) = layer {
        let manifest = if path.is_dir() {
            path.join(manifest_name)
        } else {
            path.to_owned()
        };
        let (directory, layer_name, library) = inspect_manifest(&manifest)?;
        ensure!(
            library.is_file(),
            "build occam-vk-layer first: {}",
            library.display()
        );
        return Ok((directory, layer_name));
    }

    let candidates = default_layer_candidates(exe_path, cwd, search_env);
    let mut first_manifest_missing_lib: Option<(PathBuf, PathBuf)> = None;

    for manifest in &candidates {
        if !manifest.is_file() {
            continue;
        }
        if let Ok((directory, layer_name, library)) = inspect_manifest(manifest) {
            if library.is_file() {
                return Ok((directory, layer_name));
            }
            if first_manifest_missing_lib.is_none() {
                first_manifest_missing_lib = Some((manifest.clone(), library));
            }
        }
    }

    if let Some((manifest, library)) = first_manifest_missing_lib {
        anyhow::bail!(
            "found {} but its layer library is missing (build occam-vk-layer or run ./tools/build.ps1): {}",
            manifest.display(),
            library.display()
        );
    }

    let searched = candidates
        .iter()
        .map(|p| format!("  - {}", p.display()))
        .collect::<Vec<_>>()
        .join("\n");
    anyhow::bail!(
        "could not locate {manifest_name}; pass --layer <dir> or build the bundle (./tools/build.ps1). Searched:\n{searched}"
    )
}

pub fn resolve_layer_directory(layer: Option<&Path>) -> Result<(PathBuf, String)> {
    let exe = env::current_exe().ok();
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    resolve_layer_directory_with_context(
        layer,
        exe.as_deref(),
        &cwd,
        &LayerSearchEnv::from_process(),
    )
}

pub(crate) fn layer_env(
    directory: &Path,
    layer_name: &str,
) -> Result<(std::ffi::OsString, std::ffi::OsString)> {
    let mut paths = vec![directory.to_owned()];
    if let Some(existing) = env::var_os("VK_LAYER_PATH") {
        paths.extend(env::split_paths(&existing));
    }
    let mut layers: Vec<_> = env::var_os("VK_INSTANCE_LAYERS")
        .map(|v| env::split_paths(&v).collect())
        .unwrap_or_default();
    if !layers.iter().any(|v| v == Path::new(layer_name)) {
        layers.push(layer_name.into());
    }
    Ok((env::join_paths(paths)?, env::join_paths(layers)?))
}

#[derive(Clone, Debug, Default)]
pub struct FaultWatchAftermath {
    pub require: bool,
    pub disable: bool,
    pub dll: Option<PathBuf>,
}

pub fn fault_watch(
    out_dir: &Path,
    layer: Option<&Path>,
    sqlite: bool,
    spirv_mem_mb: Option<usize>,
    aftermath: &FaultWatchAftermath,
    application: &[std::ffi::OsString],
    out: &mut impl Write,
) -> Result<()> {
    let (directory, layer_name) = resolve_layer_directory(layer)?;
    let out_dir = std::path::absolute(out_dir)?;
    fs::create_dir_all(&out_dir)?;
    let report_path = out_dir.join("fault_report.json");
    let oom_path = out_dir.join("oom_report.json");
    let aftermath_dir = out_dir.join("aftermath");
    let _ = fs::remove_file(&report_path);
    let _ = fs::remove_file(&oom_path);
    for stale_dir in [&aftermath_dir, &out_dir] {
        for stale in occam_fault::aftermath::find_dump_files_in_dir(stale_dir) {
            let _ = fs::remove_file(&stale);
            let mut stale_json = stale.into_os_string();
            stale_json.push(".json");
            let _ = fs::remove_file(PathBuf::from(stale_json));
        }
    }

    let resolved_aftermath_dll = if aftermath.disable {
        None
    } else if aftermath.require || aftermath.dll.is_some() {
        let dll = occam_fault::aftermath::find_aftermath_dll(aftermath.dll.as_deref())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "GFSDK_Aftermath_Lib.x64.dll not found (pass --aftermath-dll or set OCCAM_FAULT_AFTERMATH_DLL)"
                )
            })?;
        Some(dll)
    } else {
        occam_fault::aftermath::find_aftermath_dll(None)
    };

    let (layer_path, instance_layers) = layer_env(&directory, &layer_name)?;
    let mut cmd = Command::new(&application[0]);
    cmd.args(&application[1..])
        .env_remove("OCCAM_DB")
        .env("OCCAM_FAULT_GUARD", "1")
        .env("OCCAM_FAULT_OUT", &out_dir)
        .env("VK_LAYER_PATH", layer_path)
        .env("VK_INSTANCE_LAYERS", instance_layers);
    if aftermath.disable {
        cmd.env("OCCAM_FAULT_AFTERMATH", "0")
            .env_remove("OCCAM_FAULT_AFTERMATH_DLL");
    } else if let Some(ref dll) = resolved_aftermath_dll {
        cmd.env(
            "OCCAM_FAULT_AFTERMATH",
            if aftermath.require || aftermath.dll.is_some() {
                "1"
            } else {
                "auto"
            },
        )
        .env("OCCAM_FAULT_AFTERMATH_DLL", dll);
    } else {
        cmd.env("OCCAM_FAULT_AFTERMATH", "0");
    }
    if sqlite {
        cmd.env("OCCAM_FAULT_SQLITE", "1");
    }
    if let Some(mb) = spirv_mem_mb {
        cmd.env("OCCAM_FAULT_SPIRV_MEM_MB", mb.to_string());
    }
    let status = cmd
        .status()
        .with_context(|| format!("launch {:?}", application[0]))?;
    let mut emitted_any = false;
    let mut already_decoded_dumps: Vec<String> = Vec::new();
    if oom_path.is_file() {
        let oom = occam_fault::report::load_oom_report(&oom_path)?;
        writeln!(out, "oom_report: {}", oom_path.display())?;
        write!(out, "{}", occam_fault::format::format_oom_summary(&oom))?;
        emitted_any = true;
    }
    if report_path.is_file() {
        let report = occam_fault::report::load_report(&report_path)?;
        if let Some(ref af) = report.aftermath {
            for d in &af.dumps {
                if let Some(ref p) = d.dump_path {
                    already_decoded_dumps.push(p.to_ascii_lowercase());
                }
            }
        }
        writeln!(out, "fault_report: {}", report_path.display())?;
        write!(out, "{}", occam_fault::format::format_summary(&report))?;
        emitted_any = true;
    }
    // Auto-decode any `.nv-gpudmp` files produced on device loss that were not already embedded in fault_report.json.
    let mut extra_dumps = occam_fault::aftermath::find_dump_files_in_dir(&aftermath_dir);
    extra_dumps.extend(occam_fault::aftermath::find_dump_files_in_dir(&out_dir));
    for dump_file in extra_dumps {
        let key = dump_file.display().to_string().to_ascii_lowercase();
        if already_decoded_dumps.contains(&key) {
            continue;
        }
        let spirv_hint = if aftermath_dir.is_dir() {
            Some(aftermath_dir.as_path())
        } else {
            Some(out_dir.as_path())
        };
        match occam_fault::aftermath::decode_crash_dump_file(
            &dump_file,
            spirv_hint,
            resolved_aftermath_dll.as_deref(),
        ) {
            Ok(decoded) => {
                writeln!(out, "aftermath_dump: {}", dump_file.display())?;
                write!(
                    out,
                    "{}",
                    occam_fault::aftermath::format_aftermath_summary(&decoded)
                )?;
                emitted_any = true;
            }
            Err(e) => {
                writeln!(
                    out,
                    "aftermath_dump: {} (decode failed: {e:#})",
                    dump_file.display()
                )?;
                emitted_any = true;
            }
        }
    }
    if emitted_any {
        return Ok(());
    }
    ensure!(
        status.success(),
        "application exited with {status}; no GPU fault or OOM report produced in {}",
        out_dir.display()
    );
    writeln!(
        out,
        "no GPU fault or OOM detected (output dir: {})",
        out_dir.display()
    )?;
    Ok(())
}

fn capture(db: &Path, layer: Option<&Path>, application: &[std::ffi::OsString]) -> Result<()> {
    let (directory, layer_name) = resolve_layer_directory(layer)?;
    let store = Store::create(db)?;
    let capture_id: String = store
        .db
        .query_row("SELECT lower(hex(randomblob(16)))", [], |r| r.get(0))?;
    store.event(
        "capture_launch",
        0,
        &json!({
            "capture_id": capture_id,
            "application": Path::new(&application[0]).file_name().unwrap_or_default().to_string_lossy()
        }),
    )?;
    drop(store);
    let db = std::path::absolute(db)?;
    let (layer_path, instance_layers) = layer_env(&directory, &layer_name)?;
    let status = Command::new(&application[0])
        .args(&application[1..])
        .env("OCCAM_DB", &db)
        .env("OCCAM_CAPTURE_ID", &capture_id)
        .env("VK_LAYER_PATH", layer_path)
        .env("VK_INSTANCE_LAYERS", instance_layers)
        .status()
        .with_context(|| format!("launch {:?}", application[0]))?;
    ensure!(
        status.success(),
        "application exited with {status}; partial capture at {}",
        db.display()
    );
    let store = Store::read(&db)?;
    let count: i64 = store.db.query_row(
        "SELECT count(*) FROM events WHERE kind<>'capture_launch'",
        [],
        |r| r.get(0),
    )?;
    ensure!(
        count > 0,
        "application exited without recorded Vulkan events; check loader configuration"
    );
    println!("{} journal events in {}", count, db.display());
    Ok(())
}

pub fn run(cmd: VkCommand, out: &mut impl Write) -> Result<()> {
    match cmd {
        VkCommand::Capture {
            db,
            layer,
            application,
        } => capture(&db, layer.as_deref(), &application)?,
        VkCommand::Inspect { db } => {
            let store = Store::read(db)?;
            query(
                &store,
                "SELECT id,frame,submission,command,label,entry,groups_x,groups_y,groups_z,shader,complete_accesses FROM dispatches ORDER BY id",
                [],
                out,
            )?;
            query(
                &store,
                "SELECT id,kind,payload->>'$.scope' AS scope,payload->'$.image' AS image,
                 coalesce(payload->>'$.submit',payload->>'$.submission') AS submission,
                 payload->>'$.frame' AS frame,payload->'$.extent' AS extent
                 FROM events WHERE kind IN ('graphicsCheckpoint','present.capture','descriptor-consumer-v1') ORDER BY id",
                [],
                out,
            )?;
            query(
                &store,
                "SELECT payload->>'$.device_name' AS capture_gpu,payload->>'$.driver_version' AS driver,
                 payload->'$.identity' AS identity FROM events WHERE kind='vkCreateDevice'",
                [],
                out,
            )?;
            query(
                &store,
                "SELECT kind,count(*) AS recorded FROM events GROUP BY kind ORDER BY kind",
                [],
                out,
            )?;
        }
        VkCommand::Dispatch { db, id } => {
            let store = Store::read(db)?;
            ensure!(
                store.db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM dispatches WHERE id=?)",
                    [id],
                    |r| r.get::<_, bool>(0)
                )?,
                "unknown dispatch {id}"
            );
            for (table, key) in [
                ("dispatches", "id"),
                ("accesses", "dispatch"),
                ("relocations", "dispatch"),
                ("buffers", "dispatch"),
                ("bindings", "dispatch"),
                ("allocations", "dispatch"),
                ("gaps", "dispatch"),
            ] {
                query(
                    &store,
                    &format!("SELECT '{table}' AS record,* FROM {table} WHERE {key}=?"),
                    [id],
                    out,
                )?;
            }
        }
        VkCommand::Submit { db, id } => {
            let store = Store::read(db)?;
            query(
                &store,
                "SELECT * FROM native_submissions WHERE submit_id=? ORDER BY batch",
                [id],
                out,
            )?;
            query(
                &store,
                "SELECT * FROM queue_dependencies WHERE submit_id=? ORDER BY batch",
                [id],
                out,
            )?;
            query(
                &store,
                "SELECT * FROM executed_commands WHERE submit_id=? ORDER BY batch,path",
                [id],
                out,
            )?;
        }
        VkCommand::Draw {
            db,
            submit,
            path,
            batch,
        } => {
            let store = Store::read(db)?;
            let seq: i64 = store
                .db
                .query_row(
                    "SELECT record_sequence FROM native_draws WHERE submit_id=? AND batch=? AND path=?",
                    rusqlite::params![submit, batch, path],
                    |r| r.get(0),
                )
                .context("draw execution not found; list submit_id,batch,path in native_draws")?;
            query(
                &store,
                "SELECT * FROM native_draws WHERE submit_id=? AND batch=? AND path=?",
                rusqlite::params![submit, batch, path],
                out,
            )?;
            query(
                &store,
                "SELECT * FROM native_shader_binds WHERE submit_id=?1 AND batch=?2 AND substr(path,1,length(path)-8)=substr(?3,1,length(?3)-8) AND record_sequence<?4 AND bind_point=0 ORDER BY path,stage",
                rusqlite::params![submit, batch, path, seq],
                out,
            )?;
            query(
                &store,
                "SELECT record_id,path,kind,payload FROM executed_commands WHERE submit_id=?1 AND batch=?2 AND substr(path,1,length(path)-8)=substr(?3,1,length(?3)-8) AND record_sequence<?4 AND kind='vkCmdPushConstants' ORDER BY path",
                rusqlite::params![submit, batch, path, seq],
                out,
            )?;
        }
        VkCommand::AddressAt {
            db,
            sequence,
            address,
        } => {
            let store = Store::read(db)?;
            let mut stmt = store.db.prepare(
                "SELECT DISTINCT buffer_id,device,handle,size,address FROM native_buffer_addresses WHERE observed<=?1 AND (destroyed IS NULL OR destroyed>?1)",
            )?;
            let mut rows = stmt.query([sequence])?;
            let mut count = 0;
            while let Some(row) = rows.next()? {
                let base = row.get::<_, String>(4)?.parse::<u64>()?;
                let size = u64::try_from(row.get::<_, i64>(3)?)?;
                let Some(offset) = address.checked_sub(base).filter(|&x| x < size) else {
                    continue;
                };
                count += 1;
                let buffer_id = row.get::<_, i64>(0)?;
                query(
                    &store,
                    include_str!("address_at.sql"),
                    rusqlite::params![buffer_id, sequence, i64::try_from(offset)?],
                    out,
                )?;
            }
            ensure!(
                count > 0,
                "address outside all live observed buffers at journal sequence {sequence}"
            );
        }
        VkCommand::Address {
            db,
            dispatch,
            address,
        } => {
            let store = Store::read(db)?;
            let mut buffers = store
                .db
                .prepare("SELECT id,address,size FROM buffers WHERE dispatch=?")?;
            let mut rows = buffers.query([dispatch])?;
            let mut matches = 0;
            while let Some(row) = rows.next()? {
                let base = row.get::<_, i64>(1)? as u64;
                let size = u64::try_from(row.get::<_, i64>(2)?)?;
                let Some(offset) = address.checked_sub(base).filter(|&x| x < size) else {
                    continue;
                };
                let buffer = row.get::<_, i64>(0)?;
                matches += 1;
                query(
                    &store,
                    "SELECT b.id AS buffer,?3 AS buffer_offset,m.allocation IS NOT NULL AS bound,m.allocation,?3-m.offset+m.memory_offset AS memory_offset,a.size AS allocation_size,a.memory_type,a.property_flags FROM buffers b LEFT JOIN bindings m ON m.dispatch=b.dispatch AND m.buffer=b.id AND ?3>=m.offset AND ?3-m.offset<m.size LEFT JOIN allocations a ON a.id=m.allocation AND a.dispatch=m.dispatch WHERE b.dispatch=?1 AND b.id=?2",
                    rusqlite::params![dispatch, buffer, offset as i64],
                    out,
                )?;
            }
            ensure!(
                matches > 0,
                "address outside every observed buffer at dispatch {dispatch}"
            );
        }
        VkCommand::VerifyDescriptors { db, id } => {
            occam_vk_descriptors::verify(&db, id)?;
            writeln!(out, "{}", verdict::report(&db, "descriptor workload", id)?)?;
        }
        VkCommand::Replay {
            db,
            dispatch: Some(dispatch),
            out: dir,
            ..
        } => {
            let outputs = occam_vk_replay::replay(&db, dispatch)?;
            fs::create_dir(&dir)?;
            for (i, output) in outputs.iter().enumerate() {
                let path = dir.join(format!(
                    "{i}-{:016x}-{:x}.bin",
                    output.buffer, output.offset
                ));
                fs::write(&path, &output.bytes)?;
                writeln!(
                    out,
                    "{}",
                    json!({"buffer": output.buffer, "offset": output.offset, "bytes": output.bytes.len(), "path": path})
                )?;
            }
        }
        VkCommand::Replay {
            db,
            frame: Some(id),
            out: path,
            ..
        } => {
            ensure!(!path.exists(), "output file already exists");
            occam_vk_frame::export(&db, id, &path)?;
            writeln!(out, "{}", json!({"frame": id, "path": path}))?;
        }
        VkCommand::Replay { .. } => bail!("a replay target is required"),
        VkCommand::Verify { db, selection } => {
            let (scope, id) = if let Some(id) = selection.dispatch {
                occam_vk_replay::verify(&db, id)?;
                ("dispatch", id)
            } else if let Some(id) = selection.graphics {
                occam_vk_graphics::replay(&db, id)?;
                ("graphics checkpoint", id)
            } else if let Some(id) = selection.descriptors {
                occam_vk_descriptors::verify(&db, id)?;
                ("descriptor workload", id)
            } else if let Some(id) = selection.frame {
                occam_vk_frame::verify(&db, id)?;
                ("frame", id)
            } else {
                let id = selection
                    .blit_frame
                    .context("select a verification target")?;
                occam_vk_present::verify(&db, id)?;
                ("blit frame", id)
            };
            writeln!(out, "{}", verdict::report(&db, scope, id)?)?;
        }
        VkCommand::Extract { db, id, output } => {
            let source = Store::read(&db)?;
            source.db.execute_batch("BEGIN")?;
            let dispatch = source.dispatch(id)?;
            source.require_dispatch_journal(id, &dispatch)?;
            let contract = source.dispatch_contract(id)?;
            let mut target = Store::create(output)?;
            let dest_id = target.record_dispatch_with_contract(&dispatch, &contract)?;
            if dispatch.label.starts_with("native-layer/") {
                copy_journal(&source, &mut target, id, dest_id, dispatch.submission)?;
                target.require_dispatch_journal(dest_id, &dispatch)?;
            }
            target.event(
                "extract",
                dest_id as u64,
                &json!({"source_dispatch": id, "submission": dispatch.submission, "command": dispatch.command}),
            )?;
            writeln!(out, "extracted dispatch {id} as {dest_id}")?;
        }
        VkCommand::Blob { db, hash, output } => {
            let bytes = Store::read(db)?.get_blob(&hash)?;
            fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(output)?
                .write_all(&bytes)?;
        }
        VkCommand::Sql { db, query: sql } => query(&Store::read(db)?, &sql, [], out)?,
        VkCommand::FrameDump {
            frame,
            pixels,
            out: out_dir,
            dump_pngs,
            no_nan_overlay,
            min_extent,
            mode,
            max_captures,
            no_depth,
            auto_exit,
            allow_unified_layouts,
            layer,
            application,
        } => {
            let frames = occam_vk_frame::dump::parse_frame_spec(&frame)?;
            let parsed_pixels: Vec<occam_vk_frame::dump::PixelCoord> = pixels
                .iter()
                .map(|p| occam_vk_frame::dump::PixelCoord::parse(p))
                .collect::<Result<_>>()?;
            let parsed_mode = occam_vk_frame::dump::FrameDumpMode::parse(&mode)?;
            let (directory, layer_name) = resolve_layer_directory(layer.as_deref())?;
            let out_dir = std::path::absolute(&out_dir)?;
            fs::create_dir_all(&out_dir)?;
            let multi_frame = frames.len() > 1;
            if multi_frame {
                for &f in &frames {
                    let _ = fs::remove_file(out_dir.join(format!("frame_{f}_dump.json")));
                    let _ = fs::remove_file(out_dir.join(format!("frame_{f}_summary.txt")));
                }
            } else {
                let _ = fs::remove_file(out_dir.join("frame_dump.json"));
                let _ = fs::remove_file(out_dir.join("summary.txt"));
            }
            let (layer_path, instance_layers) = layer_env(&directory, &layer_name)?;
            let mut cmd = Command::new(&application[0]);
            cmd.args(&application[1..])
                .env_remove("OCCAM_DB")
                .env_remove("OCCAM_FAULT_GUARD")
                .env("OCCAM_FRAME_DUMP", "1")
                .env("OCCAM_FRAME_DUMP_OUT", &out_dir)
                .env(
                    "OCCAM_FRAME_DUMP_FRAMES",
                    occam_vk_frame::dump::format_frames_env(&frames),
                )
                .env(
                    "OCCAM_FRAME_DUMP_PIXELS",
                    occam_vk_frame::dump::format_pixels_env(&parsed_pixels),
                )
                .env("OCCAM_FRAME_DUMP_PNGS", if dump_pngs { "1" } else { "0" })
                .env(
                    "OCCAM_FRAME_DUMP_NAN_OVERLAY",
                    if no_nan_overlay { "0" } else { "1" },
                )
                .env("OCCAM_FRAME_DUMP_MIN_EXTENT", min_extent.to_string())
                .env("OCCAM_FRAME_DUMP_MODE", parsed_mode.as_str())
                .env("OCCAM_FRAME_DUMP_MAX_CAPTURES", max_captures.to_string())
                .env("OCCAM_FRAME_DUMP_DEPTH", if no_depth { "0" } else { "1" })
                .env(
                    "OCCAM_FRAME_DUMP_AUTO_EXIT",
                    if auto_exit { "1" } else { "0" },
                )
                .env(
                    "OCCAM_FRAME_DUMP_HIDE_UNIFIED_LAYOUTS",
                    if allow_unified_layouts { "0" } else { "1" },
                )
                .env("VK_LAYER_PATH", layer_path)
                .env("VK_INSTANCE_LAYERS", instance_layers);

            let status = cmd
                .status()
                .with_context(|| format!("launch {:?}", application[0]))?;

            match occam_vk_frame::dump::load_frame_dumps(&out_dir, None) {
                Ok(reports) => {
                    for rep in &reports {
                        write!(
                            out,
                            "{}",
                            occam_vk_frame::dump::format_frame_summary(
                                rep,
                                &occam_vk_frame::dump::SummaryFilter::default()
                            )
                        )?;
                    }
                    ensure!(
                        status.success() || auto_exit,
                        "application exited with {status} (frame dump written to {})",
                        out_dir.display()
                    );
                }
                Err(e) => {
                    bail!(
                        "application exited with {status} without producing frame_dump.json in {} (requested frame(s) {frame}): {e}",
                        out_dir.display()
                    );
                }
            }
        }
        VkCommand::FrameSummary {
            dir,
            frame,
            pixel,
            only_nan,
            only_changes,
            shader,
            json: as_json,
        } => {
            let reports = occam_vk_frame::dump::load_frame_dumps(&dir, frame)?;
            if as_json {
                if reports.len() == 1 {
                    writeln!(out, "{}", serde_json::to_string_pretty(&reports[0])?)?;
                } else {
                    writeln!(out, "{}", serde_json::to_string_pretty(&reports)?)?;
                }
            } else {
                let parsed_px = pixel
                    .as_deref()
                    .map(occam_vk_frame::dump::PixelCoord::parse)
                    .transpose()?;
                let filter = occam_vk_frame::dump::SummaryFilter {
                    pixel: parsed_px,
                    only_nan,
                    only_changes,
                    shader_substr: shader,
                };
                for rep in &reports {
                    write!(
                        out,
                        "{}",
                        occam_vk_frame::dump::format_frame_summary(rep, &filter)
                    )?;
                }
            }
        }
    }
    Ok(())
}

fn copy_journal(
    source: &Store,
    target: &mut Store,
    id: i64,
    dest_id: i64,
    submit: u64,
) -> Result<()> {
    let mut events = source.db.prepare(
        "SELECT id,kind,object,CASE WHEN kind='compute_capture' THEN json_set(payload,'$.dispatch',?3) ELSE payload END
         FROM events WHERE (payload->>'$.sequence'<=?1 OR kind='capture_launch' OR
         (kind='compute_capture' AND payload->>'$.dispatch'=?2)) ORDER BY id",
    )?;
    let mut rows = events.query(rusqlite::params![i64::try_from(submit)?, id, dest_id])?;
    let tx = target.db.transaction()?;
    let mut blob_keys = std::collections::HashSet::new();
    while let Some(row) = rows.next()? {
        let payload = row.get::<_, String>(3)?;
        let mut keys = source.db.prepare_cached(
            "SELECT DISTINCT b.hash FROM json_tree(?) j JOIN blobs b ON j.atom=b.hash WHERE j.type='text'",
        )?;
        for key in keys.query_map([&payload], |r| r.get::<_, String>(0))? {
            let key = key?;
            if blob_keys.insert(key.clone()) {
                tx.execute(
                    "INSERT OR IGNORE INTO blobs VALUES(?,?)",
                    rusqlite::params![&key, source.get_blob(&key)?],
                )?;
            }
        }
        tx.execute(
            "INSERT INTO events(id,kind,object,payload) VALUES(?,?,?,?)",
            rusqlite::params![
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                payload
            ],
        )?;
    }
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_layer_discovery_finds_sibling_target_occam_from_release_exe() {
        let unique = format!(
            "occam-layer-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let root = env::temp_dir().join(unique);
        let release_dir = root.join("target").join("release");
        let occam_bundle = root.join("target").join("occam");
        let unrelated_cwd = root.join("some-other-cwd");
        fs::create_dir_all(&release_dir).unwrap();
        fs::create_dir_all(&occam_bundle).unwrap();
        fs::create_dir_all(&unrelated_cwd).unwrap();

        let fake_exe = release_dir.join("occam.exe");
        fs::write(&fake_exe, b"").unwrap();
        fs::write(occam_bundle.join("occam_vk_layer.dll"), b"dll").unwrap();
        fs::write(
            occam_bundle.join("VkLayer_occam.json"),
            r#"{"layer":{"name":"VK_LAYER_OCCAM_capture","library_path":".\\occam_vk_layer.dll"}}"#,
        )
        .unwrap();

        let (dir, name) = resolve_layer_directory_with_context(
            None,
            Some(&fake_exe),
            &unrelated_cwd,
            &LayerSearchEnv::empty(),
        )
        .unwrap();
        assert_eq!(dir, std::path::absolute(&occam_bundle).unwrap());
        assert_eq!(name, "VK_LAYER_OCCAM_capture");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_default_layer_reports_searched_paths() {
        let unique = format!(
            "occam-layer-missing-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let root = env::temp_dir().join(unique);
        let fake_exe = root.join("bin").join("occam.exe");
        let err = resolve_layer_directory_with_context(
            None,
            Some(&fake_exe),
            &root,
            &LayerSearchEnv::empty(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("VkLayer_occam.json"), "unexpected err: {err}");
        assert!(
            err.contains("Searched:"),
            "expected searched paths in err: {err}"
        );
    }
}
