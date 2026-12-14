//! occam d3d: reads the captures occam writes, and checks the game-values tables it reads. A capture is named by its
//! `capture.db`, the folder holding it, its name under occam's folder (`OCCAM_DIR`, or `%LOCALAPPDATA%\occam`), or
//! `last`.

mod bindings;
mod conform;
mod constants;
mod describe;
mod descriptors;
mod diff;
mod draw;
mod draws;
mod dxil;
mod export;
mod info;
mod join;
mod mem;
mod memory;
mod open;
mod pixels;
mod probe;
mod replay;
mod resources;
mod runtime;
mod shaders;
mod sidecar;
mod states;
mod store;
mod table;
mod trace;
mod upgrade;
mod vertices;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use occam_d3d_capture::texels::Range;

#[derive(Parser)]
#[command(
    name = "occam d3d",
    version,
    about = "Reads occam's captures of a frame"
)]
struct Cli {
    /// The blob store (default: OCCAM_BLOBS, or the one the capture names).
    #[arg(long, global = true)]
    blobs: Option<PathBuf>,
    /// An index of files (`occam d3d index`) naming what resources were made from; repeat for several (default:
    /// OCCAM_INDEX, paths separated by ';').
    #[arg(long, global = true)]
    index: Vec<PathBuf>,
    /// `export` and `target`: say nothing of what was written (warnings still), for piping `-o -`.
    #[arg(long, short, global = true)]
    quiet: bool,
    /// Replay through the Direct3D DLLs in this folder (a translation layer: DXVK's `d3d11.dll` and `dxgi.dll`,
    /// vkd3d-proton's `d3d12.dll` and `d3d12core.dll`) instead of the system's.
    #[arg(long, global = true)]
    layer: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

/// How a .png is drawn.
#[derive(clap::Args)]
struct PictureArgs {
    /// PNG values: auto (a single channel stretched from its least to its greatest value, float colour
    /// tone-mapped, the rest clamped), clamp, tonemap or LO:HI.
    #[arg(long, default_value = "auto")]
    range: String,
    /// PNG: one channel as grey (r, g, b or a, or a depth-stencil format's stencil); the mapping used is printed.
    #[arg(long, value_parser = ["r", "g", "b", "a", "stencil"])]
    channel: Option<String>,
    /// PNG: only the texels from X,Y, W wide and H high.
    #[arg(long, value_name = "X,Y,W,H", conflicts_with = "crop")]
    rect: Option<String>,
    /// PNG: only the smallest rectangle holding every texel that is not zero (a sparse atlas's used part).
    #[arg(long)]
    crop: bool,
    /// PNG: the alpha channel as the picture's alpha. Pictures are opaque otherwise: a target's alpha is rarely
    /// coverage, and a zero there hides the colour (`--channel a` shows it as grey).
    #[arg(long)]
    alpha: bool,
}

impl PictureArgs {
    fn picture(&self) -> Result<export::Picture, String> {
        let rect = self
            .rect
            .as_ref()
            .map(|r| {
                let n: Vec<u32> = r.split(',').filter_map(|v| v.trim().parse().ok()).collect();
                <[u32; 4]>::try_from(n).map_err(|_| format!("--rect {r}: not X,Y,W,H"))
            })
            .transpose()?;
        Ok(export::Picture {
            range: range(&self.range)?,
            channel: self.channel.as_deref().map(|c| match c {
                "stencil" => export::STENCIL,
                c => "rgba".find(c).unwrap_or(0),
            }),
            rect,
            crop: self.crop,
            alpha: self.alpha,
        })
    }
}

#[derive(Subcommand)]
enum Command {
    /// The captures in occam's folder, or under any folder, newest first.
    Captures {
        /// occam's folder (default OCCAM_DIR or %LOCALAPPDATA%\occam), a run's folder or its `occam-log`, or a folder
        /// of runs (each `<run>/occam-log/captures/<name>`).
        dir: Option<PathBuf>,
    },
    /// What a capture holds, and what it is missing.
    Info { capture: String },
    /// The draws and dispatches, in the order the GPU ran them.
    Draws {
        capture: String,
        /// Vertex shader hash (or its start).
        #[arg(long)]
        vs: Option<String>,
        #[arg(long)]
        ps: Option<String>,
        #[arg(long)]
        cs: Option<String>,
        /// A shader at any stage.
        #[arg(long)]
        shader: Option<String>,
        #[arg(long)]
        pass: Option<i64>,
        /// Draws with this resource bound (any stage, any kind).
        #[arg(long)]
        uses: Option<i64>,
        /// Draws rendering to this resource.
        #[arg(long)]
        target: Option<i64>,
        /// Draws with a constant buffer, or a resource, whose contents or upload have this key (or its start).
        #[arg(long)]
        content: Option<String>,
        /// The call (Draw, DrawIndexed, Dispatch, ...; % matches anything).
        #[arg(long)]
        call: Option<String>,
        /// Draws whose program at any stage has this debug name, or a part of it (any case): `--name SsaoBlur`.
        #[arg(long)]
        name: Option<String>,
        /// Draws whose programs declare a resource or constant buffer by this name (any case): `--binds g_LightBuffer`.
        #[arg(long)]
        binds: Option<String>,
    },
    /// Every register the draws had bound, one tab-separated row each (or JSON lines): the program's name for it and
    /// whether it reads it, the resource, its shape and file, the command list, and the last write before the draw.
    Bindings {
        capture: String,
        /// One draw, or draws `A..B` (both included).
        #[arg(long, value_parser = parse_draws)]
        draws: Option<(i64, i64)>,
        /// Rows binding this resource.
        #[arg(long)]
        resource: Option<i64>,
        /// cb, srv, uav, sampler, rtv, dsv, vb, ib or so.
        #[arg(long)]
        kind: Option<String>,
        /// vs, hs, ds, gs, ps, cs (or ia, om for vertex, index and target bindings).
        #[arg(long)]
        stage: Option<String>,
        /// Registers whose name in the program holds this (any case): `--name g_SSS`.
        #[arg(long)]
        name: Option<String>,
        /// Rows whose file (from `--index`) holds this (any case).
        #[arg(long)]
        file: Option<String>,
        /// Only registers the program (or the input layout) reads.
        #[arg(long, conflicts_with = "unread")]
        read: bool,
        /// Only registers it does not read.
        #[arg(long)]
        unread: bool,
        #[arg(long)]
        json: bool,
    },
    /// What each register a D3D12 draw's or dispatch's root signature reaches pointed at as it was submitted, one
    /// tab-separated row each (or JSON lines): the heap slot and descriptor version, the resource, a buffer or
    /// constant buffer view's GPU address, bytes, element size and format, whether the program reads it, and its flag:
    /// null, no-resource (an address in no live buffer), zero-size, past-end (past its buffer's end), empty (the
    /// table's slot holds no descriptor), other-type (one of another type) or no-heap (the table's handle is in no
    /// heap). A table range of more than 64 descriptors lists only those of its type.
    Descriptors {
        capture: String,
        /// One draw, or draws `A..B` (both included).
        #[arg(long, value_parser = parse_draws)]
        draws: Option<(i64, i64)>,
        /// Rows pointing at this resource.
        #[arg(long)]
        resource: Option<i64>,
        /// cb, srv, uav or sampler.
        #[arg(long)]
        kind: Option<String>,
        /// vs, hs, ds, gs, ps, as, ms or cs.
        #[arg(long)]
        stage: Option<String>,
        /// Only rows with this flag.
        #[arg(long, value_parser = clap::builder::PossibleValuesParser::new(occam_d3d_capture::d3d12::FLAGS.map(|f| f.0)))]
        flag: Option<String>,
        /// Only rows with a flag.
        #[arg(long)]
        flagged: bool,
        /// Only registers the program reads.
        #[arg(long)]
        read: bool,
        #[arg(long)]
        json: bool,
    },
    /// What a tool beside the application (a translation layer's diagnostic) said of its memory as the capture was
    /// written, from its sidecar file: the regions it had copied, the ranges the GPU sees, and each descriptor the
    /// application wrote, found in the frame's buffers and checked against the capture's bytes there (matched,
    /// differs, no-contents, no-buffer, not-visible). A flag names one resolving to no bytes or address 0 (empty) or
    /// to memory no visible range holds (outside).
    Sidecar {
        capture: String,
        /// Only descriptors with a flag.
        #[arg(long)]
        flagged: bool,
        #[arg(long)]
        json: bool,
    },
    /// Named constants across draws, and across captures: each word whose name in the program's reflection holds one
    /// of `--name`'s parts, a tab-separated row per draw (or, with `--distinct`, each value and how many draws read it).
    Constants {
        /// One capture or more (a capture column is added for several).
        #[arg(required = true)]
        captures: Vec<String>,
        /// Parts of the constant's full name, any case, separated by `|`: `SC_CameraPos`, `BloodAmount|TexScroll`.
        #[arg(long)]
        name: String,
        /// One draw, or draws `A..B` (both included).
        #[arg(long, value_parser = parse_draws)]
        draws: Option<(i64, i64)>,
        /// vs, hs, ds, gs, ps or cs.
        #[arg(long)]
        stage: Option<String>,
        /// Each name's distinct values, with how many draws read each and the first and last of them.
        #[arg(long)]
        distinct: bool,
        /// Name ranges bound larger than the program declares as further elements of the array the buffer ends with
        /// (as `cb --extend`).
        #[arg(long)]
        extend: bool,
        /// Columns of each draw to add (and with --distinct to group by), comma-separated: vs, hs, ds, gs, ps, cs
        /// (the program's name, or hash), stencil (the reference), topology, file (the mesh's, by --index).
        #[arg(long, value_delimiter = ',', value_parser = constants::WITH)]
        with: Vec<String>,
    },
    /// One draw: its shaders, state, everything bound, its constants by name, and the targets read after it.
    Draw {
        capture: String,
        /// The draw's number, `last`, `all` for every draw, or several: `120-180`, `5,9,200-last`.
        n: String,
        /// Every bound register and every constant register, not only those the shaders use.
        #[arg(long)]
        all: bool,
        /// As JSON: one object per draw, one per line.
        #[arg(long)]
        json: bool,
        /// Only these parts after the call and shaders: state, bound, cb, targets (`--section bound,cb`); JSON too.
        #[arg(long, value_delimiter = ',', value_parser = clap::builder::PossibleValuesParser::new(draw::SECTIONS))]
        section: Vec<String>,
        /// Only the constants whose name (the buffer's, the variable's or a member's) holds this, any case; several
        /// parts with `|`: `--name 'g_LightColor|envData'`.
        #[arg(long)]
        name: Option<String>,
    },
    /// A draw's constant buffer, every register, with names from the shader.
    Cb {
        capture: String,
        draw: i64,
        /// vs, hs, ds, gs, ps or cs.
        stage: String,
        slot: u32,
        /// Register space (D3D12); zero for D3D11.
        #[arg(long, default_value_t = 0)]
        space: u32,
        /// Hex bytes instead.
        #[arg(long, conflicts_with = "json")]
        raw: bool,
        /// As JSON: each 4-byte word with its register, name and value.
        #[arg(long)]
        json: bool,
        /// Only these registers: `--reg 3,26`.
        #[arg(long, value_delimiter = ',')]
        reg: Vec<u32>,
        /// Only registers holding a variable whose name has this in it (any case; parts separated by `|`):
        /// `--name SC_CameraPos`, `--name 'NormalMapScroll|waveTime'`. Across draws: `constants`.
        #[arg(long)]
        name: Option<String>,
        /// Name a range bound larger than the program declares as further elements of the array the buffer ends
        /// with (`FC_DirLight[2]` on to `[224]`), so `--name 'FC_DirLight[100].'` picks one record.
        #[arg(long)]
        extend: bool,
        /// Name the registers as the capture's programs declare the constant buffer of this name (`cbSceneParam`):
        /// for a buffer bound where the draw's own programs declare none, or another.
        #[arg(long = "as")]
        layout: Option<String>,
    },
    /// What a draw fed its vertex shader: each vertex it reads, in order, its attributes decoded through the input
    /// layout from the bound vertex buffers as the draw saw them (a buffer the frame wrote before the draw is
    /// replayed, as `export --at` does). A tab-separated row each; the buffers and layout are told on stderr.
    Vertices {
        capture: String,
        /// The draw's number or `last`.
        draw: String,
        /// The first of the draw's vertices (by its place in the draw) to list.
        #[arg(long, default_value_t = 0)]
        from: u64,
        /// List at most this many; 0 lists them all.
        #[arg(long, default_value_t = 64)]
        limit: u64,
        /// Each vertex once, in the order the draw first reads it (an indexed draw reads most several times).
        #[arg(long)]
        unique: bool,
        /// The instance whose per-instance attributes are shown.
        #[arg(long, default_value_t = 0)]
        instance: u64,
        /// The buffers' contents as the frame began, even when the frame wrote them before the draw (no replay).
        #[arg(long)]
        frame_start: bool,
        /// Replay on WARP.
        #[arg(long)]
        warp: bool,
        /// As JSON: the draw's counts, buffers, layout and each vertex's values by element.
        #[arg(long)]
        json: bool,
    },
    /// Where a value sits in the frame's constants: each buffer, register, name and the draws that saw it.
    Find {
        capture: String,
        #[arg(allow_negative_numbers = true)]
        value: f64,
        /// Relative tolerance for floats.
        #[arg(long, default_value_t = 1e-4)]
        tolerance: f64,
        /// Match 32-bit integers instead of floats.
        #[arg(long)]
        int: bool,
        /// Only in constant buffers of this stage (vs, ps, cs, ...).
        #[arg(long)]
        stage: Option<String>,
        /// Only at a variable whose name has this in it (any case): `--name Scroll`.
        #[arg(long)]
        name: Option<String>,
    },
    /// Passes: runs of draws with the same targets.
    Passes { capture: String },
    /// The resources alive at the capture.
    Resources {
        capture: String,
        /// Only those the frame used.
        #[arg(long)]
        used: bool,
        /// Only those the frame wrote.
        #[arg(long)]
        written: bool,
        /// buffer, texture1d, texture2d or texture3d.
        #[arg(long)]
        kind: Option<String>,
        /// A DXGI format name (BC7_UNORM, R16G16B16A16_FLOAT, ...).
        #[arg(long)]
        format: Option<String>,
        #[arg(long)]
        width: Option<i64>,
        #[arg(long)]
        height: Option<i64>,
        /// Contents, upload or subresource key (or its start).
        #[arg(long)]
        hash: Option<String>,
        /// How many of each kind and format (named), instead of one line each.
        #[arg(long)]
        counts: bool,
    },
    /// One resource: its description, where it was made, its contents and hashes, and what the frame did with it.
    Resource { capture: String, id: i64 },
    /// The timeline: every draw, dispatch, clear, copy, update and map.
    Events {
        capture: String,
        /// draw, dispatch, clear, copy, update, map, resolve, mips, ...
        #[arg(long)]
        kind: Option<String>,
        /// Events that read or wrote this resource.
        #[arg(long)]
        resource: Option<i64>,
        /// The first event to list.
        #[arg(long, default_value_t = 0)]
        from: i64,
        #[arg(long, default_value_t = 200)]
        limit: i64,
    },
    /// A call stack, as module+offset.
    Stack { capture: String, id: i64 },
    /// The shaders the frame used, and how many draws used each.
    Shaders {
        capture: String,
        /// vs, hs, ds, gs, ps or cs.
        #[arg(long)]
        stage: Option<String>,
        /// Programs whose name holds this (any case).
        #[arg(long)]
        name: Option<String>,
        /// Each with the registers its reflection declares (`t4  g_GBuffer2Texture`).
        #[arg(long)]
        bindings: bool,
    },
    /// What output lanes of a draw are made of: the texture channels, constants (by name, with the draw's values) and
    /// vertex attributes (through the vertex program, by semantic, with the input-layout element) each comes from, and
    /// how: as its value, only as an address (a texel coordinate, an index), or only through a condition.
    Trace {
        capture: String,
        /// A draw number, or `last`.
        draw: String,
        /// SV_Target1.z, rt1 (every lane of target 1), o1.z (the DXBC register's lane), depth, TEXCOORD3.xy,
        /// SV_Position.z (the vertex program's) or discard; none: every lane the pixel program writes.
        lanes: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// A shader's constant buffers and, with --disassemble, its code; with --trace, what its output lanes are made of.
    Shader {
        capture: String,
        hash: String,
        /// What these output lanes are made of, to the program's own inputs (as `trace` takes them; none: every lane
        /// it writes). `trace` at a draw follows a pixel program's inputs into its vertex program.
        #[arg(long, num_args = 0.., value_name = "LANE", conflicts_with_all = ["disassemble", "wgsl", "evidence"])]
        trace: Option<Vec<String>>,
        #[arg(long, short, conflicts_with = "json")]
        disassemble: bool,
        /// Readable WGSL through iridia (original bytecode remains authoritative).
        #[arg(long, conflicts_with = "json")]
        wgsl: bool,
        /// The reflection as JSON: every binding, and each constant buffer's variables and every 4-byte value by
        /// its full name.
        #[arg(long)]
        json: bool,
        /// For DXIL, write dxil-reader's, Microsoft's and iridia's reflection and how they compare to this file.
        #[arg(long, conflicts_with = "json")]
        evidence: Option<PathBuf>,
    },
    /// A shader file (.dxbc, .cso): a DXIL program's reflection by dx, Microsoft's compiler and iridia side by side,
    /// or a DXBC program's constant buffers and bindings; with --disassemble its code, with --wgsl iridia's WGSL.
    ShaderFile {
        file: PathBuf,
        #[arg(long, short)]
        disassemble: bool,
        /// Readable WGSL through iridia (original bytecode remains authoritative).
        #[arg(long)]
        wgsl: bool,
        /// Write a DXIL program's independent answers, source path, hash and revisions as JSON.
        #[arg(long)]
        evidence: Option<PathBuf>,
    },
    /// A resource's contents as the frame began, or with --at as an event saw them: .dds (whole, or one
    /// subresource), .png (one subresource), or raw.
    Export {
        capture: String,
        id: i64,
        /// A .dds (all of it), a .png (one mip), anything else raw bytes; `-` writes the raw bytes to stdout.
        #[arg(short, long)]
        out: PathBuf,
        /// Of a buffer, only bytes `A..B` (raw, hex `0x...` or decimal, also `A-B` or `A+LEN`): the range a draw
        /// bound (`bindings` gives each one's offset and size).
        #[arg(long, value_parser = parse_byte_range)]
        bytes: Option<(i64, i64)>,
        #[arg(long)]
        sub: Option<u32>,
        #[arg(long, default_value_t = 0)]
        mip: u32,
        #[arg(long, default_value_t = 0)]
        slice: u32,
        /// The depth slice of a volume texture (for .png).
        #[arg(long, default_value_t = 0)]
        z: u32,
        /// The data it was created with instead.
        #[arg(long, conflicts_with = "at")]
        upload: bool,
        /// Its contents just before this event (a draw's event: what the draw saw), replayed from the frame's start
        /// with the events that wrote it.
        #[arg(long)]
        at: Option<i64>,
        /// Replay on WARP (with --at).
        #[arg(long, requires = "at")]
        warp: bool,
        #[command(flatten)]
        picture: PictureArgs,
    },
    /// A target read back after a pass's last draw, as .png, .dds or raw (`-o -`: the raw bytes to stdout).
    Target {
        capture: String,
        /// The draw the target was read after, `last` for the frame's last readback of it, or `presented` for the last
        /// readback of the back buffer the frame presented, whichever target it was (the name is then ignored).
        draw: String,
        /// rt0 to rt7, or depth.
        #[arg(default_value = "rt0")]
        name: String,
        #[arg(short, long)]
        out: PathBuf,
        #[command(flatten)]
        picture: PictureArgs,
    },
    /// One texel of a target in every readback of it after a pass, in the frame's order: where each pass left it,
    /// which changed it, and the pass ends not read back.
    Pixel {
        capture: String,
        /// The target: `#ID`, or `DRAW:TARGET` (`1935:rt0`) for the resource and subresource a readback holds.
        target: String,
        x: u32,
        y: u32,
        /// The subresource (default: the one DRAW:TARGET names, or the resource's first read back).
        #[arg(long)]
        sub: Option<u32>,
        /// Only the readbacks where the texel changed.
        #[arg(long)]
        changed: bool,
        /// After each event that wrote it up to the readback DRAW:TARGET names, replayed: which draws inside a pass
        /// wrote the texel.
        #[arg(long)]
        draws: bool,
        /// Replay on WARP (with --draws).
        #[arg(long)]
        warp: bool,
    },
    /// For every readback of a target after a pass, how many texels differ from the readback before and where.
    Changes {
        capture: String,
        /// As for `pixel`.
        target: String,
        #[arg(long)]
        sub: Option<u32>,
        /// Only the texels from X0,Y0 up to (not including) X1,Y1.
        #[arg(long, value_name = "X0,Y0,X1,Y1")]
        rect: Option<String>,
    },
    /// A blob from the store, by key (or the start of one a capture names), its raw bytes to stdout or `-o FILE`.
    Blob {
        capture: String,
        key: String,
        /// The file to write; stdout when left out (or `-`).
        #[arg(short, long, default_value = "-")]
        out: PathBuf,
    },
    /// Replays a draw offline (with what it depends on), optionally with rules changing it, and writes what it drew.
    /// With rules, writes the draw's targets as recorded (`.recorded`) and with the rules (`.rules`), and where they
    /// differ (`.diff.png`).
    Replay(Box<ReplayArgs>),
    /// Replays the whole frame (or one draw's dependency slice with `--draw`) and compares every target the capture
    /// read back.
    Verify {
        capture: String,
        #[arg(long)]
        warp: bool,
        /// Enable the D3D11 or D3D12 debug layer; errors make verification fail. D3D12 also replays the frame under
        /// GPU-based validation first, for its errors only: its patched shaders round otherwise than the game's.
        #[arg(long)]
        debug: bool,
        /// Compare at most this many targets.
        #[arg(long)]
        limit: Option<i64>,
        /// Verify only up to this draw (`N` or `last`) instead of the whole frame.
        #[arg(long)]
        draw: Option<String>,
        /// With `--draw`, what to run: slice (dependencies, default), frame (everything up to the draw) or draw (the
        /// draw alone).
        #[arg(long, default_value = "slice", requires = "draw")]
        mode: String,
        /// Write what differs here: the replay's and the game's bytes of each output and target, and pictures of
        /// the targets and where they differ.
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Write every comparison (what, the game's or not, how, the replay's bytes' key), the result and the machine
        /// replayed on to this JSON file.
        #[arg(long)]
        report: Option<PathBuf>,
        /// Direct3D 12: append each replayed draw's and dispatch's GPU time to this file, a tab-separated row each
        /// (event, draw, call, arguments, program, microseconds).
        #[arg(long)]
        times: Option<PathBuf>,
    },
    /// How a translation layer draws the frame: replays it through the system's Direct3D and through the DLLs in
    /// the folder `--layer` names (DXVK's d3d11.dll and dxgi.dll, vkd3d-proton's d3d12.dll and d3d12core.dll),
    /// compares each with the game's targets and outputs, and says where the layer's differs while the system's does
    /// not. Needs `--layer`.
    Conform {
        capture: String,
        /// Where the two replays' reports, outputs and pictures of what differs go.
        #[arg(short, long, default_value = "conform")]
        out: PathBuf,
        /// Compare at most this many targets in each replay.
        #[arg(long)]
        limit: Option<i64>,
        /// Replay both on WARP, the software rasterizer, where the layer has it (occam's stand-ins do; DXVK and
        /// vkd3d-proton run on Vulkan devices only).
        #[arg(long)]
        warp: bool,
    },
    /// Writes a full-memory minidump of a process from a snapshot of it (occam runs this at a capture: settings.txt
    /// `dumper`).
    Dump {
        #[arg(long)]
        pid: u32,
        #[arg(long)]
        out: PathBuf,
        /// An event to set once the snapshot is taken.
        #[arg(long)]
        signal: Option<String>,
        /// Wait for this event or target exit before taking a crash snapshot.
        #[arg(long)]
        wait_event: Option<String>,
        /// Signal after opening the target and crash-request event.
        #[arg(long, requires = "wait_event")]
        ready_event: Option<String>,
        /// Remote address of two native-width words: fault thread ID and EXCEPTION_POINTERS.
        #[arg(long, requires = "wait_event")]
        exception_info: Option<usize>,
    },
    /// Searches a capture's memory dump (or a .dmp file) for a value: a float, an integer, bytes, or the registers of
    /// a constant buffer a draw had bound.
    Memfind {
        /// A capture, or a .dmp file.
        target: String,
        #[arg(long, allow_negative_numbers = true)]
        float: Option<f32>,
        /// Relative tolerance for --float.
        #[arg(long, default_value_t = 1e-6)]
        tolerance: f32,
        #[arg(long, allow_negative_numbers = true)]
        int: Option<i64>,
        /// Hex bytes, like 0000803f.
        #[arg(long)]
        bytes: Option<String>,
        /// DRAW STAGE SLOT: each non-zero register of that constant buffer (or --register N alone).
        #[arg(long, num_args = 3, value_names = ["DRAW", "STAGE", "SLOT"])]
        cb: Option<Vec<String>>,
        #[arg(long)]
        register: Option<u32>,
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Compares two memory dumps at the same addresses: words that went from one float to another, or with neither
    /// given, how many words changed in each region.
    Memdiff {
        a: String,
        b: String,
        #[arg(long, allow_negative_numbers = true)]
        from: Option<f32>,
        #[arg(long, allow_negative_numbers = true)]
        to: Option<f32>,
        #[arg(long, default_value_t = 1e-6)]
        tolerance: f32,
        #[arg(long, default_value_t = 40)]
        limit: usize,
    },
    /// Compares two captures draw by draw (matched by shaders, inputs and order, not by numbers that change between
    /// launches): what differs, in how many draws, and the draws only one has.
    Diff {
        a: String,
        b: String,
        /// Every differing draw, not only the summary.
        #[arg(long)]
        draws: bool,
        #[arg(long, default_value_t = 30)]
        limit: usize,
    },
    /// Adds DDS files and programs (shader containers, by their `DXBC` magic, whatever the file's name) to an index
    /// of files by the keys of their bytes, made if there is none: each file given, and every one under each folder
    /// given. Programs an index names are named by the file in `shaders`, `draws` and `draw` when their bytecode
    /// records no debug name.
    Index {
        /// The index to make or add to.
        #[arg(short, long)]
        out: PathBuf,
        inputs: Vec<PathBuf>,
        /// A list of buffer keys to add, one `key<TAB>bytes<TAB>name[<TAB>about]` a line, as a game's reader writes
        /// them for what is inside its archives (fromsoft-formats' `flver_keys` example: FLVER vertex and index bytes,
        /// each with its mesh's material and material definition; unity-formats' `mesh_keys`: a Unity player's Mesh
        /// vertex streams and index buffers). `about`, a JSON object, is what the reader says of the bytes: `draw`
        /// shows it under the binding and `draw --json` and `bindings --json` carry it. `-` reads standard input.
        #[arg(long)]
        keys: Vec<PathBuf>,
        /// A tar stream of DDS files and programs to add (`-`: stdin), as a game's extractor writes what is inside
        /// its archives without putting it on disk (fromsoft-formats' `texture_tar` example: every texture of the
        /// TPF packages under some archive paths). Named by their paths in the stream.
        #[arg(long)]
        tar: Vec<PathBuf>,
        /// A list of programs' reflections to add, one JSON object a line (`key`, `bytes`, `name`,
        /// `constant_buffers`, `bindings`, the last two as `shader --json` has them), as a game's reader writes them
        /// for programs built without their own (unity-formats' `program_keys` example: every D3D11 variant of a
        /// Unity player's Shaders). The commands name such programs, their constants and resources by it.
        #[arg(long)]
        programs: Vec<PathBuf>,
    },
    /// What each resource the frame used was made from, by the indexes given (--index).
    Join {
        capture: String,
        /// Every resource alive at the capture, not only those the frame used.
        #[arg(long)]
        all: bool,
        /// List those not found instead.
        #[arg(long)]
        unnamed: bool,
        /// Only those made from a file whose name holds this (any case): `--name /map/m10`.
        #[arg(long, conflicts_with = "unnamed")]
        name: Option<String>,
        /// List at most this many (the totals count them all).
        #[arg(long, default_value_t = 200)]
        limit: usize,
    },
    /// Any SQL on the capture; rows tab-separated. `.tables` lists the tables, `.schema [TABLE]` their columns.
    Sql { capture: String, query: String },
    /// The hashes occam gives a file's bytes: a Direct3D 11 capture's shader hash (FNV-1a 64 from occam's basis), and
    /// the blob key (XXH3-128) that names contents, uploads and Direct3D 12 shaders.
    Hash { files: Vec<PathBuf> },
    /// Checks a game-values table (occam's `table.txt`) against the executable on disk, before starting the game for
    /// it: that it parses, that it is this executable's, and where each symbol is found (as exe+RVA, and in which
    /// section). Fails when anything would fail in the game.
    Table { exe: PathBuf, table: PathBuf },
    /// A blob store shared by every run of a game: what it holds, moving captures onto it, and dropping the blobs no
    /// capture names.
    Store {
        #[command(subcommand)]
        what: StoreCommand,
    },
    /// Out-of-process, zero-suspend CPU and GPU (VidMm/DxgKrnl ETW) memory ground-truth inspection and reconciliation.
    Mem {
        #[command(subcommand)]
        what: Box<mem::MemCommand>,
    },
    /// Brings what an older occam derived in a capture up to this one, from the capture's own records: D3D12
    /// bindings projected again (an older projection bound some registers to two descriptors), structured views'
    /// element size, and the programs' debug names in `shaders`. Writes the capture.db in place
    Upgrade {
        capture: String,
        /// Say what it would change, and write nothing
        #[arg(long)]
        check: bool,
        /// Upgrade a copy written here (a new .db file, its blobs still in the capture's store), not the capture
        #[arg(short, long, conflicts_with = "check")]
        out: Option<PathBuf>,
    },
    /// Bindless descriptor heap slots referenced by draws/dispatches (`d12_bindless_usage`).
    Bindless(Box<BindlessArgs>),
    /// Inspect or import structured event annotations (`d12_annotations`, e.g. XCL D3D12.X / barrier / placement logs).
    Annotations(Box<AnnotationsArgs>),
}

#[derive(clap::Args)]
struct ReplayArgs {
    capture: String,
    /// The draw's number, `last`, or `presented` (the last draw into the presented backbuffer).
    draw: String,
    /// Read a buffer range immediately before and after this draw (RESOURCE:START..END in bytes).
    /// Rules apply only to this draw. Writes before.bin and after.bin in the output directory.
    #[arg(long)]
    buffer_probe: Option<String>,
    /// Read back any resource (including bindless UAV textures) or buffer byte range after this draw:
    /// `RES` or `RES:START..END`. May be given multiple times.
    #[arg(long)]
    readback: Vec<String>,
    /// Read back any resource or buffer byte range immediately before this draw: `RES` or `RES:START..END`.
    /// May be given multiple times.
    #[arg(long)]
    readback_before: Vec<String>,
    /// Restrict slice/frame replay to events with `seq >= FROM_EVENT` (earlier events are omitted).
    #[arg(long)]
    from_event: Option<i64>,
    /// Restrict planned events to command list `ONLY_LIST` (plus the target draw).
    #[arg(long)]
    only_list: Option<i64>,
    /// Fill pattern for uncaptured non-reserved resources: `zero` (default) or `0xXXXXXXXX` (32-bit word).
    #[arg(long, default_value = "zero")]
    missing_fill: String,
    /// Log every replayed event that reads a resource whose initial contents were missing in the capture.
    #[arg(long)]
    log_missing_reads: bool,
    /// A/B pixel diff against another replay output directory or reference PNG file.
    #[arg(long)]
    compare_to: Option<PathBuf>,
    /// A rule as in overrides.txt (`constant ps b3 c0 1 0 0 1`, `skip vs=<hash>`, ...); may be given many times.
    #[arg(long)]
    rule: Vec<String>,
    /// A file of rules.
    #[arg(long)]
    rules: Option<PathBuf>,
    /// slice (the draw and what it depends on), frame (everything up to it), or draw (it alone).
    #[arg(long, default_value = "slice")]
    mode: String,
    /// Run on WARP, the software rasterizer, instead of the GPU.
    #[arg(long)]
    warp: bool,
    /// Enable the D3D11 or D3D12 debug layer (D3D12: with GPU-based validation, whose patched shaders can round
    /// otherwise than the game's); errors are reported.
    #[arg(long)]
    debug: bool,
    #[arg(short, long, default_value = "replay")]
    out: PathBuf,
    #[arg(long, default_value = "auto")]
    range: String,
    /// Direct3D 12: append each replayed draw's and dispatch's GPU time to this file, a tab-separated row each
    /// (event, draw, call, arguments, program, microseconds). With rules, both replays are timed, the one as
    /// recorded first.
    #[arg(long)]
    times: Option<PathBuf>,
    /// Fail before applying rules / generating diffs if the unmodified baseline replay does not match the
    /// capture's saved RT/depth target pixels (or if no saved target exists for this draw).
    #[arg(long)]
    strict_self_check: bool,
    /// Two-pass replay: first run a DXIL-instrumented runtime trace to discover every `ResourceDescriptorHeap` slot
    /// dynamically read/written by the planned draws/dispatches, materialize those resources (even if uncaptured),
    /// and then execute the replay (e.g. with `--rule "map all-unmapped"`).
    #[arg(long)]
    trace_bindless: bool,
    /// Run a live GPU/WARP DXIL `rawBufferLoad` 4 KiB-page address trace prepass to discover the exact byte ranges
    /// shaders read from UMA/root/bindless raw buffers (e.g. `#24`, `#9`, `#25`, `#26`), pull their captured
    /// first-use/upload tiles into sparse buffers, and flag any uncaptured/unmapped ranges (incl. `--log-missing-reads`).
    #[arg(long)]
    trace_raw_loads: bool,
    /// Force specific bindless heap resources or slots into the replay plan even if uncaptured:
    /// `res:ID,ID,...` or `slots:S,A..B,...` (may be repeated).
    #[arg(long)]
    include_bindless: Vec<String>,
}

#[derive(clap::Args)]
struct BindlessArgs {
    capture: String,
    /// Run a live GPU/WARP DXIL-instrumented runtime trace for draw `<DRAW>` (`N`, `last`, or `presented`) to
    /// discover every `ResourceDescriptorHeap` slot dynamically read/written via `createHandleFromHeap`.
    #[arg(long)]
    trace: Option<String>,
    /// Replay plan mode for `--trace`: `slice` (default), `frame`, or `draw`.
    #[arg(long, default_value = "slice")]
    mode: String,
    /// Restrict `--trace` events to `seq >= FROM_EVENT`.
    #[arg(long)]
    from_event: Option<i64>,
    /// Restrict `--trace` events to command list `ONLY_LIST` (plus the target draw).
    #[arg(long)]
    only_list: Option<i64>,
    /// Run `--trace` on WARP instead of the GPU.
    #[arg(long)]
    warp: bool,
    /// Enable the D3D12 debug layer during `--trace`.
    #[arg(long)]
    debug: bool,
    /// Replay rule to apply during `--trace` (e.g. `seed <res> from <file|res> before <seq>`, `map all-unmapped`,
    /// `clear`, `copy`, `root`, `descriptor`); repeatable.
    #[arg(long)]
    rule: Vec<String>,
    /// File of replay rules to apply during `--trace` (one per line).
    #[arg(long)]
    rules: Option<PathBuf>,
    /// Force-include extra bindless resources during `--trace` (`res:ID,...` or `slots:A..B`); repeatable.
    #[arg(long)]
    include_bindless: Vec<String>,
    /// Also trace 4 KiB page ranges read via `dx.op.rawBufferLoad` from `ResourceDescriptorHeap[0..32]` and root
    /// `u0..u7`/`t0..t7`, classifying each range as `captured-nonzero`, `captured-zero`, `captured-upload`,
    /// `uncaptured`, `uncaptured-range-snapshot`, or `unmapped`.
    #[arg(long)]
    raw_loads: bool,
    /// Persist `--trace` results into the capture's `d12_bindless_usage` table so subsequent `replay` calls
    /// automatically materialize the discovered bindless resources.
    #[arg(long)]
    write_db: bool,
    /// Filter to a specific draw number.
    #[arg(long)]
    draw: Option<i64>,
    /// Filter to a specific resource id.
    #[arg(long)]
    resource: Option<i64>,
    /// Filter to a specific access kind (`read` or `write`).
    #[arg(long)]
    access: Option<String>,
    /// Output as JSON lines.
    #[arg(long)]
    json: bool,
}

#[derive(clap::Args)]
struct AnnotationsArgs {
    capture: String,
    /// Filter to a specific event sequence number.
    #[arg(long)]
    seq: Option<i64>,
    /// Filter to annotations whose category contains this substring.
    #[arg(long)]
    category: Option<String>,
    /// Import a JSONL annotation sidecar file into this capture's `d12_annotations` table.
    #[arg(long)]
    import: Option<PathBuf>,
    /// Output as JSON lines.
    #[arg(long)]
    json: bool,
}

#[derive(Subcommand)]
enum StoreCommand {
    /// The store's blobs, packs and the captures listed as using it.
    Info { store: PathBuf },
    /// Moves the captures under a folder (a run, a run's occam-log, or a folder of runs) onto the store: copies the
    /// blobs from the stores they use, checks every one arrived, points the captures at the store and lists them
    /// there, then deletes the stores they used that lie inside the folder.
    Merge {
        folder: PathBuf,
        #[arg(long)]
        into: PathBuf,
    },
    /// Drops the blobs no capture listed as using the store names, and forgets the listed captures since deleted.
    /// Refused while a game or another occam d3d uses the store.
    Collect {
        store: PathBuf,
        /// Say what would be dropped, and change nothing.
        #[arg(long)]
        count: bool,
    },
}

fn range(s: &str) -> Result<Range, String> {
    Range::parse(s).ok_or_else(|| format!("--range {s}: auto, clamp, tonemap or LO:HI"))
}

/// `N` or `A..B` (both included).
fn parse_draws(s: &str) -> Result<(i64, i64), String> {
    let n = |v: &str| v.trim().parse::<i64>().map_err(|e| format!("{v:?}: {e}"));
    match s.split_once("..") {
        Some((a, b)) => Ok((n(a)?, n(b.trim_start_matches('='))?)),
        None => n(s).map(|v| (v, v)),
    }
}

fn parse_byte_range(s: &str) -> Result<(i64, i64), String> {
    let n = |v: &str| -> Result<i64, String> {
        let v = v.trim();
        if let Some(hex) = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
            i64::from_str_radix(hex, 16).map_err(|e| format!("{v:?}: {e}"))
        } else {
            v.parse::<i64>().map_err(|e| format!("{v:?}: {e}"))
        }
    };
    if let Some((a, b)) = s.split_once("..=") {
        Ok((n(a)?, n(b)?.saturating_add(1)))
    } else if let Some((a, b)) = s.split_once("..") {
        Ok((n(a)?, n(b)?))
    } else if let Some((a, b)) = s.split_once('+') {
        let start = n(a)?;
        Ok((start, start.saturating_add(n(b)?)))
    } else if let Some((a, b)) = s.split_once('-') {
        Ok((n(a)?, n(b)?))
    } else {
        Err(format!(
            "{s:?}: expected byte range A..B, A-B, or A+LEN (decimal or 0x hex)"
        ))
    }
}

fn sql(c: &open::Capture, query: &str) -> Result<(), String> {
    // The sqlite shell's two commands for finding one's way.
    let words: Vec<&str> = query.split_whitespace().collect();
    let dot;
    let query = match words.as_slice() {
        [".tables"] => {
            "SELECT name FROM sqlite_master WHERE type IN ('table', 'view') ORDER BY name"
        }
        [".schema"] => {
            "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY type DESC, name"
        }
        [".schema", table] => {
            dot = format!(
                "SELECT sql FROM sqlite_master WHERE tbl_name = '{}' AND sql IS NOT NULL ORDER BY type DESC, name",
                table.replace('\'', "''")
            );
            &dot
        }
        [w, ..] if w.starts_with('.') => {
            return Err(format!(
                "{w}: only .tables and .schema [TABLE] of the sqlite shell's commands are known"
            ));
        }
        _ => query,
    };
    let mut q = c.db.prepare(query).map_err(|e| e.to_string())?;
    let n = q.column_count();
    out!("{}", q.column_names().collect::<Vec<_>>().join("\t"));
    let mut rows = q.query([]).map_err(|e| e.to_string())?;
    while let Some(r) = rows.next().map_err(|e| e.to_string())? {
        let cells: Vec<String> = (0..n)
            .map(|i| match r.get_ref(i) {
                Ok(rusqlite::types::ValueRef::Null) => "NULL".into(),
                Ok(rusqlite::types::ValueRef::Integer(v)) => v.to_string(),
                Ok(rusqlite::types::ValueRef::Real(v)) => v.to_string(),
                Ok(rusqlite::types::ValueRef::Text(t)) => String::from_utf8_lossy(t).into_owned(),
                Ok(rusqlite::types::ValueRef::Blob(b)) => {
                    let hex: String = b.iter().take(64).map(|x| format!("{x:02x}")).collect();
                    if b.len() > 64 {
                        format!("{hex}... ({} bytes)", b.len())
                    } else {
                        hex
                    }
                }
                Err(e) => e.to_string(),
            })
            .collect();
        out!("{}", cells.join("\t"));
    }
    Ok(())
}

/// Whether `command` replays in this process, on the Direct3D [`runtime::load`] loads: every command but `conform`,
/// whose replays are processes of their own.
fn replays_here(command: &Command) -> bool {
    !matches!(command, Command::Conform { .. } | Command::Mem { .. })
}

fn run(cli: Cli) -> Result<(), String> {
    if replays_here(&cli.command) {
        runtime::load(cli.layer.as_deref())?;
    }
    export::QUIET.store(cli.quiet, std::sync::atomic::Ordering::Relaxed);
    let blobs = cli.blobs.as_deref();
    let indexes = join::paths(&cli.index);
    let open = |name: &str| open::open(name, blobs)?.named(&indexes);
    match cli.command {
        Command::Captures { dir } => info::captures(&dir.unwrap_or_else(open::occam_dir), blobs),
        Command::Info { capture } => info::info(&open(&capture)?),
        Command::Draws {
            capture,
            vs,
            ps,
            cs,
            shader,
            pass,
            uses,
            target,
            content,
            call,
            name,
            binds,
        } => draws::draws(
            &open(&capture)?,
            &draws::Filter {
                vs,
                ps,
                cs,
                shader,
                pass,
                uses,
                target,
                content,
                call,
                name,
                binds,
            },
        ),
        Command::Bindings {
            capture,
            draws,
            resource,
            kind,
            stage,
            name,
            file,
            read,
            unread,
            json,
        } => bindings::bindings(
            &open(&capture)?,
            &bindings::Filter {
                draws,
                resource,
                kind,
                stage,
                name,
                file,
                read: (read || unread).then_some(read),
            },
            json,
        ),
        Command::Descriptors {
            capture,
            draws,
            resource,
            kind,
            stage,
            flag,
            flagged,
            read,
            json,
        } => descriptors::descriptors(
            &open(&capture)?,
            &descriptors::Filter {
                draws,
                resource,
                kind,
                stage,
                flag,
                flagged,
                read,
            },
            json,
        ),
        Command::Sidecar {
            capture,
            flagged,
            json,
        } => sidecar::sidecar(&open(&capture)?, flagged, json),
        Command::Constants {
            captures,
            name,
            draws,
            stage,
            distinct,
            extend,
            with,
        } => constants::constants(
            &captures,
            open,
            &constants::Filter::new(&name, draws, stage, distinct, extend, with),
        ),
        Command::Draw {
            capture,
            n,
            all,
            json,
            section,
            name,
        } => draw::draw(&open(&capture)?, &n, all, json, &section, name.as_deref()),
        Command::Cb {
            capture,
            draw,
            stage,
            slot,
            space,
            raw,
            json,
            reg,
            name,
            extend,
            layout,
        } => draw::cb(
            &open(&capture)?,
            draw,
            &stage,
            slot,
            space,
            raw,
            json,
            &draw::Only {
                registers: reg,
                name,
                extend,
                layout,
            },
        ),
        Command::Vertices {
            capture,
            draw,
            from,
            limit,
            unique,
            instance,
            frame_start,
            warp,
            json,
        } => vertices::vertices(
            &open(&capture)?,
            &draw,
            &vertices::Options {
                from,
                limit,
                unique,
                instance,
                frame_start,
                warp,
                json,
            },
        ),
        Command::Find {
            capture,
            value,
            tolerance,
            int,
            stage,
            name,
        } => draws::find(
            &open(&capture)?,
            value,
            tolerance,
            int,
            stage.as_deref(),
            name.as_deref(),
        ),
        Command::Passes { capture } => draws::passes(&open(&capture)?),
        Command::Resources {
            capture,
            used,
            written,
            kind,
            format,
            width,
            height,
            hash,
            counts,
        } => resources::resources(
            &open(&capture)?,
            &resources::Filter {
                used,
                written,
                kind,
                format,
                hash,
                width,
                height,
                counts,
            },
        ),
        Command::Resource { capture, id } => resources::resource(&open(&capture)?, id),
        Command::Events {
            capture,
            kind,
            resource,
            from,
            limit,
        } => resources::events(
            &open(&capture)?,
            &resources::EventFilter {
                kind,
                resource,
                from,
                limit,
            },
        ),
        Command::Stack { capture, id } => resources::stack(&open(&capture)?, id),
        Command::Shaders {
            capture,
            stage,
            name,
            bindings,
        } => shaders::shaders(
            &open(&capture)?,
            stage.as_deref(),
            name.as_deref(),
            bindings,
        ),
        Command::Shader {
            capture,
            hash,
            trace: Some(lanes),
            json,
            ..
        } => trace::program(&open(&capture)?, &hash, &lanes, json),
        Command::Trace {
            capture,
            draw,
            lanes,
            json,
        } => trace::draw(&open(&capture)?, &draw, &lanes, json),
        Command::Shader {
            capture,
            hash,
            disassemble,
            wgsl,
            json,
            evidence,
            trace: None,
        } => shaders::shader(
            &open(&capture)?,
            &hash,
            disassemble,
            wgsl,
            json,
            evidence.as_deref(),
        ),
        Command::ShaderFile {
            file,
            disassemble,
            wgsl,
            evidence,
        } => shaders::file(&file, disassemble, wgsl, evidence.as_deref()),
        Command::Export {
            capture,
            id,
            out,
            sub,
            mip,
            slice,
            z,
            upload,
            at,
            warp,
            bytes,
            picture,
        } => export::export(
            &open(&capture)?,
            id,
            &out,
            &export::Which {
                sub,
                mip,
                slice,
                z,
                upload,
                at,
                warp,
                bytes,
            },
            &picture.picture()?,
        ),
        Command::Target {
            capture,
            draw,
            name,
            out,
            picture,
        } => {
            let c = open(&capture)?;
            let mut name = name;
            let draw = match draw.as_str() {
                "presented" => {
                    let id: i64 = c
                        .meta("presented")
                        .and_then(|v| v.parse().ok())
                        .ok_or("the capture does not record which buffer it presented (occam before 2026-11-04 did not); `last` gives the frame's last readback of a target")?;
                    let (draw, target): (i64, String) = c
                        .row(
                            "SELECT t.draw, t.target FROM targets t JOIN bindings b ON b.draw = t.draw \
                             AND b.kind = 'rtv' AND 'rt' || b.slot = t.target \
                             WHERE b.resource = ?1 AND t.blob IS NOT NULL ORDER BY t.event DESC LIMIT 1",
                            [id],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .ok_or_else(|| format!("the presented buffer #{id} was not read back"))?;
                    name = target;
                    draw
                }
                "last" => c
                    .row(
                        "SELECT draw FROM targets WHERE target = ?1 AND blob IS NOT NULL ORDER BY event DESC LIMIT 1",
                        [&name],
                        |r| r.get(0),
                    )
                    .ok_or_else(|| format!("no {name} was read back"))?,
                n => n.parse().map_err(|_| format!("{n}: not a draw number or `last`"))?,
            };
            export::target(&c, draw, &name, &out, &picture.picture()?)
        }
        Command::Pixel {
            capture,
            target,
            x,
            y,
            sub,
            changed,
            draws: false,
            ..
        } => pixels::pixel(&open(&capture)?, &target, x, y, sub, changed),
        Command::Pixel {
            capture,
            target,
            x,
            y,
            sub,
            warp,
            ..
        } => pixels::within(&open(&capture)?, &target, x, y, sub, warp),
        Command::Changes {
            capture,
            target,
            sub,
            rect,
        } => {
            let rect = rect
                .map(|r| {
                    let n: Vec<u32> = r.split(',').filter_map(|v| v.trim().parse().ok()).collect();
                    <[u32; 4]>::try_from(n).map_err(|_| format!("--rect {r}: not X0,Y0,X1,Y1"))
                })
                .transpose()?;
            pixels::changes(&open(&capture)?, &target, sub, rect)
        }
        Command::Blob { capture, key, out } => export::blob(&open(&capture)?, &key, &out),
        Command::Replay(a) => {
            let ReplayArgs {
                capture,
                draw,
                buffer_probe,
                readback,
                readback_before,
                from_event,
                only_list,
                missing_fill,
                log_missing_reads,
                compare_to,
                rule,
                rules,
                mode,
                warp,
                debug,
                out,
                range: r,
                times,
                strict_self_check,
                trace_bindless,
                trace_raw_loads,
                include_bindless,
            } = *a;
            if let Some(t) = times {
                replay::time_to(t);
            }
            let c = open(&capture)?;
            let n = replay::draw_number(&c, &draw)?;
            let mode = replay::Mode::parse(&mode)
                .ok_or_else(|| format!("--mode {mode}: slice, frame or draw"))?;
            let missing_fill = replay::parse_missing_fill(&missing_fill)?;
            replay::replay(
                &c,
                n,
                &replay::Options {
                    mode,
                    buffer_probe,
                    readback,
                    readback_before,
                    from_event,
                    only_list,
                    missing_fill,
                    log_missing_reads,
                    compare_to,
                    rules: rule,
                    rules_file: rules,
                    warp,
                    validation: if debug {
                        replay::Validation::Gpu
                    } else {
                        replay::Validation::Off
                    },
                    out,
                    range: range(&r)?,
                    strict_self_check,
                    trace_bindless,
                    trace_raw_loads,
                    include_bindless,
                },
            )
        }
        Command::Verify {
            capture,
            warp,
            debug,
            limit,
            draw,
            mode,
            out,
            report,
            times,
        } => {
            if let Some(t) = times {
                replay::time_to(t);
            }
            let c = open(&capture)?;
            let scope = match draw {
                Some(d) => {
                    let n = replay::draw_number(&c, &d)?;
                    let m = replay::Mode::parse(&mode)
                        .ok_or_else(|| format!("--mode {mode}: slice, frame or draw"))?;
                    Some((n, m))
                }
                None => None,
            };
            replay::verify(
                &c,
                warp,
                debug,
                limit,
                scope,
                out.as_deref(),
                report.as_deref(),
            )
        }
        Command::Conform {
            capture,
            out,
            limit,
            warp,
        } => {
            let layer = cli
                .layer
                .as_deref()
                .ok_or("conform needs --layer DIR, the folder of the translation layer's DLLs")?;
            conform::conform(&open(&capture)?, layer, &out, limit, warp, blobs)
        }
        Command::Dump {
            pid,
            out,
            signal,
            wait_event,
            ready_event,
            exception_info,
        } => memory::dump(
            pid,
            &out,
            signal.as_deref(),
            wait_event.as_deref(),
            ready_event.as_deref(),
            exception_info,
        ),
        Command::Memfind {
            target,
            float,
            tolerance,
            int,
            bytes,
            cb,
            register,
            limit,
        } => {
            let needle = match (float, int, bytes, cb) {
                (Some(f), None, None, None) => memory::Needle::Float(f, tolerance),
                (None, Some(i), None, None) => memory::Needle::Int(i),
                (None, None, Some(hex), None) => {
                    let hex: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
                    let bytes = (0..hex.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(hex.get(i..i + 2).unwrap_or("x"), 16))
                        .collect::<Result<Vec<u8>, _>>()
                        .map_err(|_| format!("--bytes {hex}: not hex bytes"))?;
                    memory::Needle::Bytes(bytes)
                }
                (None, None, None, Some(cb)) => memory::Needle::Cb(
                    cb[0]
                        .parse()
                        .map_err(|_| format!("{}: not a draw number", cb[0]))?,
                    cb[1].clone(),
                    cb[2]
                        .parse()
                        .map_err(|_| format!("{}: not a slot", cb[2]))?,
                    register,
                ),
                _ => return Err("give one of --float, --int, --bytes or --cb".into()),
            };
            let (dump, capture) = memory::open(&target, blobs)?;
            memory::memfind(&dump, capture.as_ref(), &needle, limit)
        }
        Command::Memdiff {
            a,
            b,
            from,
            to,
            tolerance,
            limit,
        } => {
            let (a, _) = memory::open(&a, blobs)?;
            let (b, _) = memory::open(&b, blobs)?;
            memory::memdiff(&a, &b, from, to, tolerance, limit)
        }
        Command::Diff { a, b, draws, limit } => diff::diff(&open(&a)?, &open(&b)?, draws, limit),
        Command::Index {
            out,
            inputs,
            keys,
            tar,
            programs,
        } => join::index(&out, &inputs, &keys, &tar, &programs),
        Command::Join {
            capture,
            all,
            unnamed,
            name,
            limit,
        } => join::join(&open(&capture)?, all, unnamed, name.as_deref(), limit),
        Command::Sql { capture, query } => sql(&open(&capture)?, &query),
        Command::Hash { files } => {
            for f in files {
                let bytes = std::fs::read(&f).map_err(|e| format!("{}: {e}", f.display()))?;
                out!(
                    "{}  {}  {:>9}  {}",
                    occam_d3d_capture::hash::shader_name(occam_d3d_capture::hash::shader(&bytes)),
                    occam_d3d_capture::hash::key(&bytes),
                    bytes.len(),
                    f.display()
                );
            }
            Ok(())
        }
        Command::Table { exe, table } => table::table(&exe, &table),
        Command::Store { what } => match what {
            StoreCommand::Info { store } => store::info(&store),
            StoreCommand::Merge { folder, into } => store::merge(&folder, &into),
            StoreCommand::Collect { store, count } => store::collect(&store, count),
        },
        Command::Mem { what } => mem::run(*what),
        Command::Upgrade {
            capture,
            check,
            out: None,
        } => upgrade::upgrade(&open(&capture)?, check),
        Command::Upgrade {
            capture,
            out: Some(out),
            ..
        } => {
            upgrade::copy(&open(&capture)?, &out)?;
            upgrade::upgrade(&open(&out.to_string_lossy())?, false)
        }
        Command::Bindless(a) => {
            let BindlessArgs {
                capture,
                trace,
                mode,
                from_event,
                only_list,
                warp,
                debug,
                rule,
                rules,
                include_bindless,
                raw_loads,
                write_db,
                draw,
                resource,
                access,
                json,
            } = *a;
            let c = open(&capture)?;
            if let Some(target_draw) = trace {
                let mode = replay::Mode::parse(&mode)
                    .ok_or_else(|| format!("--mode {mode}: expected slice, frame or draw"))?;
                let draw_n = replay::draw_number(&c, &target_draw)?;
                let target_seq: i64 = c
                    .row("SELECT event FROM draws WHERE n = ?1", [draw_n], |r| {
                        r.get(0)
                    })
                    .ok_or_else(|| format!("no draw {draw_n}"))?;
                let parsed_rules = replay::parse_rules(&c, &rule, rules.as_deref())?;
                let mut plan = replay::plan_scoped(&c, target_seq, mode, from_event, only_list);
                if !include_bindless.is_empty() {
                    plan.resources
                        .extend(replay::resolve_include_bindless(&c, &include_bindless)?);
                }
                for r in &parsed_rules {
                    for res in r.referenced_resources() {
                        plan.resources.insert(res);
                    }
                }
                let validation = if debug {
                    replay::Validation::Gpu
                } else {
                    replay::Validation::Off
                };
                let replay::TraceOutput {
                    bindless: rows,
                    raw_loads: traced_raw,
                    warnings,
                } = replay::trace_bindless_with_raw_loads(
                    &c,
                    &plan,
                    &parsed_rules,
                    warp,
                    validation,
                    raw_loads,
                )?;
                for w in &warnings {
                    eprintln!("warning: {w}");
                }
                if write_db {
                    occam_d3d_capture::d3d12::append_bindless_usage(&c.path, &rows)
                        .map_err(|e| format!("append_bindless_usage: {e}"))?;
                    eprintln!(
                        "wrote {} bindless usage row(s) into {}",
                        rows.len(),
                        c.path.display()
                    );
                }
                for u in rows {
                    if let Some(fd) = draw
                        && u.draw as i64 != fd
                    {
                        continue;
                    }
                    if let Some(fr) = resource
                        && u.resource as i64 != fr
                    {
                        continue;
                    }
                    if let Some(fa) = &access
                        && u.access != fa
                    {
                        continue;
                    }
                    if json {
                        out!(
                            "{}",
                            serde_json::json!({
                                "draw": u.draw,
                                "event": u.event,
                                "heap": u.heap,
                                "slot": u.slot,
                                "kind": u.kind,
                                "resource": u.resource,
                                "access": u.access,
                                "source": u.source
                            })
                        );
                    } else {
                        out!(
                            "draw {}\tevent {}\theap #{}[{}]\t{}\t#{}\t{}\t{}",
                            u.draw,
                            u.event,
                            u.heap,
                            u.slot,
                            u.kind,
                            u.resource,
                            u.access,
                            u.source
                        );
                    }
                }
                for r in traced_raw {
                    if let Some(fd) = draw
                        && r.draw as i64 != fd
                    {
                        continue;
                    }
                    if let Some(fr) = resource
                        && r.resource as i64 != fr
                    {
                        continue;
                    }
                    if json {
                        out!(
                            "{}",
                            serde_json::json!({
                                "kind": "raw_load",
                                "draw": r.draw,
                                "event": r.event,
                                "source": r.source,
                                "resource": r.resource,
                                "start": r.start,
                                "end": r.end,
                                "tile_start": r.tile_start,
                                "tile_end": r.tile_end,
                                "status": r.status
                            })
                        );
                    } else {
                        out!(
                            "raw-load\tdraw {}\tevent {}\t{}\t#{}\t{:#x}..{:#x}\ttiles {}..{}\t{}",
                            r.draw,
                            r.event,
                            r.source,
                            r.resource,
                            r.start,
                            r.end,
                            r.tile_start,
                            r.tile_end,
                            r.status
                        );
                    }
                }
                return Ok(());
            }
            if !c.has_table("d12_bindless_usage") {
                return Err(
                    "capture has no d12_bindless_usage table (run with `--trace <draw> --write-db` to discover \
                     runtime bindless slots on this capture)"
                        .into(),
                );
            }
            type BindlessRow = (i64, i64, i64, i64, String, i64, String, String);
            let rows: Vec<BindlessRow> = c.rows(
                "SELECT draw, event, heap, slot, kind, resource, access, source FROM d12_bindless_usage \
                 WHERE (?1 IS NULL OR draw = ?1) AND (?2 IS NULL OR resource = ?2) \
                   AND (?3 IS NULL OR access = ?3) \
                 ORDER BY draw, heap, slot",
                (draw, resource, access.as_deref()),
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                },
            );
            for (d, ev, heap, slot, kind, res, access, src) in rows {
                if json {
                    out!(
                        "{}",
                        serde_json::json!({
                            "draw": d,
                            "event": ev,
                            "heap": heap,
                            "slot": slot,
                            "kind": kind,
                            "resource": res,
                            "access": access,
                            "source": src
                        })
                    );
                } else {
                    out!(
                        "draw {d}\tevent {ev}\theap #{heap}[{slot}]\t{kind}\t#{res}\t{access}\t{src}"
                    );
                }
            }
            Ok(())
        }
        Command::Annotations(a) => {
            let AnnotationsArgs {
                capture,
                seq,
                category,
                import,
                json,
            } = *a;
            let c = open(&capture)?;
            if let Some(path) = import {
                let text = std::fs::read_to_string(&path)
                    .map_err(|e| format!("{}: {e}", path.display()))?;
                let rows = occam_d3d_capture::d3d12::parse_annotations_jsonl(&text);
                let count = rows.len();
                occam_d3d_capture::d3d12::append_annotations(&c.path, &rows)
                    .map_err(|e| format!("append_annotations: {e}"))?;
                out!("imported {count} annotation(s) into {}", c.path.display());
                return Ok(());
            }
            if !c.has_table("d12_annotations") {
                return Err("capture has no d12_annotations table".into());
            }
            type AnnotationRow = (i64, Option<i64>, Option<i64>, Option<i64>, String, String);
            let rows: Vec<AnnotationRow> = c.rows(
                "SELECT id, seq, list, submission, category, payload_json FROM d12_annotations \
                 WHERE (?1 IS NULL OR seq = ?1) \
                 ORDER BY coalesce(seq, 0), id",
                [seq],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            );
            for (id, ev, list, sub, cat, payload) in rows {
                if let Some(filter) = &category
                    && !cat
                        .to_ascii_lowercase()
                        .contains(&filter.to_ascii_lowercase())
                {
                    continue;
                }
                if json {
                    let payload_val: serde_json::Value = serde_json::from_str(&payload)
                        .unwrap_or(serde_json::Value::String(payload));
                    out!(
                        "{}",
                        serde_json::json!({
                            "id": id,
                            "seq": ev,
                            "list": list,
                            "submission": sub,
                            "category": cat,
                            "payload": payload_val
                        })
                    );
                } else {
                    out!(
                        "{id}\tseq={}\tlist={}\tsub={}\t{cat}\t{payload}",
                        ev.map_or("-".into(), |v| v.to_string()),
                        list.map_or("-".into(), |v| v.to_string()),
                        sub.map_or("-".into(), |v| v.to_string()),
                    );
                }
            }
            Ok(())
        }
    }
}

/// Entry point called by `occam d3d <args...>` (expects argv[0] = `"occam d3d"` followed by subcommand args).
pub fn run_from_os_args<I, T>(args: I) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    match Cli::try_parse_from(args) {
        Ok(cli) => match run(cli) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("occam d3d: {e}");
                ExitCode::FAILURE
            }
        },
        Err(e) => {
            let _ = e.print();
            if e.use_stderr() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Cli, Command, replays_here};
    use clap::{CommandFactory, Parser};

    #[test]
    fn the_arguments_are_well_formed() {
        std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(|| Cli::command().debug_assert())
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn conform_takes_the_layer_every_replay_does() {
        std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(|| {
                let cli = Cli::try_parse_from(["occam d3d", "conform", "last", "--layer", "dxvk"])
                    .unwrap();
                assert!(matches!(cli.command, Command::Conform { .. }));
                assert_eq!(cli.layer.as_deref(), Some(std::path::Path::new("dxvk")));
                // conform's replays load the layer, each in a process of its own; conform itself does not.
                assert!(!replays_here(&cli.command));
                let cli = Cli::try_parse_from(["occam d3d", "--layer", "dxvk", "verify", "last"])
                    .unwrap();
                assert_eq!(cli.layer.as_deref(), Some(std::path::Path::new("dxvk")));
                assert!(replays_here(&cli.command));
            })
            .unwrap()
            .join()
            .unwrap();
    }
}
