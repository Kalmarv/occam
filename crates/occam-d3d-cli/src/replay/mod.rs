//! Replaying a captured frame offline, with or without rules changing it. What runs is planned here from the capture
//! alone (API-neutral); a backend for the capture's API makes the resources and runs the events
//! ([`d3d11`] for Direct3D 11).
//!
//! A draw is replayed with what it depends on: walking back from it, every earlier event that wrote something it (or
//! an event already taken) reads or writes is taken too, so the resources it sees hold what they held in the game.
//! Resources start with their contents as the frame began.

mod d3d11;
mod d3d12;

pub use d3d12::time_to;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use occam_d3d_capture::environment::Environment;
use occam_d3d_capture::format;
use occam_d3d_capture::rules::{self, Rule};
use occam_d3d_capture::texels::{self, Range};

use crate::describe::{Shape, mib, shape};
use crate::export::png;
use crate::open::Capture;
use crate::out;

/// What a backend for one graphics API does.
pub trait Backend {
    /// Called before resource creation with the replay plan so backends can scope caches and shared heaps.
    fn prepare(&mut self, _c: &Capture, _plan: &Plan) {}
    /// Enables runtime GPU/WARP bindless `ResourceDescriptorHeap` slot tracing (D3D12 SM 6.6+), and when
    /// `raw_loads` is true also traces 4 KiB page ranges read via `dx.op.rawBufferLoad`.
    fn enable_bindless_trace(&mut self, _raw_loads: bool) {}
    /// Takes collected runtime bindless hits: `(draw, event, heap, slot, is_write)`.
    fn take_bindless_trace(&mut self) -> Vec<(i64, i64, i64, u32, bool)> {
        Vec::new()
    }
    /// Takes collected runtime `rawBufferLoad` 4 KiB-page hits: `(draw, event, heap, source, byte_start, byte_end)`.
    fn take_raw_load_trace(
        &mut self,
    ) -> Vec<(i64, i64, i64, crate::dxil::RawLoadSource, u64, u64)> {
        Vec::new()
    }
    /// Makes resource `id` as the capture describes it, holding `contents` (the canonical layout) if given.
    fn create(&mut self, c: &Capture, id: i64, contents: Option<&[u8]>) -> Result<(), String>;
    /// Makes resource `id` from blob `key` in `c.blobs` (or empty if `None`), allowing streaming without
    /// materializing multi-gigabyte blobs in RAM.
    fn create_blob(&mut self, c: &Capture, id: i64, key: Option<&str>) -> Result<(), String> {
        let contents = key.map(|k| c.blob(k)).transpose()?;
        self.create(c, id, contents.as_deref())
    }
    /// Runs event `seq` as the capture recorded it, draws and dispatches with `rules` applied.
    fn run(&mut self, c: &Capture, seq: i64, rules: &[Rule]) -> Result<(), String>;
    /// Resource `id`'s contents now, in the canonical layout.
    fn read(&mut self, id: i64) -> Result<Vec<u8>, String>;
    /// Replaces resource `id`'s contents with `contents` (the canonical layout).
    fn write(&mut self, c: &Capture, id: i64, contents: &[u8]) -> Result<(), String>;
    /// Bytes `offset..offset + len` of buffer `id` now.
    fn read_bytes(&mut self, id: i64, offset: u64, len: u64) -> Result<Vec<u8>, String> {
        let whole = self.read(id)?;
        let at = |n: u64| usize::try_from(n).unwrap_or(usize::MAX);
        whole
            .get(at(offset)..at(offset.saturating_add(len)))
            .map(<[u8]>::to_vec)
            .ok_or_else(|| {
                format!(
                    "#{id}: bytes {offset}..{} run past its {} bytes",
                    offset + len,
                    whole.len()
                )
            })
    }
    /// Replaces bytes `offset..` of buffer `id` with `bytes`.
    fn write_bytes(
        &mut self,
        c: &Capture,
        id: i64,
        offset: u64,
        bytes: &[u8],
    ) -> Result<(), String> {
        let mut whole = self.read(id)?;
        let len = whole.len();
        whole
            .get_mut(offset as usize..offset as usize + bytes.len())
            .ok_or_else(|| {
                format!(
                    "#{id}: {} bytes at {offset} run past its {len} bytes",
                    bytes.len()
                )
            })?
            .copy_from_slice(bytes);
        self.write(c, id, &whole)
    }
    /// What it could not do as recorded, once each.
    fn warnings(&self) -> Vec<String>;
    /// The adapter, driver and runtime it replays on.
    fn environment(&self) -> occam_d3d_capture::environment::Environment;
    /// The errors the API's validation reported so far (none without it).
    fn validation(&self) -> Vec<String> {
        Vec::new()
    }
    /// What it did otherwise than recorded that nothing the GPU ran can depend on (results only the CPU reads), so
    /// no compared output does; said, but the capture is not incomplete for it.
    fn notes(&self) -> Vec<String> {
        Vec::new()
    }
    /// Brings what the API holds outside events up to just before event `seq` (a Direct3D 12 queue's changes to
    /// tile mappings, first-use contents waiting for their submission), where no event the plan ran has.
    fn reach(&mut self, _c: &Capture, _seq: i64) -> Result<(), String> {
        Ok(())
    }
}

/// The checks of the API a replay runs under.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Validation {
    Off,
    /// The debug layer: each call checked as it is made.
    Layer,
    /// The debug layer and, in Direct3D 12, GPU-based validation: descriptors, textures' layouts and bounds checked as
    /// the shaders use them, by shaders it patches; buffers' states are not checked. Patched shaders round some results
    /// otherwise than the game's (in Elden Ring, an SSAO pixel shader with no UAVs left 7 of 921600 texels one step
    /// off), so what a replay under it writes is not the game's to the bit.
    Gpu,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    /// The draw and the earlier events it depends on.
    Slice,
    /// Every event up to the draw.
    Frame,
    /// The draw alone, on contents as the frame began.
    Draw,
}

impl Mode {
    pub fn parse(s: &str) -> Option<Mode> {
        match s {
            "slice" => Some(Mode::Slice),
            "frame" => Some(Mode::Frame),
            "draw" => Some(Mode::Draw),
            _ => None,
        }
    }
}

/// Whether replay binds a draw's constant buffers from the bytes the capture took at the draw (Direct3D 11), rather
/// than through its own copies of the buffers (Direct3D 12, whose views name buffers by address). Then a buffer a
/// draw reads only as constants is not among what it needs.
fn captured_constants(c: &Capture) -> bool {
    c.meta("api").as_deref() == Some("d3d11")
}

/// The resources an event reads and writes. Where replay binds captured constants, a draw's constant buffers are not
/// among its reads.
fn touches(c: &Capture) -> BTreeMap<i64, (BTreeSet<i64>, BTreeSet<i64>)> {
    let mut out: BTreeMap<i64, (BTreeSet<i64>, BTreeSet<i64>)> = BTreeMap::new();
    for seq in c.rows("SELECT seq FROM events", [], |r| r.get::<_, i64>(0)) {
        out.insert(seq, Default::default());
    }
    for (event, resource, access) in c.rows(
        "SELECT event, resource, access FROM event_resources",
        [],
        |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
            ))
        },
    ) {
        let e = out.entry(event).or_default();
        if access == "write" {
            e.1.insert(resource);
        } else {
            e.0.insert(resource);
        }
    }
    // A write to memory resources share writes each of them. The frame's queries are resources of their own.
    if c.meta("api").as_deref() == Some("d3d12") {
        for (event, reads, writes) in d3d12::query_touches(c) {
            let e = out.entry(event).or_default();
            e.0.extend(reads);
            e.1.extend(writes);
        }
        // An acceleration structure names those it is built of by address (a top-level one its instances' bottom
        // levels), which the plan cannot see: what uses one uses them all.
        let structures = d3d12::acceleration_structures(c);
        if !structures.is_empty() {
            for (read, written) in out.values_mut() {
                if read
                    .iter()
                    .chain(written.iter())
                    .any(|r| structures.contains(r))
                {
                    read.extend(structures.iter().filter(|r| !written.contains(r)));
                }
            }
        }
        let mut relevant: HashSet<i64> = out
            .values()
            .flat_map(|(r, w)| r.iter().chain(w.iter()))
            .copied()
            .filter(|&id| id >= 0)
            .collect();
        relevant.extend(c.rows(
            "SELECT DISTINCT resource FROM bindings WHERE resource IS NOT NULL",
            [],
            |r| r.get::<_, i64>(0),
        ));
        let aliases = d3d12::aliases(c, Some(&relevant));
        if !aliases.is_empty() {
            for (_, written) in out.values_mut() {
                let shared: Vec<i64> = written
                    .iter()
                    .filter_map(|r| aliases.get(r))
                    .flatten()
                    .copied()
                    .collect();
                written.extend(shared);
            }
        }
    }
    if !captured_constants(c) {
        return out;
    }
    // Drop reads that are only constant buffers of the draw.
    let cb_only: Vec<(i64, i64)> = c.rows(
        "SELECT d.event, b.resource FROM bindings b JOIN draws d ON d.n = b.draw WHERE b.resource IS NOT NULL \
         GROUP BY d.event, b.resource HAVING sum(b.kind <> 'cb') = 0",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    );
    for (event, resource) in cb_only {
        if let Some(e) = out.get_mut(&event) {
            e.0.remove(&resource);
        }
    }
    out
}

pub struct Plan {
    pub events: Vec<i64>,
    pub resources: BTreeSet<i64>,
    /// Resources written by events strictly before the target event in `events`.
    pub written_before_target: BTreeSet<i64>,
    /// The event the replay is read just before, when it runs no event that far.
    pub until: Option<i64>,
    /// Heap-only resources referenced by a directly-indexed descriptor heap that had no captured contents and were
    /// not written by any event in this plan, so they were skipped (left as null descriptors).
    pub skipped_empty_heap: usize,
    /// Additional 64 KiB buffer tiles (e.g. discovered by `--trace-raw-loads`) that sparse buffers should back and
    /// populate from first-use/upload data if present.
    pub extra_tiles: HashMap<i64, BTreeSet<u32>>,
}

/// The events to run to replay event `target`, and the resources they touch.
pub fn plan(c: &Capture, target: i64, mode: Mode) -> Plan {
    plan_scoped(c, target, mode, None, None)
}

/// Like [`plan`], optionally restricting planned earlier events to `seq >= from_event` and/or command list `only_list`.
pub fn plan_scoped(
    c: &Capture,
    target: i64,
    mode: Mode,
    from_event: Option<i64>,
    only_list: Option<i64>,
) -> Plan {
    if mode == Mode::Draw {
        let mut resources: BTreeSet<i64> = BTreeSet::new();
        let mut written_in_plan: BTreeSet<i64> = BTreeSet::new();
        for (resource, access) in c.rows(
            "SELECT resource, access FROM event_resources WHERE event = ?1",
            [target],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
        ) {
            resources.insert(resource);
            if access == "write" {
                written_in_plan.insert(resource);
            }
        }
        if c.meta("api").as_deref() == Some("d3d12") {
            let structures = d3d12::acceleration_structures(c);
            if !structures.is_empty() && resources.iter().any(|r| structures.contains(r)) {
                resources.extend(structures);
            }
        }
        if captured_constants(c) {
            let cb_only: Vec<i64> = c.rows(
                "SELECT b.resource FROM bindings b JOIN draws d ON d.n = b.draw \
                 WHERE d.event = ?1 AND b.resource IS NOT NULL \
                 GROUP BY b.resource HAVING sum(b.kind <> 'cb') = 0",
                [target],
                |r| r.get(0),
            );
            for resource in cb_only {
                if !written_in_plan.contains(&resource) {
                    resources.remove(&resource);
                }
            }
        }
        return with_bound(
            c,
            vec![target],
            resources,
            &written_in_plan,
            BTreeSet::new(),
        );
    }
    let mut touches = touches(c);
    if let Some(min_seq) = from_event {
        touches.retain(|&seq, _| seq >= min_seq || seq == target);
    }
    if let Some(list_id) = only_list {
        let in_list: HashSet<i64> = c
            .rows("SELECT seq FROM events WHERE list = ?1", [list_id], |r| {
                r.get(0)
            })
            .into_iter()
            .collect();
        touches.retain(|&seq, _| seq == target || in_list.contains(&seq));
    }
    let mut events: Vec<i64> = Vec::new();
    let mut resources: BTreeSet<i64> = BTreeSet::new();
    match mode {
        Mode::Draw => unreachable!(),
        Mode::Frame => {
            for &seq in touches.keys().filter(|&&s| s <= target) {
                take(&touches, seq, &mut events, &mut resources);
            }
        }
        Mode::Slice => {
            take(&touches, target, &mut events, &mut resources);
            walk_back(&touches, target, &mut events, &mut resources);
        }
    }
    let written_in_plan: BTreeSet<i64> = events
        .iter()
        .filter_map(|e| touches.get(e))
        .flat_map(|(_, w)| w.iter().copied())
        .filter(|&id| id >= 0)
        .collect();
    let written_before_target: BTreeSet<i64> = events
        .iter()
        .filter(|&&e| e < target)
        .filter_map(|e| touches.get(e))
        .flat_map(|(_, w)| w.iter().copied())
        .filter(|&id| id >= 0)
        .collect();
    with_bound(
        c,
        events,
        resources,
        &written_in_plan,
        written_before_target,
    )
}

/// The events to run for resource `id` to hold what it held just before event `before`: every earlier event that
/// wrote it, or wrote what such an event read, and so on.
pub fn plan_before(c: &Capture, id: i64, before: i64) -> Plan {
    let touches = touches(c);
    let (mut events, mut resources) = (Vec::new(), BTreeSet::from([id]));
    walk_back(&touches, before, &mut events, &mut resources);
    let written_in_plan: BTreeSet<i64> = events
        .iter()
        .filter_map(|e| touches.get(e))
        .flat_map(|(_, w)| w.iter().copied())
        .filter(|&id| id >= 0)
        .collect();
    let written_before_target = written_in_plan.clone();
    Plan {
        until: Some(before),
        ..with_bound(
            c,
            events,
            resources,
            &written_in_plan,
            written_before_target,
        )
    }
}

type Touches = BTreeMap<i64, (BTreeSet<i64>, BTreeSet<i64>)>;

fn take(touches: &Touches, seq: i64, events: &mut Vec<i64>, resources: &mut BTreeSet<i64>) {
    if let Some((r, w)) = touches.get(&seq) {
        resources.extend(r);
        resources.extend(w);
    }
    events.push(seq);
}

/// Takes, in order, every event before `before` that wrote a resource taken so far (taking what it touches too).
fn walk_back(touches: &Touches, before: i64, events: &mut Vec<i64>, resources: &mut BTreeSet<i64>) {
    let mut earlier = Vec::new();
    for (&seq, (_, writes)) in touches.range(..before).rev() {
        if writes.iter().any(|w| resources.contains(w)) {
            take(touches, seq, &mut earlier, resources);
        }
    }
    earlier.reverse();
    events.splice(0..0, earlier);
}

/// The plan, with every resource the planned draws have bound.
fn with_bound(
    c: &Capture,
    events: Vec<i64>,
    mut resources: BTreeSet<i64>,
    written_in_plan: &BTreeSet<i64>,
    written_before_target: BTreeSet<i64>,
) -> Plan {
    // Everything a draw has bound, and the resource of every view an event names.
    let constants = if captured_constants(c) {
        "AND b.kind <> 'cb'"
    } else {
        ""
    };
    if events.len() <= 32 && !events.is_empty() {
        let list: String = events
            .iter()
            .map(i64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        for resource in c.rows(
            &format!(
                "SELECT DISTINCT b.resource FROM bindings b JOIN draws d ON d.n = b.draw \
                 WHERE d.event IN ({list}) AND b.resource IS NOT NULL {constants}"
            ),
            [],
            |r| r.get::<_, i64>(0),
        ) {
            resources.insert(resource);
        }
    } else if !events.is_empty() {
        let mut bound: BTreeMap<i64, Vec<i64>> = BTreeMap::new();
        for (event, resource) in c.rows(
            &format!(
                "SELECT DISTINCT d.event, b.resource FROM bindings b JOIN draws d ON d.n = b.draw \
                 WHERE b.resource IS NOT NULL {constants}"
            ),
            [],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
        ) {
            bound.entry(event).or_default().push(resource);
        }
        for seq in &events {
            if let Some(b) = bound.get(seq) {
                resources.extend(b);
            }
        }
    }
    // Queries are resources only to the planner (negative ids, d3d12::query_touches).
    resources.retain(|&r| r >= 0);
    // What a program reads through a heap its root signature indexes directly, which no binding names.
    let mut skipped_empty_heap = 0;
    if c.meta("api").as_deref() == Some("d3d12") {
        let event_set: BTreeSet<i64> = events.iter().copied().collect();
        let named = d3d12::heap_named(c, &event_set, &resources, written_in_plan);
        resources.extend(named.resources);
        skipped_empty_heap = named.skipped_empty;
    }
    Plan {
        events,
        resources,
        written_before_target,
        until: None,
        skipped_empty_heap,
        extra_tiles: HashMap::new(),
    }
}

/// Resource `id`'s contents just before event `before` (canonical layout), replayed from the frame's start with the
/// events that led to them; the number of events run, and what the replay could not do as recorded.
pub fn contents_at(
    c: &Capture,
    id: i64,
    before: i64,
    warp: bool,
) -> Result<(Vec<u8>, usize, Vec<String>), String> {
    let plan = plan_before(c, id, before);
    let out = Output {
        name: format!("#{id}"),
        resource: id,
        sub: None,
        z: 0,
    };
    let (mut bytes, warnings) = execute(c, &plan, &[], warp, Validation::Off, &[out])?;
    let contents = bytes.remove(&id).ok_or("the replay did not read it back")?;
    Ok((contents, plan.events.len(), warnings))
}

/// One output of a draw: a target or UAV and the subresource of its resource it covers.
struct Output {
    name: String,
    resource: i64,
    sub: Option<u32>,
    z: u32,
}

fn outputs(c: &Capture, draw: i64) -> Vec<Output> {
    let mut seen: HashSet<(String, i64, Option<u32>, u32)> = HashSet::new();
    c.rows(
        "SELECT DISTINCT b.kind, b.slot, b.resource, v.json FROM bindings b LEFT JOIN views v ON v.id = b.view \
         WHERE b.draw = ?1 AND b.kind IN ('rtv', 'dsv', 'uav') AND b.resource IS NOT NULL ORDER BY b.kind DESC, b.slot",
        [draw],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        },
    )
    .into_iter()
    .flat_map(|(kind, slot, resource, json)| {
        let name = match kind.as_str() {
            "rtv" => format!("rt{slot}"),
            "dsv" => "depth".into(),
            _ => format!("u{slot}"),
        };
        let range = json
            .and_then(|j| serde_json::from_str::<serde_json::Value>(&j).ok())
            .map(|j| j["range"].clone())
            .unwrap_or_default();
        let Some(s) = shape(c, resource) else { return Vec::new(); };
        if s.kind == "buffer" {
            return vec![Output { name, resource, sub: None, z: 0 }];
        }
        let mip = range["mip"].as_u64().unwrap_or(0) as u32;
        let volume = s.kind == "texture3d";
        let first = range[if volume { "first_w" } else { "first_slice" }].as_u64().unwrap_or(0) as u32;
        let available = if volume { (s.depth >> mip).max(1) } else { s.array.max(1) };
        let count = (range[if volume { "w" } else { "slices" }].as_u64().unwrap_or(1) as u32)
            .min(available.saturating_sub(first));
        (first..first + count).map(|slice| Output {
            name: if count > 1 || volume {
                format!("{name}[{}{slice}]", if volume { "z" } else { "slice" })
            } else { name.clone() },
            resource,
            sub: Some(if volume { mip } else { mip + slice * s.mips.max(1) }),
            z: if volume { slice } else { 0 },
        }).collect::<Vec<_>>()
    })
    .filter(|o| seen.insert((o.name.clone(), o.resource, o.sub, o.z)))
    .collect()
}

/// A subresource's bytes and shape out of a resource's canonical contents.
fn sub_of<'a>(
    s: &Shape,
    bytes: &'a [u8],
    sub: Option<u32>,
) -> Option<(&'a [u8], occam_d3d_capture::layout::Sub)> {
    // A multisampled subresource is its samples stacked, as its targets are captured.
    let x = occam_d3d_capture::layout::stacked(&s.subs(), sub.unwrap_or(0))?;
    Some((
        bytes.get(x.offset as usize..(x.offset + x.size) as usize)?,
        x,
    ))
}

/// One depth plane, with a shape describing only those bytes.
fn plane_of<'a>(
    s: &Shape,
    bytes: &'a [u8],
    sub: Option<u32>,
    z: u32,
) -> Option<(&'a [u8], occam_d3d_capture::layout::Sub)> {
    let (bytes, mut x) = sub_of(s, bytes, sub)?;
    if z >= x.depth {
        return None;
    }
    let size = x.slice_bytes();
    let start = u64::from(z) * size;
    x.offset += start;
    x.size = size;
    x.depth = 1;
    Some((bytes.get(start as usize..(start + size) as usize)?, x))
}

/// How two images of the same format differ: texels that differ, of how many, the largest difference in a decoded
/// channel, and the box holding the differing texels.
struct Difference {
    differ: u64,
    total: u64,
    largest: f32,
    bounds: Option<(u32, u32, u32, u32)>,
}

fn compare(format: u32, sub: &occam_d3d_capture::layout::Sub, a: &[u8], b: &[u8]) -> Difference {
    let block = format::layout(format)
        .map_or(4, |l| l.block_bytes as usize)
        .max(1);
    let (bw, bh) = format::layout(format).map_or((1, 1), |l| (l.block_width, l.block_height));
    let per_row = (sub.row_bytes as usize / block).max(1);
    let mut d = Difference {
        differ: 0,
        total: (a.len() / block) as u64,
        largest: 0.0,
        bounds: None,
    };
    for (i, (x, y)) in a.chunks(block).zip(b.chunks(block)).enumerate() {
        if x != y {
            d.differ += 1;
            let (px, py) = (
                (i % per_row) as u32 * bw,
                ((i / per_row) % sub.rows as usize) as u32 * bh,
            );
            d.bounds = Some(match d.bounds {
                None => (px, py, px + bw, py + bh),
                Some((l, t, r, btm)) => (l.min(px), t.min(py), r.max(px + bw), btm.max(py + bh)),
            });
        }
    }
    if d.differ > 0
        && let (Ok(ia), Ok(ib)) = (
            texels::decode(format, sub.width, sub.height, a),
            texels::decode(format, sub.width, sub.height, b),
        )
    {
        for (x, y) in ia.texels.iter().zip(&ib.texels) {
            for k in 0..4 {
                let diff = (x[k] - y[k]).abs();
                if diff.is_finite() {
                    d.largest = d.largest.max(diff);
                }
            }
        }
    }
    d
}

impl std::fmt::Display for Difference {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.differ == 0 {
            return write!(f, "identical");
        }
        write!(
            f,
            "{} of {} texels differ ({:.3}%), largest channel difference {}",
            self.differ,
            self.total,
            self.differ as f64 * 100.0 / self.total.max(1) as f64,
            self.largest
        )?;
        if let Some((l, t, r, b)) = self.bounds {
            write!(f, ", within x {l}..{r} y {t}..{b}")?;
        }
        Ok(())
    }
}

/// A picture of where two images differ: unchanged texels dim grey, changed ones as they are now tinted magenta, so a
/// change to black still shows.
fn diff_png(
    path: &Path,
    format: u32,
    sub: &occam_d3d_capture::layout::Sub,
    before: &[u8],
    after: &[u8],
    range: Range,
) -> Result<(), String> {
    let a = texels::decode(format, sub.width, sub.height, before)?;
    let b = texels::decode(format, sub.width, sub.height, after)?;
    let (pa, pb) = (a.rgba8(range), b.rgba8(range));
    let mut out = Vec::with_capacity(pb.len());
    for (x, y) in pa.chunks(4).zip(pb.chunks(4)) {
        if x == y {
            let grey = ((u16::from(y[0]) + u16::from(y[1]) + u16::from(y[2])) / 12) as u8;
            out.extend([grey, grey, grey, 255]);
        } else {
            let tint = |c: u8, t: u16| ((u16::from(c) + t) / 2) as u8;
            out.extend([tint(y[0], 255), tint(y[1], 0), tint(y[2], 255), 255]);
        }
    }
    png(path, sub.width, sub.height, &out)
}

fn write_output(
    dir: &Path,
    name: &str,
    s: &Shape,
    bytes: &[u8],
    output: &Output,
    range: Range,
) -> Result<PathBuf, String> {
    if s.kind == "buffer" {
        let path = dir.join(format!("{name}.bin"));
        std::fs::write(&path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        return Ok(path);
    }
    let (data, x) =
        plane_of(s, bytes, output.sub, output.z).ok_or("no such subresource or depth plane")?;
    let path = dir.join(format!("{name}.png"));
    let image = texels::decode(
        s.format,
        x.width,
        x.height,
        &data[..x.slice_bytes() as usize],
    )?;
    png(&path, x.width, x.height, &image.rgba8(range))?;
    Ok(path)
}

/// Canonical bytes keyed by resource, shared by all its output views and planes.
type ResourceBytes = HashMap<i64, Vec<u8>>;

/// Makes the plan's resources on a new backend and runs its events with `rules`; returns each output's contents.
fn execute(
    c: &Capture,
    plan: &Plan,
    rules: &[Rule],
    warp: bool,
    validation: Validation,
    outs: &[Output],
) -> Result<(ResourceBytes, Vec<String>), String> {
    let mut results = HashMap::new();
    let warnings = run(
        c,
        plan,
        rules,
        warp,
        validation,
        |_, _| Ok(()),
        |b| {
            for o in outs {
                if let std::collections::hash_map::Entry::Vacant(e) = results.entry(o.resource) {
                    e.insert(b.read(o.resource)?);
                }
            }
            Ok(())
        },
    )?;
    Ok((results, warnings))
}

/// Runs `plan`: makes its resources with their contents as the frame began, then runs its events in order, calling
/// `after` with each event and the backend once it has run (and its order-dependent outputs are put back), and `end`
/// at the end. Gives what the backend could not do as recorded.
pub fn run(
    c: &Capture,
    plan: &Plan,
    rules: &[Rule],
    warp: bool,
    validation: Validation,
    after: impl FnMut(i64, &mut dyn Backend) -> Result<(), String>,
    end: impl FnOnce(&mut dyn Backend) -> Result<(), String>,
) -> Result<Vec<String>, String> {
    run_configured(c, plan, rules, warp, validation, 0, false, after, end)
}

#[allow(clippy::too_many_arguments)]
fn run_configured(
    c: &Capture,
    plan: &Plan,
    rules: &[Rule],
    warp: bool,
    validation: Validation,
    missing_fill: u32,
    log_missing_reads: bool,
    mut after: impl FnMut(i64, &mut dyn Backend) -> Result<(), String>,
    end: impl FnOnce(&mut dyn Backend) -> Result<(), String>,
) -> Result<Vec<String>, String> {
    let MadeBackend {
        backend: mut b,
        missing,
        mut missing_ids,
    } = made_with_fill(c, plan, warp, validation, missing_fill)?;
    let missing_touches: HashMap<i64, (Vec<i64>, Vec<i64>)> =
        if log_missing_reads && !missing_ids.is_empty() {
            let mut map: HashMap<i64, (Vec<i64>, Vec<i64>)> = HashMap::new();
            for (ev, res, acc) in c.rows(
                "SELECT event, resource, access FROM event_resources",
                [],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                },
            ) {
                let e = map.entry(ev).or_default();
                if acc == "write" {
                    e.1.push(res);
                } else {
                    e.0.push(res);
                }
            }
            map
        } else {
            HashMap::new()
        };
    let mut missing_read_notes: Vec<String> = Vec::new();
    // Only order-dependent outputs are put back: the game's bytes for any other would undo what a rule changed.
    let written = recorded(c);
    let mut settled = 0;
    let mut skipped_events = 0usize;
    for &seq in &plan.events {
        if rules.iter().any(
            |r| matches!(r.action, rules::Action::SkipEvent { start, end } if seq >= start && seq <= end),
        ) {
            skipped_events += 1;
            continue;
        }
        if log_missing_reads && let Some((reads, writes)) = missing_touches.get(&seq) {
            let bad: Vec<String> = reads
                .iter()
                .filter(|r| missing_ids.contains(r))
                .map(|r| format!("#{r}"))
                .collect();
            if !bad.is_empty() {
                let call: String = c
                    .row("SELECT call FROM events WHERE seq = ?1", [seq], |r| {
                        r.get(0)
                    })
                    .unwrap_or_default();
                missing_read_notes.push(format!(
                    "missing-read: event {seq} ({call}) reads uncaptured {}",
                    bad.join(" ")
                ));
            }
            for w in writes {
                missing_ids.remove(w);
            }
        }
        b.run(c, seq, rules)
            .map_err(|e| format!("event {seq}: {e}"))?;
        settled += settle(c, b.as_mut(), &written, seq, false, None)
            .map_err(|e| format!("event {seq}: {e}"))?
            .iter()
            .filter(|s| s.ordered)
            .count();
        after(seq, b.as_mut())?;
    }
    if let Some(until) = plan.until {
        b.reach(c, until)
            .map_err(|e| format!("up to event {until}: {e}"))?;
    }
    end(b.as_mut())?;
    let mut warnings = b.warnings();
    warnings.extend(b.notes());
    warnings.extend(b.validation());
    warnings.extend(missing_read_notes);
    if skipped_events > 0 {
        warnings.push(format!(
            "{skipped_events} planned events were skipped by skip-event/skip-draw rules"
        ));
    }
    if missing > 0 {
        warnings.push(format!(
            "{missing} resources had no contents in the capture and started {}",
            if missing_fill == 0 {
                "empty".to_string()
            } else {
                format!("filled with {missing_fill:#010x}")
            }
        ));
    }
    if plan.skipped_empty_heap > 0 {
        warnings.push(format!(
            "{} heap-indexed resources with no captured contents and no writes in this plan were skipped \
             (left as null descriptors)",
            plan.skipped_empty_heap
        ));
    }
    if settled > 0 && !rules.is_empty() {
        warnings.push(format!(
            "{settled} outputs of order-dependent draws and dispatches are the game's, so rules do not change them"
        ));
    }
    Ok(warnings)
}

/// A backend holding the plan's resources with their contents as the frame began, and how many of them had no
/// contents in the capture (tiled resources made of their tile events aside).
struct MadeBackend {
    backend: Box<dyn Backend>,
    missing: usize,
    missing_ids: HashSet<i64>,
}

fn made(
    c: &Capture,
    plan: &Plan,
    warp: bool,
    validation: Validation,
) -> Result<(Box<dyn Backend>, usize), String> {
    let m = made_with_fill(c, plan, warp, validation, 0)?;
    Ok((m.backend, m.missing))
}

fn made_with_fill(
    c: &Capture,
    plan: &Plan,
    warp: bool,
    validation: Validation,
    missing_fill: u32,
) -> Result<MadeBackend, String> {
    let mut b = backend(c, warp, validation)?;
    b.prepare(c, plan);
    let lacking = lacking(c);
    let mut missing = 0;
    let mut missing_ids = HashSet::new();
    const MAX_FILL_BYTES: u64 = 64 << 20;
    for &id in &plan.resources {
        let key: Option<String> = c
            .row("SELECT content FROM resources WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .flatten();
        let is_missing = key.is_none() && lacking.contains(&id);
        if is_missing {
            missing += 1;
            missing_ids.insert(id);
        }
        if is_missing
            && missing_fill != 0
            && let Some(s) = shape(c, id)
            && s.bytes > 0
            && s.bytes <= MAX_FILL_BYTES
        {
            let total = occam_d3d_capture::layout::total(&s.subs()) as usize;
            if total > 0 && (total as u64) <= MAX_FILL_BYTES {
                let word = missing_fill.to_le_bytes();
                let mut filled = vec![0u8; total];
                for (i, byte) in filled.iter_mut().enumerate() {
                    *byte = word[i & 3];
                }
                b.create(c, id, Some(&filled))
                    .map_err(|e| format!("resource #{id}: {e}"))?;
                continue;
            }
        }
        b.create_blob(c, id, key.as_deref())
            .map_err(|e| format!("resource #{id}: {e}"))?;
    }
    Ok(MadeBackend {
        backend: b,
        missing,
        missing_ids,
    })
}

/// The resources whose contents as the frame began matter but the capture does not hold. Not those made of the
/// frame's tile events (a D3D11 tiled resource's pages), nor those on a Direct3D 12 readback heap: the GPU only
/// copies into them, and nothing it runs reads them.
fn lacking(c: &Capture) -> HashSet<i64> {
    let readback = if c.has_table("d12_objects") {
        "AND id NOT IN (SELECT id FROM d12_objects WHERE kind LIKE 'ID3D12Resource%' \
         AND json_extract(description, '$.heap_properties.type') = 3)"
    } else {
        ""
    };
    c.rows(
        &format!(
            "SELECT id FROM resources WHERE content IS NULL AND coalesce(content_source, '') NOT IN ('tile-events', \
             'acceleration-structure-builds') {readback}"
        ),
        [],
        |r| r.get(0),
    )
    .into_iter()
    .collect()
}

/// A resource checkpoint after a draw/dispatch UAV write or a clear.
struct Written {
    resource: i64,
    /// The subresource the game's bytes are of; None, the whole resource.
    sub: Option<u32>,
    /// Of a buffer, the bytes (offset, length) the game's are of; None, all of it.
    range: Option<(u64, u64)>,
    key: String,
    /// One of its shaders writes what depends on the order the GPU runs its threads.
    ordered: bool,
}

/// Output checkpoints from draws, dispatches and clears, by event. Captures from before every output was
/// recorded hold only order-dependent ones, without the column saying so; older ones have none.
fn recorded(c: &Capture) -> HashMap<i64, Vec<Written>> {
    let mut out: HashMap<i64, Vec<Written>> = HashMap::new();
    let columns: Vec<String> = c.rows("SELECT name FROM pragma_table_info('results')", [], |r| {
        r.get(0)
    });
    if columns.is_empty() {
        return out;
    }
    let ordered = if columns.iter().any(|n| n == "order_dependent") {
        "order_dependent"
    } else {
        "1"
    };
    let sub = if columns.iter().any(|n| n == "sub") {
        "sub"
    } else {
        "NULL"
    };
    let range = if columns.iter().any(|n| n == "offset") {
        "offset, bytes"
    } else {
        "NULL, NULL"
    };
    for (event, w) in c.rows(
        &format!("SELECT event, resource, content, {ordered}, {sub}, {range} FROM results"),
        [],
        |r| {
            let range = match (r.get::<_, Option<i64>>(5)?, r.get::<_, Option<i64>>(6)?) {
                (Some(offset), Some(bytes)) => Some((offset as u64, bytes as u64)),
                _ => None,
            };
            Ok((
                r.get::<_, i64>(0)?,
                Written {
                    resource: r.get(1)?,
                    key: r.get(2)?,
                    ordered: r.get(3)?,
                    sub: r.get(4)?,
                    range,
                },
            ))
        },
    ) {
        out.entry(event).or_default().push(w);
    }
    out
}

/// How an event's output in replay compares with the game's.
enum Settled {
    Identical,
    /// The same records, `stride` bytes each, in another order.
    Reordered {
        stride: usize,
    },
    /// Records of `stride` bytes that each name a slice of another output of the event, `list`, the same records
    /// there as the game's but at other offsets: the slices were allocated from an atomic counter (a tiled light
    /// list, say), so where each landed depends on the order the GPU ran its threads. The 4-byte word `start` of a
    /// record starts its slice and `length` says how long it is; every other word is the game's.
    Sliced {
        stride: usize,
        list: i64,
        start: usize,
        length: Length,
    },
    Differs(String),
}

/// How a record says the length of its slice: a count of the list's records in one of its words; two counts in its
/// 16-bit halves, the slice the one run after the other (Sekiro's tile lists: point lights, then spot lights); or the
/// word where the slice ends.
#[derive(Clone, Copy)]
enum Length {
    Count(usize),
    Halves(usize),
    End(usize),
}

impl std::fmt::Display for Settled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Settled::Sliced {
                stride,
                list,
                start,
                length,
            } => {
                write!(
                    f,
                    "{stride}-byte records naming the game's slices of #{list} at other offsets (word {start} starts \
                     each, "
                )?;
                match length {
                    Length::Count(w) => write!(f, "word {w} counts it)"),
                    Length::Halves(w) => write!(f, "word {w}'s 16-bit halves count it)"),
                    Length::End(w) => write!(f, "word {w} ends it)"),
                }
            }
            Settled::Reordered { stride } => {
                write!(f, "the game's {stride}-byte records in another order")
            }
            Settled::Identical => write!(f, "identical"),
            Settled::Differs(how) => write!(f, "{how}"),
        }
    }
}

/// One output of an event, compared.
struct Compared {
    resource: i64,
    sub: Option<u32>,
    ordered: bool,
    settled: Settled,
    /// The XXH3-128 key of replay's bytes.
    replay: String,
}

/// Every comparison a verify made, its result, and the machine it replayed on: what `verify --report` writes, and
/// what `conform` compares across two replays.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Report {
    pub checks: Vec<Checked>,
    /// Why an identical replay would not prove the frame (verify's `incomplete:` lines).
    pub incomplete: Vec<String>,
    pub ok: bool,
    /// verify's last line.
    pub result: String,
    pub environment: Option<Environment>,
}

/// One comparison of replay's bytes with the game's.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Checked {
    /// What it compared, the same in every replay of the capture: `target <draw> <name> <sub> <plane>` or
    /// `output <event> #<resource> <sub>`.
    pub key: String,
    /// `target`, `output` (of a draw or dispatch), `clear` or `ordered` (an order-dependent output).
    pub kind: String,
    pub event: i64,
    /// What verify calls it: `draw 7 rt0 #208 texture2d 8x8 R8G8B8A8_UNORM` or `Dispatch 3 (event 40) #12`.
    pub what: String,
    /// The game's bytes, or for an order-dependent output the game's records.
    pub identical: bool,
    /// How it compared, in verify's words.
    pub detail: String,
    /// The XXH3-128 key of replay's bytes.
    pub replay: String,
}

/// Writes bytes `verify --out` keeps.
fn kept(path: &Path, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|e| format!("{}: {e}", path.display()))
}

/// After event `seq` ran, compares what it wrote through UAVs with what the game's GPU wrote. Where they differ, both
/// are written to `keep` when given, and the game's bytes are put in place for order-dependent outputs always, and for
/// every output when `all`: everything after then follows the order the game's GPU took, and starts from the game's
/// state, so a difference later is that later event's own. An order-dependent output can hold the same records in
/// another order, or differ in more than order: a shader that writes what its atomics returned (an offset into a list
/// it allocates from, say) writes other values when its threads run in another order. Where those values start
/// slices of another output that holds the same records reordered, and each slice holds the game's, it is
/// [`Settled::Sliced`]. Any other output is identical or differs.
fn settle(
    c: &Capture,
    b: &mut dyn Backend,
    written: &HashMap<i64, Vec<Written>>,
    seq: i64,
    all: bool,
    keep: Option<&Path>,
) -> Result<Vec<Compared>, String> {
    let Some(written) = written.get(&seq) else {
        return Ok(Vec::new());
    };
    // Each output compared first; then an order-dependent one that differs is checked as slices of another that holds
    // the same records reordered; then each kept and put back.
    let mut each = Vec::new();
    for w in written {
        let s = shape(c, w.resource).ok_or("resource vanished")?;
        let game = c.blob(&w.key)?;
        // A subresource's row holds its bytes only, and a buffer's those its views cover: only those are read.
        let (whole, mine) = match (w.sub, w.range) {
            (None, Some((offset, len))) => (Vec::new(), b.read_bytes(w.resource, offset, len)?),
            (None, None) => {
                let whole = b.read(w.resource)?;
                (whole.clone(), whole)
            }
            (Some(sub), _) => {
                let whole = b.read(w.resource)?;
                let mine = sub_of(&s, &whole, Some(sub))
                    .ok_or_else(|| format!("#{} has no subresource {sub}", w.resource))?
                    .0
                    .to_vec();
                (whole, mine)
            }
        };
        // A structured buffer's records are its structures; anything else is taken in 4-byte words, the unit UAV
        // atomics work in.
        let stride = if s.kind == "buffer" && s.stride > 0 {
            s.stride as usize
        } else {
            4
        };
        let settled = if mine == game {
            Settled::Identical
        } else if mine.len() != game.len() {
            Settled::Differs(format!("{} bytes, the game's {}", mine.len(), game.len()))
        } else if w.ordered
            && s.kind == "buffer"
            && game.len() % stride == 0
            && same_records(&mine, &game, stride)
        {
            Settled::Reordered { stride }
        } else {
            let differ = mine
                .chunks(stride)
                .zip(game.chunks(stride))
                .filter(|(a, g)| a != g)
                .count();
            Settled::Differs(format!(
                "{differ} of {} {stride}-byte records differ",
                game.len().div_ceil(stride)
            ))
        };
        // Records sliced from another output are only looked for in buffers; a structured one's are its
        // structures, anything else's are found.
        let records = (s.kind == "buffer").then_some((s.stride > 0).then_some(stride));
        each.push((w, s, game, whole, mine, records, settled));
    }
    for i in 0..each.len() {
        if !(each[i].0.ordered && matches!(each[i].6, Settled::Differs(_))) {
            continue;
        }
        let found = each.iter().enumerate().find_map(|(j, list)| {
            let Settled::Reordered { stride } = list.6 else {
                return None;
            };
            let records = each[i].5?;
            (j != i)
                .then(|| sliced(&each[i].4, &each[i].2, records, &list.4, &list.2, stride))
                .flatten()
                .map(|(stride, start, length)| Settled::Sliced {
                    stride,
                    list: list.0.resource,
                    start,
                    length,
                })
        });
        if let Some(found) = found {
            each[i].6 = found;
        }
    }
    let mut out = Vec::new();
    for (w, s, game, whole, mine, _, settled) in each {
        if !matches!(settled, Settled::Identical) {
            if let Some(dir) = keep {
                let part = match (w.sub, w.range) {
                    (Some(sub), _) => format!("-sub{sub}"),
                    (None, Some((offset, _))) => format!("-at{offset}"),
                    (None, None) => String::new(),
                };
                let file =
                    |side: &str| dir.join(format!("event-{seq}-{}{part}.{side}.bin", w.resource));
                kept(&file("replay"), &mine)?;
                kept(&file("game"), &game)?;
            }
            if (w.ordered || all)
                && let (None, Some((offset, len))) = (w.sub, w.range)
            {
                if game.len() as u64 != len {
                    return Err(format!(
                        "#{} bytes {offset}..{}: the game's {} bytes",
                        w.resource,
                        offset + len,
                        game.len()
                    ));
                }
                b.write_bytes(c, w.resource, offset, &game)?;
            } else if w.ordered || all {
                let contents = match w.sub {
                    None => game.clone(),
                    Some(sub) => {
                        let (_, x) = sub_of(&s, &whole, Some(sub)).expect("read above");
                        if game.len() as u64 != x.size {
                            return Err(format!(
                                "#{} subresource {sub}: the game's {} bytes, {} expected",
                                w.resource,
                                game.len(),
                                x.size
                            ));
                        }
                        let mut contents = whole.clone();
                        contents[x.offset as usize..(x.offset + x.size) as usize]
                            .copy_from_slice(&game);
                        contents
                    }
                };
                b.write(c, w.resource, &contents)?;
            }
        }
        out.push(Compared {
            resource: w.resource,
            sub: w.sub,
            ordered: w.ordered,
            settled,
            replay: occam_d3d_capture::hash::key(&mine),
        });
    }
    Ok(out)
}

/// Whether the records of `mine` and `game` name the same slices of a list (`list`, `theirs`: records of
/// `list_stride` bytes) at other offsets: some word of each starts its slice, another counts or ends it, every other
/// word is the game's, and each slice holds the game's records in the game's order. The records are `stride` bytes,
/// or for a buffer without a structure the first size from 8 to 64 bytes that fits, with any bytes past the last
/// whole record the game's. Gives the record size, the start word and the length's.
fn sliced(
    mine: &[u8],
    game: &[u8],
    stride: Option<usize>,
    list: &[u8],
    theirs: &[u8],
    list_stride: usize,
) -> Option<(usize, usize, Length)> {
    if mine.len() != game.len() || list.len() != theirs.len() {
        return None;
    }
    let tried = stride
        .map_or(8..=64, |s| s..=s)
        .filter(|s| s % 4 == 0 && *s >= 8 && *s <= 64);
    tried
        .filter(|&s| game.len() >= s && mine[game.len() / s * s..] == game[game.len() / s * s..])
        .find_map(|s| {
            sliced_as(mine, game, s, list, theirs, list_stride)
                .map(|(start, length)| (s, start, length))
        })
}

/// [`sliced`] with records of `stride` bytes, the bytes past the last whole one left out.
fn sliced_as(
    mine: &[u8],
    game: &[u8],
    stride: usize,
    list: &[u8],
    theirs: &[u8],
    list_stride: usize,
) -> Option<(usize, Length)> {
    let words = stride / 4;
    let word = |b: &[u8], record: usize, w: usize| {
        let at = record * stride + w * 4;
        u32::from_le_bytes(b[at..at + 4].try_into().expect("4 bytes")) as usize
    };
    let records = game.len() / stride;
    fn slice(b: &[u8], first: usize, n: usize, stride: usize) -> Option<&[u8]> {
        b.get(first.checked_mul(stride)?..first.checked_add(n)?.checked_mul(stride)?)
    }
    // The words that differ somewhere: the start, and for an end, the end.
    let moved: Vec<usize> = (0..words)
        .filter(|&w| (0..records).any(|r| word(mine, r, w) != word(game, r, w)))
        .collect();
    let fits = |start: usize, length: Length| {
        (0..records).all(|r| {
            let rest_same = (0..words).all(|w| {
                w == start
                    || matches!(length, Length::End(e) if e == w)
                    || word(mine, r, w) == word(game, r, w)
            });
            let (m, g) = (word(mine, r, start), word(game, r, start));
            let n = match length {
                Length::Count(k) => Some(word(game, r, k)),
                Length::Halves(k) => Some((word(game, r, k) & 0xffff) + (word(game, r, k) >> 16)),
                Length::End(e) => {
                    let (nm, ng) = (
                        word(mine, r, e).checked_sub(m),
                        word(game, r, e).checked_sub(g),
                    );
                    (nm == ng).then_some(ng).flatten()
                }
            };
            rest_same
                && n.is_some_and(|n| {
                    let (a, b) = (
                        slice(list, m, n, list_stride),
                        slice(theirs, g, n, list_stride),
                    );
                    a.is_some() && a == b
                })
        })
    };
    match moved.as_slice() {
        [start] => (0..words)
            .filter(|&k| k != *start)
            .flat_map(|k| [Length::Count(k), Length::Halves(k)])
            .find(|&length| fits(*start, length))
            .map(|length| (*start, length)),
        [a, b] => [(*a, *b), (*b, *a)]
            .into_iter()
            .find(|&(start, end)| fits(start, Length::End(end)))
            .map(|(start, end)| (start, Length::End(end))),
        _ => None,
    }
}

/// Whether `a` and `b` hold the same `stride`-byte records, as many times each, in any order.
fn same_records(a: &[u8], b: &[u8], stride: usize) -> bool {
    let mut x: Vec<&[u8]> = a.chunks_exact(stride).collect();
    let mut y: Vec<&[u8]> = b.chunks_exact(stride).collect();
    x.sort_unstable();
    y.sort_unstable();
    x == y
}

fn backend(c: &Capture, warp: bool, validation: Validation) -> Result<Box<dyn Backend>, String> {
    match c.meta("api").as_deref() {
        Some("d3d11") => Ok(Box::new(d3d11::D3d11::new(
            warp,
            validation != Validation::Off,
        )?)),
        Some("d3d12") => Ok(Box::new(d3d12::D3d12::new(warp, validation)?)),
        Some(api) => Err(format!("no replay for {api} captures yet")),
        None => Err("the capture names no API to replay".into()),
    }
}

/// The draw named on the command line: a number, `last`, or `presented`.
pub fn draw_number(c: &Capture, arg: &str) -> Result<i64, String> {
    if arg == "last" {
        return c
            .row("SELECT max(n) FROM draws", [], |r| {
                r.get::<_, Option<i64>>(0)
            })
            .flatten()
            .ok_or_else(|| "the capture has no draws".into());
    }
    if arg == "presented" {
        let presented: i64 = c
            .meta("presented")
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| "the capture does not record which buffer was presented".to_string())?;
        if let Some(n) = c.row(
            "SELECT d.n FROM bindings b JOIN draws d ON d.n = b.draw \
             WHERE b.kind = 'rtv' AND b.resource = ?1 ORDER BY d.event DESC LIMIT 1",
            [presented],
            |r| r.get::<_, i64>(0),
        ) {
            return Ok(n);
        }
        return c
            .row(
                "SELECT d.n FROM event_resources er JOIN draws d ON d.event = er.event \
                 WHERE er.resource = ?1 AND er.access = 'write' ORDER BY d.event DESC LIMIT 1",
                [presented],
                |r| r.get::<_, i64>(0),
            )
            .ok_or_else(|| format!("no draw wrote the presented resource #{presented}"));
    }
    arg.parse()
        .map_err(|_| format!("{arg:?} is not a draw number, `last`, or `presented`"))
}

/// Parses `--missing-fill`: `zero` or `0xXXXXXXXX` (32-bit word).
pub fn parse_missing_fill(spec: &str) -> Result<u32, String> {
    if spec.eq_ignore_ascii_case("zero") || spec == "0" {
        return Ok(0);
    }
    if let Some(hex) = spec.strip_prefix("0x").or_else(|| spec.strip_prefix("0X")) {
        return u32::from_str_radix(hex, 16)
            .map_err(|_| format!("--missing-fill {spec:?}: expected `zero` or `0xXXXXXXXX`"));
    }
    spec.parse::<u32>()
        .map_err(|_| format!("--missing-fill {spec:?}: expected `zero` or `0xXXXXXXXX`"))
}

/// One `--readback` / `--readback-before` target (`RES` or `RES:START..END`).
#[derive(Clone, Debug)]
struct ReadbackSpec {
    resource: i64,
    range: Option<(u64, u64)>,
}

fn parse_readback(c: &Capture, spec: &str) -> Result<ReadbackSpec, String> {
    let err = "expected RES or RES:START..END (decimal byte offsets, end excluded)";
    if let Some((res_str, span)) = spec.split_once(':') {
        let res_digits = res_str
            .strip_prefix('#')
            .or_else(|| res_str.strip_prefix('r'))
            .unwrap_or(res_str);
        let resource: i64 = res_digits.parse().map_err(|_| err)?;
        let (s, e) = span.split_once("..").ok_or(err)?;
        let start: u64 = s.parse().map_err(|_| err)?;
        let end: u64 = e.parse().map_err(|_| err)?;
        let sh = shape(c, resource).ok_or_else(|| format!("no resource #{resource}"))?;
        if sh.kind != "buffer" || start >= end || end > sh.bytes {
            return Err(format!(
                "invalid byte range {start}..{end} for #{resource} ({sh})"
            ));
        }
        Ok(ReadbackSpec {
            resource,
            range: Some((start, end)),
        })
    } else {
        let res_digits = spec
            .strip_prefix('#')
            .or_else(|| spec.strip_prefix('r'))
            .unwrap_or(spec);
        let resource: i64 = res_digits.parse().map_err(|_| err)?;
        if shape(c, resource).is_none() {
            return Err(format!("no resource #{resource}"));
        }
        Ok(ReadbackSpec {
            resource,
            range: None,
        })
    }
}

/// Reads an RGBA8 PNG file into `(width, height, rgba_bytes)`.
fn read_png_rgba(path: &Path) -> Result<(u32, u32, Vec<u8>), String> {
    let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut decoder = png::Decoder::new(std::io::BufReader::new(file));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder
        .read_info()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let mut buf = vec![
        0u8;
        reader
            .output_buffer_size()
            .ok_or("png output size overflow")?
    ];
    let info = reader
        .next_frame(&mut buf)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let bytes = &buf[..info.buffer_size()];
    let rgba = match info.color_type {
        png::ColorType::Rgba => bytes.to_vec(),
        png::ColorType::Rgb => bytes
            .as_chunks::<3>()
            .0
            .iter()
            .flat_map(|p| [p[0], p[1], p[2], 255])
            .collect(),
        png::ColorType::GrayscaleAlpha => bytes
            .as_chunks::<2>()
            .0
            .iter()
            .flat_map(|p| [p[0], p[0], p[0], p[1]])
            .collect(),
        png::ColorType::Grayscale => bytes.iter().flat_map(|&g| [g, g, g, 255]).collect(),
        other => {
            return Err(format!(
                "{}: unsupported PNG color type {other:?}",
                path.display()
            ));
        }
    };
    Ok((info.width, info.height, rgba))
}

/// Compares two RGBA8 PNG images and writes a magenta-tinted A/B diff PNG.
fn compare_pngs(ref_path: &Path, cur_path: &Path, diff_path: &Path) -> Result<String, String> {
    let (rw, rh, ra) = read_png_rgba(ref_path)?;
    let (cw, ch, ca) = read_png_rgba(cur_path)?;
    if (rw, rh) != (cw, ch) {
        return Ok(format!("dimensions differ ({rw}x{rh} vs {cw}x{ch})"));
    }
    let total = u64::from(rw) * u64::from(rh);
    let mut differ = 0u64;
    let mut max_delta = 0u8;
    let mut out = Vec::with_capacity(ca.len());
    for (a, b) in ra
        .as_chunks::<4>()
        .0
        .iter()
        .zip(ca.as_chunks::<4>().0.iter())
    {
        if a == b {
            let grey = ((u16::from(b[0]) + u16::from(b[1]) + u16::from(b[2])) / 12) as u8;
            out.extend([grey, grey, grey, 255]);
        } else {
            differ += 1;
            for k in 0..4 {
                max_delta = max_delta.max(a[k].abs_diff(b[k]));
            }
            let tint = |c: u8, t: u16| ((u16::from(c) + t) / 2) as u8;
            out.extend([tint(b[0], 255), tint(b[1], 0), tint(b[2], 255), 255]);
        }
    }
    png(diff_path, cw, ch, &out)?;
    if differ == 0 {
        Ok("identical".into())
    } else {
        Ok(format!(
            "{differ} of {total} pixels differ ({:.3}%), max channel delta {max_delta}/255 -> {}",
            differ as f64 * 100.0 / total.max(1) as f64,
            diff_path.display()
        ))
    }
}

pub struct Options {
    pub mode: Mode,
    pub buffer_probe: Option<String>,
    pub readback: Vec<String>,
    pub readback_before: Vec<String>,
    pub from_event: Option<i64>,
    pub only_list: Option<i64>,
    pub missing_fill: u32,
    pub log_missing_reads: bool,
    pub compare_to: Option<PathBuf>,
    pub rules: Vec<String>,
    pub rules_file: Option<PathBuf>,
    pub warp: bool,
    pub validation: Validation,
    pub out: PathBuf,
    pub range: Range,
    pub strict_self_check: bool,
    pub trace_bindless: bool,
    pub trace_raw_loads: bool,
    pub include_bindless: Vec<String>,
}

/// One resolved 4 KiB-aligned byte range read via `dx.op.rawBufferLoad` during an instrumented trace, classified
/// against the capture's tile tables and first-use/upload blobs.
#[derive(Clone, Debug)]
pub struct TracedRawLoad {
    pub draw: u64,
    pub event: u64,
    pub source: String,
    pub resource: u64,
    pub start: u64,
    pub end: u64,
    pub tile_start: u32,
    pub tile_end: u32,
    pub status: &'static str,
}

/// Parses inline `--rule` texts and an optional `--rules` file against capture `c` (resolving shader names and
/// `before draw N` / `after draw N` draw numbers).
pub fn parse_rules(
    c: &Capture,
    rule_texts: &[String],
    rules_file: Option<&Path>,
) -> Result<Vec<Rule>, String> {
    let resolve_draw = |n: i64| -> Result<i64, String> {
        c.row("SELECT event FROM draws WHERE n = ?1", [n], |r| r.get(0))
            .ok_or_else(|| format!("no draw {n} in capture"))
    };
    let mut parsed = Vec::new();
    if let Some(file) = rules_file {
        let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
        let dir = file.parent().unwrap_or(Path::new("."));
        let (r, errors) = rules::parse_all_with(
            &text,
            dir,
            &|stage, hash| shader_named(c, stage, hash),
            &resolve_draw,
        );
        if let Some((line, e)) = errors.first() {
            return Err(format!("{} line {line}: {e}", file.display()));
        }
        parsed.extend(r);
    }
    for text in rule_texts {
        parsed.push(rules::parse_with(
            text,
            Path::new("."),
            &|stage, hash| shader_named(c, stage, hash),
            &resolve_draw,
        )?);
    }
    Ok(parsed)
}

/// Output of a runtime DXIL bindless + optional `rawBufferLoad` address trace pass.
pub struct TraceOutput {
    pub bindless: Vec<occam_d3d_capture::d3d12::BindlessUsage>,
    pub raw_loads: Vec<TracedRawLoad>,
    pub warnings: Vec<String>,
}

/// Runs a DXIL-instrumented runtime trace of `plan` to discover every `ResourceDescriptorHeap` slot
/// dynamically accessed by shaders on the GPU/WARP, and when `raw_loads` is true also traces 4 KiB page ranges
/// read via `dx.op.rawBufferLoad` from `ResourceDescriptorHeap[0..32]` and root `u0..u7`/`t0..t7`, classifying
/// capture coverage (`captured-nonzero`, `captured-zero`, `captured-upload`, `uncaptured`, `unmapped`).
/// Replay rules (including `seed`, `map`, `alias`, `clear`, `copy`, `root`, `descriptor`, `skip-event`) are
/// applied during the trace prepass.
pub fn trace_bindless_with_raw_loads(
    c: &Capture,
    plan: &Plan,
    rules: &[Rule],
    warp: bool,
    validation: Validation,
    raw_loads: bool,
) -> Result<TraceOutput, String> {
    if c.meta("api").as_deref() != Some("d3d12") {
        return Err("bindless runtime tracing is only supported for Direct3D 12 captures".into());
    }
    let mut effective_resources = plan.resources.clone();
    for rule in rules {
        for r in rule.referenced_resources() {
            effective_resources.insert(r);
        }
    }
    let effective_plan = Plan {
        events: plan.events.clone(),
        resources: effective_resources,
        written_before_target: plan.written_before_target.clone(),
        until: plan.until,
        skipped_empty_heap: plan.skipped_empty_heap,
        extra_tiles: plan.extra_tiles.clone(),
    };
    let mut b = backend(c, warp, validation)?;
    b.enable_bindless_trace(raw_loads);
    b.prepare(c, &effective_plan);
    for &id in &effective_plan.resources {
        let key: Option<String> = c
            .row("SELECT content FROM resources WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .flatten();
        b.create_blob(c, id, key.as_deref())
            .map_err(|e| format!("resource #{id}: {e}"))?;
    }
    for &seq in &effective_plan.events {
        if rules.iter().any(
            |r| matches!(r.action, rules::Action::SkipEvent { start, end } if seq >= start && seq <= end),
        ) {
            continue;
        }
        b.run(c, seq, rules)
            .map_err(|e| format!("event {seq}: {e}"))?;
    }
    let raw_hits = b.take_bindless_trace();
    let raw_load_hits = b.take_raw_load_trace();
    let mut warnings = b.warnings();
    warnings.extend(b.notes());
    warnings.extend(b.validation());

    // Resolve each `(event, heap, slot)` to the descriptor version active at that event's submission.
    let order: Vec<i64> = c.rows(
        "SELECT id FROM d12_submissions ORDER BY cpu_seq, id",
        [],
        |r| r.get(0),
    );
    let ev_sub: HashMap<i64, i64> = c
        .rows(
            "SELECT l.event, x.submission FROM d12_event_locations l JOIN d12_executions x ON x.id = l.execution",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .into_iter()
        .collect();
    type RawHit = (i64, i64, i64, u32, bool);
    type RawLoadEv = (i64, i64, i64, crate::dxil::RawLoadSource, u64, u64);
    let mut by_sub: BTreeMap<usize, Vec<RawHit>> = BTreeMap::new();
    let mut raw_by_sub: BTreeMap<usize, Vec<RawLoadEv>> = BTreeMap::new();
    let sub_pos: HashMap<i64, usize> = order.iter().enumerate().map(|(i, &s)| (s, i)).collect();
    let mut needed_heaps: HashSet<i64> = HashSet::new();
    for hit in raw_hits {
        needed_heaps.insert(hit.2);
        if let Some(&sub) = ev_sub.get(&hit.1)
            && let Some(&pos) = sub_pos.get(&sub)
        {
            by_sub.entry(pos).or_default().push(hit);
        }
    }
    for hit in raw_load_hits {
        if matches!(hit.3, crate::dxil::RawLoadSource::HeapSlot(_)) {
            needed_heaps.insert(hit.2);
        }
        if let Some(&sub) = ev_sub.get(&hit.1)
            && let Some(&pos) = sub_pos.get(&sub)
        {
            raw_by_sub.entry(pos).or_default().push(hit);
        }
    }
    let max_pos = by_sub
        .keys()
        .chain(raw_by_sub.keys())
        .next_back()
        .copied()
        .unwrap_or(0);
    // (kind, resource, buffer_first_byte_offset)
    let mut slots: HashMap<(i64, u32), (String, i64, u64)> = HashMap::new();
    let mut seen: HashSet<(i64, i64, u32, &'static str)> = HashSet::new();
    let mut resolved = Vec::new();
    let mut raw_resolved_ranges: Vec<(i64, i64, String, i64, u64, u64)> = Vec::new();
    // Cache root-binding lookups per draw for RootUav/RootSrv rawBufferLoad resolution.
    type RootBindings = HashMap<(bool, u32), (i64, u64)>;
    let mut draw_roots_cache: HashMap<i64, RootBindings> = HashMap::new();
    let mut root_params_cache: HashMap<i64, serde_json::Value> = HashMap::new();
    if !by_sub.is_empty() || !raw_by_sub.is_empty() {
        for (pos, &sub) in order.iter().enumerate().take(max_pos + 1) {
            if !needed_heaps.is_empty() {
                for (heap, slot, kind, resource, desc) in c.rows(
                    "SELECT v.heap, v.slot, v.kind, v.resource, v.description FROM d12_submission_descriptors d \
                     JOIN d12_descriptor_versions v ON v.id = d.version WHERE d.submission = ?1 ORDER BY v.id",
                    [sub],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, i64>(1)? as u32,
                            r.get::<_, String>(2)?,
                            r.get::<_, Option<i64>>(3)?.unwrap_or(0),
                            r.get::<_, Option<String>>(4)?,
                        ))
                    },
                ) {
                    if !needed_heaps.contains(&heap) {
                        continue;
                    }
                    if kind == "empty" {
                        slots.remove(&(heap, slot));
                    } else {
                        let first_byte = desc
                            .as_deref()
                            .filter(|s| s.contains("FirstElement"))
                            .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
                            .and_then(|v| v["payload"]["FirstElement"].as_u64())
                            .unwrap_or(0)
                            .saturating_mul(4);
                        slots.insert((heap, slot), (kind, resource, first_byte));
                    }
                }
            }
            if let Some(hits) = by_sub.get(&pos) {
                for &(draw, event, heap, slot, is_write) in hits {
                    let (kind, resource, _) = slots
                        .get(&(heap, slot))
                        .cloned()
                        .unwrap_or_else(|| ("unknown".into(), 0, 0));
                    let access = if is_write || kind == "uav" {
                        "write"
                    } else {
                        "read"
                    };
                    if seen.insert((draw, heap, slot, access)) {
                        resolved.push(occam_d3d_capture::d3d12::BindlessUsage {
                            draw: draw as u64,
                            event: event as u64,
                            heap: heap as u64,
                            slot,
                            kind,
                            resource: resource.max(0) as u64,
                            access,
                            source: "gpu-trace",
                        });
                    }
                }
            }
            if let Some(rhits) = raw_by_sub.get(&pos) {
                for &(draw, event, heap, source, rel_start, rel_end) in rhits {
                    let (src_label, resource, base_off) = match source {
                        crate::dxil::RawLoadSource::HeapSlot(slot) => {
                            let (_, res, first_byte) = slots
                                .get(&(heap, slot))
                                .cloned()
                                .unwrap_or_else(|| (String::new(), 0, 0));
                            (format!("heap #{heap}[{slot}]"), res, first_byte)
                        }
                        crate::dxil::RawLoadSource::RootUav(reg)
                        | crate::dxil::RawLoadSource::RootSrv(reg) => {
                            let is_uav = matches!(source, crate::dxil::RawLoadSource::RootUav(_));
                            let map = draw_roots_cache.entry(draw).or_insert_with(|| {
                                resolve_draw_root_buffers(c, draw, &mut root_params_cache)
                            });
                            let (res, off) = map.get(&(is_uav, reg)).copied().unwrap_or((0, 0));
                            let label = if is_uav {
                                format!("root u{reg}")
                            } else {
                                format!("root t{reg}")
                            };
                            (label, res, off)
                        }
                    };
                    let start = base_off.saturating_add(rel_start);
                    let end = base_off.saturating_add(rel_end);
                    raw_resolved_ranges.push((draw, event, src_label, resource, start, end));
                }
            }
        }
    }

    let traced_raw = classify_raw_loads(c, &raw_resolved_ranges);
    Ok(TraceOutput {
        bindless: resolved,
        raw_loads: traced_raw,
        warnings,
    })
}

/// Resolves space-0 root UAV (`(true, reg)`) and SRV (`(false, reg)`) `(resource, offset)` bindings for `draw`.
fn resolve_draw_root_buffers(
    c: &Capture,
    draw: i64,
    root_cache: &mut HashMap<i64, serde_json::Value>,
) -> HashMap<(bool, u32), (i64, u64)> {
    let mut out = HashMap::new();
    let Some((kind, g_root, c_root, state_json)) = c.row(
        "SELECT e.kind, s.graphics_root, s.compute_root, s.root_args_json \
         FROM d12_draw_state s JOIN draws d ON d.n = s.draw JOIN events e ON e.seq = d.event WHERE s.draw = ?1",
        [draw],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
            ))
        },
    ) else {
        return out;
    };
    let compute = kind == "dispatch";
    let root_id = if compute { c_root } else { g_root };
    let Ok(state) = serde_json::from_str::<serde_json::Value>(&state_json) else {
        return out;
    };
    let args = &state[if compute {
        "compute_args"
    } else {
        "graphics_args"
    }];
    let root_desc = root_cache.entry(root_id).or_insert_with(|| {
        c.row(
            "SELECT decoded_json FROM d12_roots WHERE id = ?1",
            [root_id],
            |r| r.get::<_, String>(0),
        )
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
    });
    for (idx, param) in root_desc["parameters"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
    {
        // Root parameter type: 3 = SRV, 4 = UAV.
        let ty = param["type"].as_u64().unwrap_or(u64::MAX);
        if ty != 3 && ty != 4 {
            continue;
        }
        let space = param["value"]["RegisterSpace"].as_u64().unwrap_or(0);
        if space != 0 {
            continue;
        }
        let reg = param["value"]["ShaderRegister"]
            .as_u64()
            .unwrap_or(u64::MAX) as u32;
        if let Some(arg) = args.get(idx.to_string()) {
            let res = arg["value"]["resource"].as_i64().unwrap_or(0);
            let off = arg["value"]["offset"].as_u64().unwrap_or(0);
            out.insert((ty == 4, reg), (res, off));
        }
    }
    out
}

/// Checks whether `range_snaps` (captured `(start, end, blob_key)` rows from `d12_range_snapshots`) completely
/// covers `[start, end)`. If fully covered, inspects the covering blob slices (capped at 1 MiB) and returns
/// `Some("captured-nonzero")`, `Some("captured-zero")`, or `Some(uncaptured_label)` on blob read failure.
/// Returns `None` when `[start, end)` is uncovered or only partially covered.
fn classify_from_range_snapshots(
    c: &Capture,
    range_snaps: &[(u64, u64, String)],
    start: u64,
    end: u64,
    uncaptured_label: &'static str,
) -> Option<&'static str> {
    if start >= end || range_snaps.is_empty() {
        return None;
    }
    let mut hits: Vec<(u64, u64, u64, &str)> = Vec::new();
    for (r0, r1, key) in range_snaps {
        let lo = start.max(*r0);
        let hi = end.min(*r1);
        if lo < hi {
            hits.push((lo, hi, *r0, key.as_str()));
        }
    }
    if hits.is_empty() {
        return None;
    }
    hits.sort_by_key(|&(lo, hi, _, _)| (lo, std::cmp::Reverse(hi)));
    // Verify merged coverage spans the entire `[start, end)` without gaps.
    let mut cursor = start;
    for &(lo, hi, _, _) in &hits {
        if lo > cursor {
            return None;
        }
        cursor = cursor.max(hi);
    }
    if cursor < end {
        return None;
    }
    // Check all covering snapshots (e.g. `start` + `draw` phases): if any covering slice has non-zero bytes,
    // report `captured-nonzero`.
    let mut budget = 1u64 << 20;
    let mut saw_read = false;
    for (lo, hi, r0, key) in hits {
        if budget == 0 {
            break;
        }
        let check_len = (hi - lo).min(budget);
        match c.blobs.read(key, lo - r0, Some(check_len)) {
            Ok(bytes) => {
                saw_read = true;
                if bytes.iter().any(|&b| b != 0) {
                    return Some("captured-nonzero");
                }
                budget = budget.saturating_sub(check_len);
            }
            Err(_) => return Some(uncaptured_label),
        }
    }
    Some(if saw_read {
        "captured-zero"
    } else {
        uncaptured_label
    })
}

/// Classifies traced `(draw, event, source, resource, start, end)` byte ranges against tile tables and
/// first-use/upload blobs so replay knows which ranges can be pulled vs flagged as uncaptured/unmapped.
fn classify_raw_loads(
    c: &Capture,
    rows: &[(i64, i64, String, i64, u64, u64)],
) -> Vec<TracedRawLoad> {
    const TILE_BYTES: u64 = 65_536;
    let mut content_cache: HashMap<i64, (Option<String>, Option<String>)> = HashMap::new();
    let mut reserved_tiles_cache: HashMap<i64, Option<BTreeSet<u32>>> = HashMap::new();
    let mut range_snaps_cache: HashMap<i64, Vec<(u64, u64, String)>> = HashMap::new();
    let mut upload_ranges_cache: HashMap<i64, Vec<(u64, u64)>> = HashMap::new();
    let mut out = Vec::with_capacity(rows.len());
    for (draw, event, source, resource, start, end) in rows {
        let resource = *resource;
        let start = *start;
        let end = (*end).max(start);
        let tile_start = (start / TILE_BYTES) as u32;
        let tile_end = (end.saturating_sub(1) / TILE_BYTES) as u32 + 1;
        let status = if resource <= 0 {
            "uncaptured"
        } else {
            let mapped_tiles = reserved_tiles_cache.entry(resource).or_insert_with(|| {
                if !c.has_table("d12_tile_pages") {
                    return None;
                }
                let pj: Option<String> = c
                    .row(
                        "SELECT pages_json FROM d12_tile_pages WHERE resource = ?1",
                        [resource],
                        |r| r.get(0),
                    )
                    .flatten();
                let pj = pj?;
                let mut set = BTreeSet::new();
                if let Ok(serde_json::Value::Array(runs)) =
                    serde_json::from_str::<serde_json::Value>(&pj)
                {
                    for run in runs {
                        if let Some(a) = run.as_array()
                            && a.len() >= 2
                            && let (Some(t0), Some(cnt)) = (a[0].as_u64(), a[1].as_u64())
                        {
                            for k in 0..cnt {
                                set.insert((t0 + k) as u32);
                            }
                        }
                    }
                }
                Some(set)
            });
            let any_mapped = match mapped_tiles {
                Some(set) => (tile_start..tile_end).any(|t| set.contains(&t)),
                None => true,
            };
            if !any_mapped {
                "unmapped"
            } else {
                let (key, src) = content_cache.entry(resource).or_insert_with(|| {
                    c.row(
                        "SELECT content, content_source FROM resources WHERE id = ?1",
                        [resource],
                        |r| {
                            Ok((
                                r.get::<_, Option<String>>(0)?,
                                r.get::<_, Option<String>>(1)?,
                            ))
                        },
                    )
                    .unwrap_or((None, None))
                });
                let range_snaps = range_snaps_cache.entry(resource).or_insert_with(|| {
                    if !c.has_table("d12_range_snapshots") {
                        return Vec::new();
                    }
                    c.rows(
                        "SELECT offset, bytes, blob FROM d12_range_snapshots \
                         WHERE resource = ?1 AND blob IS NOT NULL",
                        [resource],
                        |r| {
                            let off = r.get::<_, i64>(0)? as u64;
                            let len = r.get::<_, i64>(1)? as u64;
                            Ok((off, off.saturating_add(len), r.get::<_, String>(2)?))
                        },
                    )
                });
                let is_range_only = src.as_deref() == Some("range-snapshot");
                let uncaptured_label = if is_range_only {
                    "uncaptured-range-snapshot"
                } else {
                    "uncaptured"
                };
                if is_range_only {
                    if let Some(st) =
                        classify_from_range_snapshots(c, range_snaps, start, end, uncaptured_label)
                    {
                        st
                    } else if range_snaps.is_empty()
                        && let Some(blob_key) = key.as_deref()
                        && let Ok(Some((covered, _))) =
                            c.blobs.piece_coverage(blob_key, start, end - start)
                        && covered == end - start
                    {
                        let check_len = (end - start).min(1 << 20);
                        match c.blobs.read(blob_key, start, Some(check_len)) {
                            Ok(bytes) if bytes.iter().any(|&b| b != 0) => "captured-nonzero",
                            Ok(_) => "captured-zero",
                            Err(_) => uncaptured_label,
                        }
                    } else {
                        let uploads = upload_ranges_cache.entry(resource).or_insert_with(|| {
                            if !c.has_table("d12_upload_versions") {
                                return Vec::new();
                            }
                            c.rows(
                                "SELECT content_json FROM d12_upload_versions WHERE resource = ?1",
                                [resource],
                                |r| r.get::<_, String>(0),
                            )
                            .into_iter()
                            .filter_map(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                            .map(|v| {
                                let off = v["offset"].as_u64().unwrap_or(0);
                                let sz = v["size"].as_u64().unwrap_or(0);
                                (off, off.saturating_add(sz))
                            })
                            .collect()
                        });
                        if uploads.iter().any(|&(u0, u1)| u0 < end && u1 > start) {
                            "captured-upload"
                        } else {
                            uncaptured_label
                        }
                    }
                } else if let Some(blob_key) = key.as_deref() {
                    let check_len = (end - start).min(1 << 20);
                    match c.blobs.read(blob_key, start, Some(check_len)) {
                        Ok(bytes) if bytes.iter().any(|&b| b != 0) => "captured-nonzero",
                        Ok(_) => "captured-zero",
                        Err(_) => "uncaptured",
                    }
                } else if let Some(st) =
                    classify_from_range_snapshots(c, range_snaps, start, end, "uncaptured")
                {
                    st
                } else {
                    let uploads = upload_ranges_cache.entry(resource).or_insert_with(|| {
                        if !c.has_table("d12_upload_versions") {
                            return Vec::new();
                        }
                        c.rows(
                            "SELECT content_json FROM d12_upload_versions WHERE resource = ?1",
                            [resource],
                            |r| r.get::<_, String>(0),
                        )
                        .into_iter()
                        .filter_map(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                        .map(|v| {
                            let off = v["offset"].as_u64().unwrap_or(0);
                            let sz = v["size"].as_u64().unwrap_or(0);
                            (off, off.saturating_add(sz))
                        })
                        .collect()
                    });
                    if uploads.iter().any(|&(u0, u1)| u0 < end && u1 > start) {
                        "captured-upload"
                    } else {
                        "uncaptured"
                    }
                }
            }
        };
        out.push(TracedRawLoad {
            draw: *draw as u64,
            event: *event as u64,
            source: source.clone(),
            resource: resource.max(0) as u64,
            start,
            end,
            tile_start,
            tile_end,
            status,
        });
    }
    out
}

/// Resolves `--include-bindless <SPEC>` items (`res:1,2,3` or `slots:10,20..30`) into resource IDs to force into
/// `plan.resources` even when `content IS NULL`.
pub fn resolve_include_bindless(c: &Capture, specs: &[String]) -> Result<BTreeSet<i64>, String> {
    let mut out = BTreeSet::new();
    for spec in specs {
        if let Some(rest) = spec.strip_prefix("res:") {
            for tok in rest.split(',').filter(|s| !s.is_empty()) {
                let id: i64 = tok.strip_prefix('#').unwrap_or(tok).parse().map_err(|_| {
                    format!("--include-bindless {spec:?}: invalid resource id {tok:?}")
                })?;
                out.insert(id);
            }
        } else if let Some(rest) = spec.strip_prefix("slots:") {
            let mut want_slots = BTreeSet::new();
            for tok in rest.split(',').filter(|s| !s.is_empty()) {
                if let Some((a, b)) = tok.split_once("..") {
                    let lo: i64 = a
                        .parse()
                        .map_err(|_| format!("--include-bindless {spec:?}: bad range {tok:?}"))?;
                    let hi: i64 = b
                        .parse()
                        .map_err(|_| format!("--include-bindless {spec:?}: bad range {tok:?}"))?;
                    for s in lo..=hi {
                        want_slots.insert(s);
                    }
                } else {
                    let s: i64 = tok.parse().map_err(|_| {
                        format!("--include-bindless {spec:?}: invalid slot {tok:?}")
                    })?;
                    want_slots.insert(s);
                }
            }
            for (slot, res) in c.rows(
                "SELECT slot, resource FROM d12_descriptor_versions WHERE resource IS NOT NULL AND resource > 0",
                [],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
            ) {
                if want_slots.contains(&slot) {
                    out.insert(res);
                }
            }
        } else {
            return Err(format!(
                "--include-bindless {spec:?}: expected `res:ID,...` or `slots:S,A..B,...`"
            ));
        }
    }
    Ok(out)
}

/// Outcome of validating the unmodified baseline replay against the capture's saved RT/depth pixels.
#[derive(Debug, Default)]
struct SelfCheck {
    checked: usize,
    matched: usize,
    differed: usize,
    details: Vec<(String, bool, String)>,
}

impl SelfCheck {
    fn evaluate(
        &mut self,
        name: &str,
        format: u32,
        sub: &occam_d3d_capture::layout::Sub,
        game: &[u8],
        replayed: &[u8],
    ) {
        let diff = compare(format, sub, game, replayed);
        let ok = diff.differ == 0;
        self.checked += 1;
        if ok {
            self.matched += 1;
        } else {
            self.differed += 1;
        }
        self.details.push((name.to_string(), ok, diff.to_string()));
    }

    fn verify_strict(&self, draw: i64) -> Result<(), String> {
        if self.checked == 0 {
            return Err(format!(
                "self-check failed: no saved RT/depth targets for draw {draw} in capture"
            ));
        }
        if self.differed > 0 {
            let bad: Vec<String> = self
                .details
                .iter()
                .filter(|(_, ok, _)| !*ok)
                .map(|(n, _, d)| format!("{n}: {d}"))
                .collect();
            return Err(format!(
                "self-check failed before diffing ({} of {} saved targets differ): {}",
                self.differed,
                self.checked,
                bad.join("; ")
            ));
        }
        Ok(())
    }
}

/// The shader a rule names, by its hash or the start of it, among the capture's shaders of that stage: a hash that
/// names none of them, or more than one, is an error rather than a rule that never applies.
fn shader_named(c: &Capture, stage: usize, hash: &str) -> Result<u128, String> {
    let name = rules::STAGES[stage];
    if hash.is_empty() || !hash.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err(format!("{hash:?} is not a hex hash"));
    }
    let found: Vec<String> = c.rows(
        "SELECT hash FROM shaders WHERE stage = ?1 AND hash LIKE ?2 || '%' ORDER BY hash LIMIT 3",
        (name, hash.to_ascii_lowercase()),
        |r| r.get(0),
    );
    match found.as_slice() {
        [one] => u128::from_str_radix(one, 16).map_err(|_| format!("{one:?} is not a hex hash")),
        [] => Err(format!("the capture has no {name} shader {hash}")),
        [a, b, ..] => Err(format!(
            "{name}={hash} names more than one shader ({a}, {b}): give more of the hash"
        )),
    }
}

pub fn replay(c: &Capture, draw: i64, o: &Options) -> Result<(), String> {
    let target: i64 = c
        .row("SELECT event FROM draws WHERE n = ?1", [draw], |r| r.get(0))
        .ok_or_else(|| format!("no draw {draw}"))?;
    let parsed = parse_rules(c, &o.rules, o.rules_file.as_deref())?;
    let readbacks_after: Vec<ReadbackSpec> = o
        .readback
        .iter()
        .map(|s| parse_readback(c, s))
        .collect::<Result<_, _>>()?;
    let readbacks_before: Vec<ReadbackSpec> = o
        .readback_before
        .iter()
        .map(|s| parse_readback(c, s))
        .collect::<Result<_, _>>()?;
    let mut plan = plan_scoped(c, target, o.mode, o.from_event, o.only_list);
    if !o.include_bindless.is_empty() {
        let extra = resolve_include_bindless(c, &o.include_bindless)?;
        if !extra.is_empty() {
            out!(
                "  include-bindless: added {} resource(s) to replay plan",
                extra.len()
            );
            plan.resources.extend(extra);
        }
    }
    // Ensure any resources referenced by replay state/API rules or explicit readbacks are created (before any
    // `--trace-bindless` prepass so seeded/mapped/aliased resources are live during bindless discovery too).
    for rule in &parsed {
        for r in rule.referenced_resources() {
            plan.resources.insert(r);
        }
    }
    for rb in readbacks_after.iter().chain(&readbacks_before) {
        plan.resources.insert(rb.resource);
    }
    if o.trace_bindless || o.trace_raw_loads {
        let t_trace = std::time::Instant::now();
        let TraceOutput {
            bindless: traced,
            raw_loads,
            warnings: trace_warnings,
        } = trace_bindless_with_raw_loads(
            c,
            &plan,
            &parsed,
            o.warp,
            o.validation,
            o.trace_raw_loads,
        )?;
        let mut added = 0usize;
        if o.trace_bindless {
            for u in &traced {
                if u.resource > 0 && plan.resources.insert(u.resource as i64) {
                    added += 1;
                }
            }
            out!(
                "  bindless trace: {} hit(s) across {} unique slot(s) in {:.2} s -> added {} resource(s) to replay plan",
                traced.len(),
                traced
                    .iter()
                    .map(|u| (u.heap, u.slot))
                    .collect::<BTreeSet<_>>()
                    .len(),
                t_trace.elapsed().as_secs_f64(),
                added
            );
        }
        if o.trace_raw_loads {
            let mut tiles_added = 0usize;
            let mut missing_ranges = 0usize;
            for r in &raw_loads {
                if r.resource > 0 {
                    plan.resources.insert(r.resource as i64);
                    let entry = plan.extra_tiles.entry(r.resource as i64).or_default();
                    for t in r.tile_start..r.tile_end {
                        if entry.insert(t) {
                            tiles_added += 1;
                        }
                    }
                }
                if r.status.starts_with("uncaptured") || r.status == "unmapped" {
                    missing_ranges += 1;
                }
            }
            out!(
                "  raw-load trace: {} range(s) ({} 64 KiB tile(s) materialized for sparse buffers, {} uncaptured/unmapped) in {:.2} s",
                raw_loads.len(),
                tiles_added,
                missing_ranges,
                t_trace.elapsed().as_secs_f64()
            );
            for r in &raw_loads {
                if o.log_missing_reads
                    && (r.status.starts_with("uncaptured") || r.status == "unmapped")
                {
                    out!(
                        "  missing-read: draw {} event {} ({}) rawBufferLoad reads {} #{} {:#x}..{:#x} (tiles {}..{})",
                        r.draw,
                        r.event,
                        r.source,
                        r.status,
                        r.resource,
                        r.start,
                        r.end,
                        r.tile_start,
                        r.tile_end
                    );
                } else {
                    out!(
                        "  raw-load: draw {} event {} {} -> #{} {:#x}..{:#x} (tiles {}..{}) [{}]",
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
        }
        for w in trace_warnings {
            out!("  trace warning: {w}");
        }
    }
    if let Some(spec) = &o.buffer_probe {
        let rb = parse_readback(c, spec)?;
        let (start, end) = rb.range.ok_or(
            "expected --buffer-probe RESOURCE:START..END (decimal byte offsets, end excluded)",
        )?;
        let resource = rb.resource;
        plan.resources.insert(resource);
        if plan.events.pop() != Some(target) {
            return Err(format!(
                "draw {draw} event {target} is not at end of replay plan"
            ));
        }
        plan.until = Some(target);
        std::fs::create_dir_all(&o.out).map_err(|e| e.to_string())?;
        let warnings = run_configured(
            c,
            &plan,
            &parsed,
            o.warp,
            o.validation,
            o.missing_fill,
            o.log_missing_reads,
            |_, _| Ok(()),
            |b| {
                let before = b.read_bytes(resource, start, end - start)?;
                std::fs::write(o.out.join("before.bin"), &before).map_err(|e| e.to_string())?;
                b.run(c, target, &parsed)?;
                let after = b.read_bytes(resource, start, end - start)?;
                std::fs::write(o.out.join("after.bin"), &after).map_err(|e| e.to_string())?;
                let changed = before.iter().zip(&after).filter(|(a, b)| a != b).count();
                out!(
                    "draw {draw} event {target}: {changed} of {} bytes changed in #{resource} {start}..{end}",
                    after.len()
                );
                Ok(())
            },
        )?;
        for warning in warnings {
            out!("warning: {warning}");
        }
        return Ok(());
    }
    let bytes: u64 = plan
        .resources
        .iter()
        .filter_map(|&id| shape(c, id))
        .map(|s| s.bytes)
        .sum();
    out!(
        "replaying draw {draw} (event {target}): {} events, {} resources ({}){}",
        plan.events.len(),
        plan.resources.len(),
        mib(bytes),
        if o.warp { " on WARP" } else { "" }
    );
    if o.mode == Mode::Draw {
        let earlier: Vec<i64> = c.rows(
            "SELECT DISTINCT resource FROM event_resources WHERE access = 'write' AND event < ?1",
            [target],
            |r| r.get(0),
        );
        let stale: Vec<String> = plan
            .resources
            .iter()
            .filter(|r| earlier.contains(r))
            .map(|r| format!("#{r}"))
            .collect();
        if !stale.is_empty() {
            out!(
                "  note: {} were written earlier in the frame; this draw sees them as the frame began",
                stale.join(" ")
            );
        }
    }
    let all_outs = outputs(c, draw);
    if all_outs.is_empty() && readbacks_after.is_empty() && readbacks_before.is_empty() {
        return Err(format!("draw {draw} has no targets or UAVs to show"));
    }
    // Giant global heap UAV buffers (e.g. 4 GiB reserved pools) are skipped from full-buffer .bin dumps;
    // use --buffer-probe RESOURCE:START..END or --readback RESOURCE:START..END to inspect a range of them.
    const MAX_UAV_DUMP_BYTES: u64 = 64 << 20;
    let mut outs = Vec::new();
    let mut skipped_uavs = Vec::new();
    for output in all_outs {
        let too_big = shape(c, output.resource)
            .is_some_and(|s| s.kind == "buffer" && s.bytes > MAX_UAV_DUMP_BYTES);
        if too_big {
            skipped_uavs.push(output);
        } else {
            outs.push(output);
        }
    }
    std::fs::create_dir_all(&o.out).map_err(|e| format!("{}: {e}", o.out.display()))?;
    // Helper that executes `plan` with `rules`, reading `outs`, `readbacks_before` (right before `target`),
    // and `readbacks_after` (after `target`).
    type ReadbackList = Vec<(ReadbackSpec, Vec<u8>)>;
    type PassOut = (ResourceBytes, ReadbackList, ReadbackList, Vec<String>);
    let run_pass = |pass_rules: &[Rule]| -> Result<PassOut, String> {
        let mut results = HashMap::new();
        let mut pre_reads: Vec<(ReadbackSpec, Vec<u8>)> = Vec::new();
        let mut post_reads: Vec<(ReadbackSpec, Vec<u8>)> = Vec::new();
        if readbacks_before.is_empty() {
            let w = run_configured(
                c,
                &plan,
                pass_rules,
                o.warp,
                o.validation,
                o.missing_fill,
                o.log_missing_reads,
                |_, _| Ok(()),
                |b| {
                    for out_spec in &outs {
                        if let std::collections::hash_map::Entry::Vacant(e) =
                            results.entry(out_spec.resource)
                        {
                            e.insert(b.read(out_spec.resource)?);
                        }
                    }
                    for rb in &readbacks_after {
                        let data = match rb.range {
                            Some((s, e)) => b.read_bytes(rb.resource, s, e - s)?,
                            None => b.read(rb.resource)?,
                        };
                        post_reads.push((rb.clone(), data));
                    }
                    Ok(())
                },
            )?;
            Ok((results, pre_reads, post_reads, w))
        } else {
            let mut pre_plan = Plan {
                events: plan.events.clone(),
                resources: plan.resources.clone(),
                written_before_target: plan.written_before_target.clone(),
                until: Some(target),
                skipped_empty_heap: plan.skipped_empty_heap,
                extra_tiles: plan.extra_tiles.clone(),
            };
            let has_target = pre_plan.events.last() == Some(&target);
            if has_target {
                pre_plan.events.pop();
            }
            let w = run_configured(
                c,
                &pre_plan,
                pass_rules,
                o.warp,
                o.validation,
                o.missing_fill,
                o.log_missing_reads,
                |_, _| Ok(()),
                |b| {
                    for rb in &readbacks_before {
                        let data = match rb.range {
                            Some((s, e)) => b.read_bytes(rb.resource, s, e - s)?,
                            None => b.read(rb.resource)?,
                        };
                        pre_reads.push((rb.clone(), data));
                    }
                    if has_target
                        && !pass_rules.iter().any(|r| {
                            matches!(r.action, rules::Action::SkipEvent { start, end } if target >= start && target <= end)
                        })
                    {
                        b.run(c, target, pass_rules)?;
                    }
                    for out_spec in &outs {
                        if let std::collections::hash_map::Entry::Vacant(e) =
                            results.entry(out_spec.resource)
                        {
                            e.insert(b.read(out_spec.resource)?);
                        }
                    }
                    for rb in &readbacks_after {
                        let data = match rb.range {
                            Some((s, e)) => b.read_bytes(rb.resource, s, e - s)?,
                            None => b.read(rb.resource)?,
                        };
                        post_reads.push((rb.clone(), data));
                    }
                    Ok(())
                },
            )?;
            Ok((results, pre_reads, post_reads, w))
        }
    };
    let t = std::time::Instant::now();
    let (base, base_pre, base_post, warnings) = run_pass(&[])?;
    out!("  replayed in {:.2} s", t.elapsed().as_secs_f64());
    for w in &warnings {
        out!("  warning: {w}");
    }
    // Pixel self-check: validate unmodified baseline replay against the capture's saved RT/depth targets BEFORE
    // applying rules or generating diffs.
    let captured: HashMap<String, String> = c
        .rows(
            "SELECT target, blob FROM targets WHERE draw = ?1 AND blob IS NOT NULL",
            [draw],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .into_iter()
        .collect();
    let mut self_check = SelfCheck::default();
    for output in &outs {
        let Some(s) = shape(c, output.resource) else {
            continue;
        };
        if s.kind == "buffer" {
            continue;
        }
        let Some((now, x)) = plane_of(&s, &base[&output.resource], output.sub, output.z) else {
            continue;
        };
        let fmt = format::readable(s.format);
        if let Some(key) = captured.get(&output.name)
            && let Ok(game) = c.blob(key)
        {
            self_check.evaluate(&output.name, fmt, &x, &game, now);
        }
    }
    if self_check.checked == 0 {
        out!("  self-check: skipped (no saved targets for draw {draw} in capture)");
    } else if self_check.differed == 0 {
        out!(
            "  self-check: PASS ({}/{} saved targets identical to capture)",
            self_check.matched,
            self_check.checked
        );
    } else {
        out!(
            "  self-check: FAIL ({} of {} saved targets differ from capture)",
            self_check.differed,
            self_check.checked
        );
        for (name, ok, detail) in &self_check.details {
            if !ok {
                out!("    self-check {name}: {detail}");
            }
        }
        if !parsed.is_empty() && !o.strict_self_check {
            out!(
                "  warning: baseline replay differs from saved capture pixels; rule diff may not isolate the rule \
                 alone (pass --strict-self-check to abort before diffing)"
            );
        }
    }
    if o.strict_self_check {
        self_check.verify_strict(draw)?;
    }
    let edited = if parsed.is_empty() {
        None
    } else {
        let (after, rules_pre, rules_post, rule_warnings) = run_pass(&parsed)?;
        for w in &rule_warnings {
            if !warnings.contains(w) {
                out!("  rule warning: {w}");
            }
        }
        Some((after, rules_pre, rules_post))
    };
    for output in &skipped_uavs {
        if let Some(s) = shape(c, output.resource) {
            out!(
                "{}: {s} (skipped full buffer dump > {}; use --buffer-probe {}:START..END)",
                output.name,
                mib(MAX_UAV_DUMP_BYTES),
                output.resource
            );
        }
    }
    let mut written_pngs: Vec<(String, PathBuf)> = Vec::new();
    for output in &outs {
        let s = shape(c, output.resource).ok_or("resource vanished")?;
        let suffix = if edited.is_some() { ".recorded" } else { "" };
        let path = write_output(
            &o.out,
            &format!("{}{suffix}", output.name),
            &s,
            &base[&output.resource],
            output,
            o.range,
        )?;
        out!("{}: {s} -> {}", output.name, path.display());
        if s.kind == "buffer" {
            continue;
        }
        if edited.is_none() {
            written_pngs.push((output.name.clone(), path.clone()));
        }
        let Some((now, x)) = plane_of(&s, &base[&output.resource], output.sub, output.z) else {
            continue;
        };
        let fmt = format::readable(s.format);
        if let Some(key) = captured.get(&output.name)
            && let Ok(game) = c.blob(key)
        {
            out!("  against the game's: {}", compare(fmt, &x, &game, now));
        }
        if let Some((after, _, _)) = &edited {
            let Some((then, _)) = plane_of(&s, &after[&output.resource], output.sub, output.z)
            else {
                continue;
            };
            let p = write_output(
                &o.out,
                &format!("{}.rules", output.name),
                &s,
                &after[&output.resource],
                output,
                o.range,
            )?;
            written_pngs.push((output.name.clone(), p.clone()));
            let d = o.out.join(format!("{}.diff.png", output.name));
            diff_png(&d, fmt, &x, now, then, o.range)?;
            out!(
                "  with the rules: {} -> {}, {}",
                compare(fmt, &x, now, then),
                p.display(),
                d.display()
            );
        }
    }
    // Write explicit `--readback-before` and `--readback` outputs (supports bindless UAV textures & buffer ranges).
    let write_rb_set = |tag: &str,
                        base_list: &[(ReadbackSpec, Vec<u8>)],
                        rules_list: Option<&[(ReadbackSpec, Vec<u8>)]>,
                        pngs: &mut Vec<(String, PathBuf)>|
     -> Result<(), String> {
        for (idx, (rb, bytes)) in base_list.iter().enumerate() {
            let s = shape(c, rb.resource).ok_or("resource vanished")?;
            let stem = match rb.range {
                Some((start, end)) => format!("readback-{tag}-r{}-{start}_{end}", rb.resource),
                None => format!("readback-{tag}-r{}", rb.resource),
            };
            let suffix = if rules_list.is_some() {
                ".recorded"
            } else {
                ""
            };
            let bin_path = o.out.join(format!("{stem}{suffix}.bin"));
            std::fs::write(&bin_path, bytes).map_err(|e| format!("{}: {e}", bin_path.display()))?;
            let mut png_written = None;
            if rb.range.is_none()
                && s.kind != "buffer"
                && let Some((plane, x)) = plane_of(&s, bytes, Some(0), 0)
                && let Ok(img) = texels::decode(
                    format::readable(s.format),
                    x.width,
                    x.height,
                    &plane[..x.slice_bytes() as usize],
                )
            {
                let p = o.out.join(format!("{stem}{suffix}.png"));
                png(&p, x.width, x.height, &img.rgba8(o.range))?;
                png_written = Some(p);
            }
            if let Some(p) = &png_written {
                out!(
                    "readback ({tag}) #{}: {s} -> {}, {}",
                    rb.resource,
                    bin_path.display(),
                    p.display()
                );
                if rules_list.is_none() {
                    pngs.push((stem.clone(), p.clone()));
                }
            } else {
                out!(
                    "readback ({tag}) #{}: {} bytes -> {}",
                    rb.resource,
                    bytes.len(),
                    bin_path.display()
                );
            }
            if let Some((_, rbytes)) = rules_list.and_then(|list| list.get(idx)) {
                let rbin = o.out.join(format!("{stem}.rules.bin"));
                std::fs::write(&rbin, rbytes).map_err(|e| format!("{}: {e}", rbin.display()))?;
                let changed = bytes.iter().zip(rbytes).filter(|(a, b)| a != b).count();
                out!(
                    "  readback ({tag}) #{} with rules: {changed} of {} bytes differ -> {}",
                    rb.resource,
                    rbytes.len(),
                    rbin.display()
                );
                if rb.range.is_none()
                    && s.kind != "buffer"
                    && let (Some((a_p, x)), Some((b_p, _))) = (
                        plane_of(&s, bytes, Some(0), 0),
                        plane_of(&s, rbytes, Some(0), 0),
                    )
                {
                    let fmt = format::readable(s.format);
                    if let Ok(img) =
                        texels::decode(fmt, x.width, x.height, &b_p[..x.slice_bytes() as usize])
                    {
                        let rp = o.out.join(format!("{stem}.rules.png"));
                        let dp = o.out.join(format!("{stem}.diff.png"));
                        png(&rp, x.width, x.height, &img.rgba8(o.range))?;
                        diff_png(&dp, fmt, &x, a_p, b_p, o.range)?;
                        pngs.push((stem.clone(), rp.clone()));
                        out!(
                            "  readback ({tag}) #{} image diff: {} -> {}, {}",
                            rb.resource,
                            compare(fmt, &x, a_p, b_p),
                            rp.display(),
                            dp.display()
                        );
                    }
                }
            }
        }
        Ok(())
    };
    write_rb_set(
        "before",
        &base_pre,
        edited.as_ref().map(|(_, pre, _)| pre.as_slice()),
        &mut written_pngs,
    )?;
    write_rb_set(
        "after",
        &base_post,
        edited.as_ref().map(|(_, _, post)| post.as_slice()),
        &mut written_pngs,
    )?;
    // Optional A/B pixel diff against another replay output directory or reference PNG file (`--compare-to`).
    if let Some(ref_target) = &o.compare_to {
        for (name, cur_png) in &written_pngs {
            let ref_png = if ref_target.is_dir() {
                let candidates = [
                    ref_target.join(format!("{name}.rules.png")),
                    ref_target.join(format!("{name}.png")),
                    ref_target.join(format!("{name}.recorded.png")),
                ];
                let Some(found) = candidates.into_iter().find(|p| p.exists()) else {
                    continue;
                };
                found
            } else {
                ref_target.clone()
            };
            let diff_path = o.out.join(format!("{name}.ab-diff.png"));
            let summary = compare_pngs(&ref_png, cur_png, &diff_path)?;
            out!("  A/B diff ({name} vs {}): {summary}", ref_png.display());
        }
    }
    Ok(())
}

/// Gaps that are checks the capture could not make or keep (targets or outputs not read back, a command list's earlier
/// executions, the CPU's memory), not inputs the replay lacks: shown, but they leave the proof complete.
const CHECKS: &str = "'evidence', 'targets', 'outputs', 'memory', 'd3d12-targets', 'd3d12-results'";
/// Gaps that say what is not known of the machine the frame ran on (a probe failed): neither a check nor a want of
/// what the replay needs, so verify notes them.
const NOTED: &str = "'environment'";

/// Replays the whole frame and compares every target the capture read back with the replay's at the same point. Fails
/// unless every target compared is identical and nothing kept the capture or the replay from being complete.
/// With `keep`, each output and target that differs is written there: the replay's and the game's bytes
/// (`event-<seq>-<resource>.{replay,game}.bin`, `draw-<n>-<target>.{replay,game}.bin`), and for a target its two
/// pictures and where they differ (`.replay.png`, `.game.png`, `.diff.png`). Each run is a row of the capture's
/// `verifications`: when, its flags, the machine it replayed on and its result.
pub fn verify(
    c: &Capture,
    warp: bool,
    debug: bool,
    limit: Option<i64>,
    draw: Option<(i64, Mode)>,
    keep: Option<&Path>,
    report_to: Option<&Path>,
) -> Result<(), String> {
    let mut report = Report::default();
    let result = verified(c, warp, debug, limit, draw, keep, &mut report);
    report.ok = result.is_ok();
    report.result = match &result {
        Ok(line) | Err(line) => line.clone(),
    };
    if let Some(path) = report_to {
        let json = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        std::fs::write(path, json).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    let replayed = report.environment.clone();
    let flags = match draw {
        Some((n, mode)) => serde_json::json!({
            "warp": warp,
            "debug": debug,
            "limit": limit,
            "draw": n,
            "mode": format!("{mode:?}").to_ascii_lowercase(),
        }),
        None => serde_json::json!({"warp": warp, "debug": debug, "limit": limit}),
    };
    let verification = occam_d3d_capture::db::Verification {
        time: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
        occam: env!("CARGO_PKG_VERSION").into(),
        flags,
        environment: replayed,
        ok: result.is_ok(),
        result: match &result {
            Ok(line) | Err(line) => line.clone(),
        },
    };
    if let Err(e) = occam_d3d_capture::db::verification(&c.path, &verification) {
        out!("note: this verification is not recorded in the capture: {e}");
    }
    out!("{}", result?);
    Ok(())
}

/// [`verify`]'s replay and comparisons: its last line, `verified: …` or why not. `report` gets each comparison, what
/// keeps the capture from being complete, and the machine the replay ran on once it has made its device.
fn verified(
    c: &Capture,
    warp: bool,
    debug: bool,
    limit: Option<i64>,
    draw: Option<(i64, Mode)>,
    keep: Option<&Path>,
    report: &mut Report,
) -> Result<String, String> {
    if let Some(dir) = keep {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let started = std::time::Instant::now();
    let plan = match draw {
        Some((n, mode)) => {
            let target: i64 = c
                .row("SELECT event FROM draws WHERE n = ?1", [n], |r| r.get(0))
                .ok_or_else(|| format!("no draw {n}"))?;
            plan(c, target, mode)
        }
        None => {
            let last: i64 = c
                .row("SELECT max(seq) FROM events", [], |r| {
                    r.get::<_, Option<i64>>(0)
                })
                .flatten()
                .ok_or_else(|| {
                    let gaps: Vec<String> = c.rows(
                        "SELECT what, coalesce(detail, ''), count FROM gaps ORDER BY what, detail",
                        [],
                        |r| {
                            Ok(format!(
                                "capture gap: {} {} ({}x)",
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, i64>(2)?
                            ))
                        },
                    );
                    if gaps.is_empty() {
                        "the capture has no events".to_string()
                    } else {
                        format!("the capture has no events; {}", gaps.join("; "))
                    }
                })?;
            plan(c, last, Mode::Frame)
        }
    };
    let planned = started.elapsed();
    let plan_events: HashSet<i64> = plan.events.iter().copied().collect();
    // Each target is compared after the event it was read after (in captures from before that was recorded, its draw).
    let has_event = c
        .row(
            "SELECT count(*) FROM pragma_table_info('targets') WHERE name = 'event'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .is_some_and(|n| n > 0);
    let at = if has_event {
        "coalesce(t.event, d.event)"
    } else {
        "d.event"
    };
    let has_z = c
        .row(
            "SELECT count(*) FROM pragma_table_info('targets') WHERE name = 'z'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .is_some_and(|n| n > 0);
    let z = if has_z { "coalesce(t.z, 0)" } else { "0" };
    let mut checks: Vec<(i64, i64, String, i64, String, i64, u32)> = c.rows(
        &format!(
            "SELECT t.draw, {at} AS at, t.target, t.resource, t.blob, coalesce(t.sub, 0), {z}, d.event FROM targets t \
             JOIN draws d ON d.n = t.draw WHERE t.blob IS NOT NULL AND t.resource IS NOT NULL ORDER BY at"
        ),
        [],
        |r| {
            let draw_n: i64 = r.get(0)?;
            let at_ev: i64 = r.get(1)?;
            let draw_ev: i64 = r.get(7)?;
            // In scoped `--draw` verify, targets are often read at a trailing barrier event just after the draw
            // (outside a single-draw/slice event list); compare them right after the draw's own event instead.
            let check_at = if draw.is_some() && !plan_events.contains(&at_ev) && plan_events.contains(&draw_ev) {
                draw_ev
            } else {
                at_ev
            };
            Ok((
                draw_n,
                check_at,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
            ))
        },
    );
    if draw.is_some() {
        checks.retain(|(_, at, _, resource, _, _, _)| {
            plan_events.contains(at) && plan.resources.contains(resource)
        });
        checks.sort_by_key(|c| c.1);
    }
    out!(
        "replaying {} events over {} resources; {} targets to compare",
        plan.events.len(),
        plan.resources.len(),
        checks.len()
    );
    // GPU-based validation patches the shaders, and patched shaders do not round as the game's did: it runs a pass of
    // its own, for its errors, and the pass that compares runs under the debug layer alone.
    let mut validated = BTreeSet::new();
    if debug && c.meta("api").as_deref() == Some("d3d12") {
        out!(
            "validating: the frame under GPU-based validation, its errors only (its patched shaders round otherwise)"
        );
        let started = std::time::Instant::now();
        run(
            c,
            &plan,
            &[],
            warp,
            Validation::Gpu,
            |_, _| Ok(()),
            |b| {
                validated.extend(b.validation());
                Ok(())
            },
        )?;
        out!(
            "validated in {:.1} s: {} errors",
            started.elapsed().as_secs_f64(),
            validated.len()
        );
    }
    let started = std::time::Instant::now();
    let validation = if debug {
        Validation::Layer
    } else {
        Validation::Off
    };
    let (mut b, _) = made(c, &plan, warp, validation)?;
    out!(
        "planned in {:.1} s; device and resources made in {:.1} s",
        planned.as_secs_f64(),
        started.elapsed().as_secs_f64()
    );
    let environment = b.environment();
    let captured = c.meta("environment").and_then(|e| Environment::parse(&e));
    let ends = ends(captured.as_ref(), &environment);
    report.environment = Some(environment);
    out!("{ends}");
    let written = recorded(c);
    // Draws and dispatches are named by their number, as targets are.
    let numbered: HashMap<i64, (i64, String)> = c
        .rows("SELECT event, n, call FROM draws", [], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                (r.get::<_, i64>(1)?, r.get::<_, String>(2)?),
            ))
        })
        .into_iter()
        .collect();
    let calls: HashMap<i64, String> = c
        .rows("SELECT seq, call FROM events", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .into_iter()
        .collect();
    let mut next = 0;
    let (mut same, mut compared) = (0, 0);
    let (mut settled_same, mut reordered, mut differing) = (0, 0, 0);
    let (mut outputs_same, mut outputs_differing) = (0, 0);
    let (mut clears_same, mut clears_differing) = (0, 0);
    let t = std::time::Instant::now();
    for &seq in &plan.events {
        b.run(c, seq, &[])
            .map_err(|e| format!("event {seq}: {e}"))?;
        let who = numbered.get(&seq).map_or_else(
            || {
                format!(
                    "{} (event {seq})",
                    calls.get(&seq).map_or("unknown", String::as_str)
                )
            },
            |(n, call)| format!("{call} {n} (event {seq})"),
        );
        for out in settle(c, b.as_mut(), &written, seq, true, keep)
            .map_err(|e| format!("event {seq}: {e}"))?
        {
            let resource = out.resource;
            let kind = if out.ordered {
                "ordered"
            } else if numbered.contains_key(&seq) {
                "output"
            } else {
                "clear"
            };
            report.checks.push(Checked {
                key: format!(
                    "output {seq} #{resource} {}",
                    out.sub.map_or(String::new(), |s| s.to_string())
                ),
                kind: kind.into(),
                event: seq,
                what: format!("{who} #{resource}"),
                identical: matches!(
                    out.settled,
                    Settled::Identical | Settled::Reordered { .. } | Settled::Sliced { .. }
                ),
                detail: out.settled.to_string(),
                replay: out.replay.clone(),
            });
            match (out.ordered, out.settled) {
                (true, Settled::Identical) => settled_same += 1,
                (false, Settled::Identical) => {
                    if numbered.contains_key(&seq) {
                        outputs_same += 1;
                    } else {
                        clears_same += 1;
                    }
                }
                (_, settled @ (Settled::Reordered { .. } | Settled::Sliced { .. })) => {
                    reordered += 1;
                    out!("{who} #{resource}: {settled}; going on from the game's");
                }
                (true, Settled::Differs(how)) => {
                    differing += 1;
                    out!(
                        "{who} #{resource}: order-dependent, differs from the game's output in more than order \
                         ({how}); going on from the game's"
                    );
                }
                (false, Settled::Differs(how)) => {
                    if numbered.contains_key(&seq) {
                        outputs_differing += 1;
                    } else {
                        clears_differing += 1;
                    }
                    out!(
                        "{who} #{resource}: wrote other bytes than the game's ({how}); going on from the game's"
                    );
                }
            }
        }
        // Several planes of one resource share a checkpoint; read its canonical bytes only once.
        let mut read = HashMap::new();
        while next < checks.len() && checks[next].1 == seq {
            let (draw, _, name, resource, key, sub, z) = &checks[next];
            next += 1;
            if limit.is_some_and(|l| compared >= l) {
                continue;
            }
            let s = shape(c, *resource).ok_or("resource vanished")?;
            let now = match read.entry(*resource) {
                std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::hash_map::Entry::Vacant(e) => e.insert(b.read(*resource)?),
            };
            let (mine, x) = plane_of(&s, now, Some(*sub as u32), *z).ok_or_else(|| {
                format!("event {seq}: target {name} has no subresource {sub}, plane {z}")
            })?;
            let game = c.blob(key)?;
            if game.len() != mine.len() {
                return Err(format!(
                    "event {seq}: target {name} has {} recorded bytes, expected {}",
                    game.len(),
                    mine.len()
                ));
            }
            let fmt = format::readable(s.format);
            let d = compare(fmt, &x, &game, mine);
            compared += 1;
            if d.differ == 0 {
                same += 1;
            } else if let Some(dir) = keep {
                let file = |ext: &str| dir.join(format!("draw-{draw}-{name}.{ext}"));
                kept(&file("replay.bin"), mine)?;
                kept(&file("game.bin"), &game)?;
                // Pictures only of the formats texels can decode; the bytes are written whatever the format.
                let decode = |bytes| texels::decode(fmt, x.width, x.height, bytes);
                if let (Ok(replay), Ok(theirs)) = (decode(mine), decode(&game)) {
                    let range = Range::parse("auto").expect("auto is a range");
                    png(&file("replay.png"), x.width, x.height, &replay.rgba8(range))?;
                    png(&file("game.png"), x.width, x.height, &theirs.rgba8(range))?;
                    diff_png(&file("diff.png"), fmt, &x, &game, mine, range)?;
                }
            }
            report.checks.push(Checked {
                key: format!("target {draw} {name} {sub} {z}"),
                kind: "target".into(),
                event: seq,
                what: format!("draw {draw} {name} {s}"),
                identical: d.differ == 0,
                detail: d.to_string(),
                replay: occam_d3d_capture::hash::key(mine),
            });
            out!("draw {draw:>5} {name:<6} {s} (event {seq}): {d}");
        }
    }
    out!(
        "{same} of {compared} targets identical; replayed in {:.1} s",
        t.elapsed().as_secs_f64()
    );
    if outputs_same + outputs_differing > 0 {
        out!(
            "what draws and dispatches wrote through UAVs: {outputs_same} identical to the game's, {outputs_differing} \
             different"
        );
    }
    if clears_same + clears_differing > 0 {
        out!("clear outputs: {clears_same} identical to the game's, {clears_differing} different");
    }
    if settled_same + reordered + differing > 0 {
        out!(
            "order-dependent shaders' outputs: {settled_same} identical to the game's, {reordered} the same records in \
             another order or at other offsets, {differing} different"
        );
    }
    // What keeps an identical replay from proving the frame: what the capture could not record, used resources
    // without contents, and events replay could not run as recorded. What order-dependent events wrote is the game's
    // from there on; replay's own output was compared, but no exact comparison of it can hold.
    if differing > 0 {
        out!(
            "not compared: {differing} outputs of order-dependent draws and dispatches that differ from the game's in \
             more than order (the game's were used)"
        );
    }
    for note in c.rows(
        &format!("SELECT what, coalesce(detail, ''), count FROM gaps WHERE what IN ({CHECKS}) ORDER BY what, detail"),
        [],
        |r| {
            Ok(format!(
                "{} {} ({}x)",
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?
            ))
        },
    ) {
        out!("not compared: {note}");
    }
    for note in c.rows(
        &format!(
            "SELECT what, coalesce(detail, ''), count FROM gaps WHERE what IN ({NOTED}) ORDER BY what, detail"
        ),
        [],
        |r| Ok(format!("{} {}", r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
    ) {
        out!("note: capture gap: {note}");
    }
    let mut incomplete: Vec<String> = c.rows(
        &format!(
            "SELECT what, coalesce(detail, ''), count FROM gaps WHERE what NOT IN ({CHECKS}, {NOTED}) ORDER BY what, \
             detail"
        ),
        [],
        |r| {
            Ok(format!(
                "capture gap: {} {} ({}x)",
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?
            ))
        },
    );
    let lacking = lacking(c);
    let missing: Vec<i64> = if draw.is_some() {
        plan.resources
            .iter()
            .copied()
            .filter(|id| lacking.contains(id))
            .collect()
    } else {
        c.rows(
            "SELECT id FROM resources WHERE used = 1 ORDER BY id",
            [],
            |r| r.get(0),
        )
        .into_iter()
        .filter(|id| lacking.contains(id))
        .collect()
    };
    if !missing.is_empty() {
        let named: Vec<String> = missing.iter().take(12).map(|id| format!("#{id}")).collect();
        incomplete.push(format!(
            "{} resources {} have no contents (`resource` says why): {}{}",
            missing.len(),
            if draw.is_some() {
                "this slice used"
            } else {
                "the frame used"
            },
            named.join(" "),
            if missing.len() > named.len() {
                " .."
            } else {
                ""
            }
        ));
    }
    let range_snap_set: HashSet<i64> = c
        .rows(
            "SELECT id FROM resources WHERE content_source = 'range-snapshot'",
            [],
            |r| r.get(0),
        )
        .into_iter()
        .collect();
    let mut partial_range: Vec<i64> = if draw.is_some() {
        plan.resources
            .iter()
            .copied()
            .filter(|id| range_snap_set.contains(id))
            .collect()
    } else {
        c.rows(
            "SELECT id FROM resources WHERE used = 1 ORDER BY id",
            [],
            |r| r.get(0),
        )
        .into_iter()
        .filter(|id| range_snap_set.contains(id))
        .collect()
    };
    partial_range.sort_unstable();
    if !partial_range.is_empty() {
        let named: Vec<String> = partial_range
            .iter()
            .take(12)
            .map(|id| format!("#{id}"))
            .collect();
        incomplete.push(format!(
            "{} resource(s) {} have partial range-snapshot contents only (bytes outside captured ranges are synthesized zeros): {}{}",
            partial_range.len(),
            if draw.is_some() {
                "this slice used"
            } else {
                "the frame used"
            },
            named.join(" "),
            if partial_range.len() > named.len() {
                " .."
            } else {
                ""
            }
        ));
    }
    if plan.skipped_empty_heap > 0 {
        out!(
            "note: skipped {} uncaptured heap-only resources (left as null descriptors)",
            plan.skipped_empty_heap
        );
    }
    incomplete.extend(b.warnings().into_iter().map(|w| format!("replay: {w}")));
    for note in b.notes() {
        out!("note: replay: {note}");
    }
    validated.extend(b.validation());
    incomplete.extend(validated.into_iter().map(|w| format!("replay: {w}")));
    for i in &incomplete {
        out!("incomplete: {i}");
    }
    report.incomplete = incomplete.clone();
    if limit.is_some_and(|l| compared >= l) {
        out!("(stopped after {compared} comparisons: --limit)");
    }
    let mut failed = Vec::new();
    if same < compared {
        failed.push(format!("{} of {compared} targets differ", compared - same));
    }
    if outputs_differing > 0 {
        failed.push(format!(
            "{outputs_differing} of {} outputs of draws and dispatches differ",
            outputs_same + outputs_differing
        ));
    }
    if clears_differing > 0 {
        failed.push(format!("{clears_differing} clear outputs differ"));
    }
    if !failed.is_empty() {
        return Err(format!("{} ({ends})", failed.join("; ")));
    }
    if compared + outputs_same + clears_same + settled_same + reordered == 0 {
        return Err(format!("no target or event output was compared ({ends})"));
    }
    if !incomplete.is_empty() {
        return Err(format!(
            "every target identical, but the capture is incomplete ({} reasons above) ({ends})",
            incomplete.len()
        ));
    }
    Ok(format!(
        "verified: every target and output compared is the game's ({ends})"
    ))
}

/// Where the capture was made (`captured`, its `meta.environment`) and where it is replayed. Bit-exact comparisons
/// hold between the same adapter and driver; another can differ in the last bits (NVIDIA and WARP clear to a
/// fractional UNORM colour differently).
fn ends(captured: Option<&Environment>, replay: &Environment) -> String {
    let at = captured.map_or_else(
        || "an adapter the capture does not record".into(),
        Environment::line,
    );
    let on = replay.line();
    if at == on {
        return format!("captured and replayed on {on}");
    }
    let mut s = format!("captured on {at}; replayed on {on}");
    if let (Some(a), Some(b)) = (captured.and_then(|e| e.adapter.as_ref()), &replay.adapter)
        && (a.vendor, a.device, &a.driver) != (b.vendor, b.device, &b.driver)
    {
        s += " (another adapter or driver than the capture's)";
    }
    s
}

#[cfg(test)]
mod tests {
    use super::{Length, ends, same_records, sliced};
    use occam_d3d_capture::environment::{Adapter, Environment, Os};

    #[test]
    fn both_ends_are_named() {
        let on = |description: &str, driver: Option<&str>| Environment {
            adapter: Some(Adapter {
                description: description.into(),
                vendor: 0x10de,
                device: 0x2c05,
                driver: driver.map(Into::into),
                ..Default::default()
            }),
            os: Some(Os {
                version: "10.0.26200.9711".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let a = on("RTX", Some("32.0.16.1074"));
        assert_eq!(
            ends(Some(&a), &a),
            "captured and replayed on RTX (10de:2c05), driver 32.0.16.1074, Windows 10.0.26200.9711"
        );
        // Another driver is flagged; an end not recorded says so, and why where it is known.
        let b = on("RTX", Some("32.0.16.1100"));
        assert!(ends(Some(&a), &b).ends_with("(another adapter or driver than the capture's)"));
        assert!(
            ends(None, &a)
                .starts_with("captured on an adapter the capture does not record; replayed on RTX")
        );
        let mut lost = on("RTX", None);
        lost.adapter
            .as_mut()
            .unwrap()
            .missing
            .insert("driver".into(), "CheckInterfaceSupport: E_FAIL".into());
        assert_eq!(
            ends(Some(&a), &lost),
            "captured on RTX (10de:2c05), driver 32.0.16.1074, Windows 10.0.26200.9711; replayed on RTX (10de:2c05), \
             driver not recorded (CheckInterfaceSupport: E_FAIL), Windows 10.0.26200.9711 (another adapter or driver \
             than the capture's)"
        );
        let none = Environment {
            missing: [(
                "adapter".to_string(),
                "EnumAdapterByLuid: not found".to_string(),
            )]
            .into(),
            ..Default::default()
        };
        assert!(
            ends(Some(&a), &none)
                .ends_with("replayed on an adapter not recorded (EnumAdapterByLuid: not found)")
        );
    }

    #[test]
    fn records_in_another_order_are_the_same_records() {
        let a = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let b = [5u8, 6, 7, 8, 1, 2, 3, 4];
        assert!(same_records(&a, &b, 4));
        // The same bytes, but not the same 4-byte records.
        let c = [1u8, 2, 7, 8, 5, 6, 3, 4];
        assert!(!same_records(&a, &c, 4));
        // As often each: a record twice is not the same as two records.
        assert!(!same_records(&[1, 1, 2, 2], &[1, 1, 1, 1], 2));
    }

    fn bytes(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    #[test]
    fn slices_at_other_offsets_are_found() {
        // Three tiles of (start, count, other) and a tail word; the list holds their slices in another order.
        let game = bytes(&[0, 2, 9, 2, 1, 9, 3, 0, 9, 77]);
        let theirs = bytes(&[10, 11, 12, 0, 0]);
        let mine = bytes(&[1, 2, 9, 0, 1, 9, 3, 0, 9, 77]);
        let list = bytes(&[12, 10, 11, 0, 0]);
        let found = sliced(&mine, &game, None, &list, &theirs, 4);
        assert!(
            matches!(found, Some((12, 0, Length::Count(1)))),
            "{:?}",
            found.map(|f| (f.0, f.1))
        );
        // A slice whose records differ is not the game's.
        let other = bytes(&[12, 11, 10, 0, 0]);
        assert!(sliced(&mine, &game, None, &other, &theirs, 4).is_none());
        // Nor is a record whose other words differ, nor a different tail.
        let mut changed = mine.clone();
        changed[8] = 8;
        assert!(sliced(&changed, &game, None, &list, &theirs, 4).is_none());
        let mut tail = mine.clone();
        tail[36] = 76;
        assert!(sliced(&tail, &game, None, &list, &theirs, 4).is_none());
        // Starts and ends: (start, end) records.
        let game = bytes(&[0, 2, 2, 3]);
        let mine = bytes(&[1, 3, 0, 1]);
        let found = sliced(&mine, &game, Some(8), &list, &theirs, 4);
        assert!(matches!(found, Some((8, 0, Length::End(1)))));
        // Two counts in one word's halves, as Sekiro's tile lists have them: (first entry, points | spots << 16).
        let game = bytes(&[0, 1 | 1 << 16, 2, 1]);
        let mine = bytes(&[1, 1 | 1 << 16, 0, 1]);
        let found = sliced(&mine, &game, Some(8), &list, &theirs, 4);
        assert!(matches!(found, Some((8, 0, Length::Halves(1)))));
    }

    #[test]
    fn self_check_passes_on_identical_and_fails_on_mismatch() {
        let sub = occam_d3d_capture::layout::texture(28, 2, 2, 1, 1, 1).unwrap()[0];
        let game = vec![0x11u8; 16];
        let mut pass = super::SelfCheck::default();
        pass.evaluate("rt0", 28, &sub, &game, &game);
        assert_eq!((pass.checked, pass.matched, pass.differed), (1, 1, 0));
        assert!(pass.verify_strict(42).is_ok());

        let mut modified = game.clone();
        modified[0] = 0x22;
        let mut fail = super::SelfCheck::default();
        fail.evaluate("rt0", 28, &sub, &game, &modified);
        assert_eq!((fail.checked, fail.matched, fail.differed), (1, 0, 1));
        let err = fail.verify_strict(42).unwrap_err();
        assert!(err.contains("self-check failed before diffing"), "{err}");

        let empty = super::SelfCheck::default();
        assert!(empty.verify_strict(42).is_err());
    }

    #[test]
    fn range_snapshot_synthesized_zeros_classify_uncaptured_and_block_silent_export() {
        use occam_d3d_capture::blobs::{Blobs, ZEROS, pieces_key};

        let dir =
            std::env::temp_dir().join(format!("occam_range_snap_guard_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let blobs_dir = dir.join("blobs");
        std::fs::create_dir_all(&blobs_dir).unwrap();
        let blobs = Blobs::new(&blobs_dir);

        // Two captured 64 KiB ranges inside a 1 MiB reserved buffer:
        // - [0x20000..0x30000): nonzero bytes
        // - [0x40000..0x50000): genuine zero bytes
        // Everything else (e.g. [0x10000..0x20000) and [0x60000..0x70000)) is synthesized ZEROS.
        let nonzero = vec![0xABu8; 0x10000];
        let real_zero = vec![0u8; 0x10000];
        let k_nz = occam_d3d_capture::hash::key(&nonzero);
        let k_z = occam_d3d_capture::hash::key(&real_zero);
        blobs.put(&k_nz, &nonzero).unwrap();
        blobs.put(&k_z, &real_zero).unwrap();
        let pieces = vec![
            (ZEROS.to_string(), 0x20000),
            (k_nz.clone(), 0x10000),
            (ZEROS.to_string(), 0x10000),
            (k_z.clone(), 0x10000),
            (ZEROS.to_string(), 0xB0000),
        ];
        let pieced_key = pieces_key(&pieces);
        blobs.put_pieces(&pieced_key, &pieces).unwrap();

        // Verify Blobs::piece_coverage / non_zero_piece_spans directly.
        assert_eq!(
            blobs.piece_coverage(&pieced_key, 0x10000, 0x1000).unwrap(),
            Some((0, vec![]))
        );
        assert_eq!(
            blobs.piece_coverage(&pieced_key, 0x20000, 0x1000).unwrap(),
            Some((0x1000, vec![(0x20000, 0x21000)]))
        );
        assert_eq!(
            blobs.piece_coverage(&pieced_key, 0x1f000, 0x2000).unwrap(),
            Some((0x1000, vec![(0x20000, 0x21000)]))
        );
        assert_eq!(
            blobs.non_zero_piece_spans(&pieced_key).unwrap(),
            Some(vec![(0x20000, 0x30000), (0x40000, 0x50000)])
        );

        let db_path = dir.join("capture.db");
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
             INSERT INTO meta VALUES ('api', 'd3d12');
             CREATE TABLE resources(
               id INTEGER PRIMARY KEY, kind TEXT, width INTEGER, height INTEGER, depth INTEGER,
               mips INTEGER, array INTEGER, format INTEGER, samples INTEGER, bytes INTEGER,
               stride INTEGER, misc INTEGER, used INTEGER, written INTEGER, content TEXT,
               content_source TEXT, upload TEXT, upload_stored INTEGER, content_note TEXT
             );
             INSERT INTO resources VALUES (
               24, 'buffer', 1048576, 1, 1, 1, 1, 0, 1, 1048576, 0, 0, 1, 0,
               '', 'range-snapshot', NULL, 0, 'snapshot-ranges; uncaptured bytes are zero'
             );
             CREATE TABLE d12_tile_pages(
               resource INTEGER PRIMARY KEY, cpu_seq INTEGER, layout_json TEXT, pages_json TEXT, diagnostic TEXT
             );
             INSERT INTO d12_tile_pages VALUES (24, 1, '{}', '[[1, 6, 10, 0]]', NULL);
             CREATE TABLE d12_range_snapshots(
               id INTEGER PRIMARY KEY AUTOINCREMENT, phase TEXT, submission INTEGER, event INTEGER,
               draw INTEGER, resource INTEGER, offset INTEGER, bytes INTEGER, blob TEXT, diagnostic TEXT
             );
             INSERT INTO d12_range_snapshots(phase, submission, resource, offset, bytes, blob)
               VALUES ('start', 1, 24, 131072, 65536, '');
             INSERT INTO d12_range_snapshots(phase, submission, resource, offset, bytes, blob)
               VALUES ('start', 1, 24, 262144, 65536, '');",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO meta VALUES ('schema_version', ?1)",
            [occam_d3d_capture::db::D3D12_SCHEMA_VERSION.to_string()],
        )
        .unwrap();
        conn.execute(
            "UPDATE resources SET content = ?1 WHERE id = 24",
            [&pieced_key],
        )
        .unwrap();
        conn.execute(
            "UPDATE d12_range_snapshots SET blob = ?1 WHERE offset = 131072",
            [&k_nz],
        )
        .unwrap();
        conn.execute(
            "UPDATE d12_range_snapshots SET blob = ?1 WHERE offset = 262144",
            [&k_z],
        )
        .unwrap();
        drop(conn);

        let c = crate::open::open(&db_path.to_string_lossy(), Some(&blobs_dir)).unwrap();
        let rows = vec![
            // Inside nonzero snapshot
            (1, 10, "heap #72[4]".into(), 24, 0x20000, 0x21000),
            // Inside real-zero snapshot
            (1, 10, "heap #72[4]".into(), 24, 0x40000, 0x41000),
            // Mapped tile 1 (0x10000..0x20000), OUTSIDE any range snapshot (synthesized ZEROS)
            (1, 10, "heap #72[4]".into(), 24, 0x10000, 0x11000),
            // Partially overlapping snapshot boundary (0x1f000..0x21000)
            (1, 10, "heap #72[4]".into(), 24, 0x1f000, 0x21000),
            // Unmapped tile 0 (0x0..0x1000)
            (1, 10, "heap #72[4]".into(), 24, 0x0, 0x1000),
        ];
        let classified = super::classify_raw_loads(&c, &rows);
        assert_eq!(classified[0].status, "captured-nonzero");
        assert_eq!(classified[1].status, "captured-zero");
        assert_eq!(classified[2].status, "uncaptured-range-snapshot");
        assert_eq!(classified[3].status, "uncaptured-range-snapshot");
        assert_eq!(classified[4].status, "unmapped");

        // Export inside captured range succeeds with real bytes.
        let out_ok = dir.join("ok.bin");
        let pic = crate::export::Picture {
            range: occam_d3d_capture::texels::Range::Tonemap,
            channel: None,
            rect: None,
            crop: false,
            alpha: false,
        };
        let w_ok = crate::export::Which {
            sub: None,
            mip: 0,
            slice: 0,
            z: 0,
            upload: false,
            at: None,
            warp: false,
            bytes: Some((0x20000, 0x20040)),
        };
        crate::export::export(&c, 24, &out_ok, &w_ok, &pic).unwrap();
        assert_eq!(std::fs::read(&out_ok).unwrap(), vec![0xABu8; 0x40]);

        // Export completely outside captured ranges fails instead of silently writing synthesized zeros.
        let out_bad = dir.join("bad.bin");
        let w_bad = crate::export::Which {
            bytes: Some((0x10000, 0x10040)),
            ..w_ok
        };
        let err = crate::export::export(&c, 24, &out_bad, &w_bad, &pic).unwrap_err();
        assert!(err.contains("outside captured snapshot-ranges"), "{err}");
        assert!(!out_bad.exists());

        drop(c);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
