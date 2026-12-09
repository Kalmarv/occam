#![allow(unsafe_op_in_unsafe_fn)]
//! Descriptor-consumer snapshots. Opaque descriptor bits are evidence, never replay addresses.
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use occam_vk_store::Store;
use std::path::Path;
pub mod manifest;
mod replay;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Buffer {
    pub object: u64,
    pub allocation: u64,
    pub allocation_offset: u64,
    pub address: u64,
    pub before: String,
    pub after: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Image {
    pub object: u64,
    pub allocation: u64,
    pub allocation_offset: u64,
    pub view: u64,
    pub format: i32,
    pub extent: [u32; 3],
    pub mip: u32,
    pub layer: u32,
    pub bytes: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Sampler {
    pub object: u64,
    pub mag: i32,
    pub min: i32,
    pub mipmap: i32,
    pub address: [i32; 3],
    pub min_lod: f32,
    pub max_lod: f32,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Resource {
    SampledImage {
        image: usize,
        layout: i32,
    },
    StorageBuffer {
        buffer: usize,
        offset: u64,
        range: u64,
    },
    Sampler {
        sampler: usize,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Descriptor {
    pub set: u32,
    pub binding: u32,
    /// Buffer object and absolute offset at the consuming command.
    pub descriptor_buffer: u64,
    pub allocation: u64,
    pub allocation_offset: u64,
    pub byte_offset: u64,
    pub raw: String,
    /// Bytes returned by vkGetDescriptorEXT for exactly `resource` on the capture device.
    /// Matching these bytes proves provenance without decoding opaque image/sampler words.
    pub oracle: String,
    pub gpu_written: bool,
    pub resource: Resource,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WriterPatch {
    pub descriptor: usize,
    /// Proven writer input structure fields, not guessed driver descriptor fields.
    pub data_offset: usize,
    pub destination_offset: usize,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Writer {
    pub shader: String,
    pub entry: String,
    pub groups: [u32; 3],
    pub inputs: String,
    pub push: String,
    pub input_address_push_offset: usize,
    pub output_address_push_offset: usize,
    pub patches: Vec<WriterPatch>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Capture {
    pub label: String,
    pub submission: u64,
    pub command: u64,
    pub shader: String,
    pub entry: String,
    pub groups: [u32; 3],
    pub buffers: Vec<Buffer>,
    pub images: Vec<Image>,
    pub samplers: Vec<Sampler>,
    pub descriptors: Vec<Descriptor>,
    pub writer: Option<Writer>,
}

impl Capture {
    pub fn validate(&self, store: &Store) -> Result<()> {
        ensure!(!self.descriptors.is_empty(), "no consumed descriptors");
        ensure!(self.groups.iter().all(|v| *v > 0), "zero dispatch groups");
        ensure!(
            store.get_blob(&self.shader)?.len() % 4 == 0,
            "truncated shader"
        );
        let mut bindings = std::collections::BTreeSet::new();
        for d in &self.descriptors {
            ensure!(
                bindings.insert((d.set, d.binding)),
                "duplicate descriptor binding"
            );
            let raw = store.get_blob(&d.raw)?;
            ensure!(
                !raw.is_empty() && raw == store.get_blob(&d.oracle)?,
                "unresolved descriptor at set {} binding {}; raw bits do not match provenance",
                d.set,
                d.binding
            );
            match d.resource {
                Resource::SampledImage { image, layout } => {
                    ensure!(
                        layout == ash::vk::ImageLayout::SHADER_READ_ONLY_OPTIMAL.as_raw(),
                        "unsupported image layout"
                    );
                    ensure!(image < self.images.len(), "missing image");
                }
                Resource::StorageBuffer {
                    buffer,
                    offset,
                    range,
                } => {
                    let b = self.buffers.get(buffer).context("missing buffer")?;
                    ensure!(
                        range > 0
                            && offset.checked_add(range).context("buffer overflow")?
                                <= store.get_blob(&b.before)?.len() as u64,
                        "buffer range out of bounds"
                    );
                }
                Resource::Sampler { sampler } => {
                    ensure!(sampler < self.samplers.len(), "missing sampler")
                }
            }
        }
        for i in &self.images {
            ensure!(
                i.format == ash::vk::Format::R8G8B8A8_UNORM.as_raw()
                    && i.extent[2] == 1
                    && i.mip == 0
                    && i.layer == 0,
                "unsupported image format/subresource; need RGBA8 2D mip0 layer0"
            );
            let n = u64::from(i.extent[0])
                .checked_mul(u64::from(i.extent[1]))
                .and_then(|n| n.checked_mul(4))
                .context("image size overflow")?;
            ensure!(
                n > 0 && store.get_blob(&i.bytes)?.len() as u64 == n,
                "image snapshot size mismatch"
            );
        }
        let mut checkpoints = 0;
        for b in &self.buffers {
            let bytes = store.get_blob(&b.before)?;
            ensure!(!bytes.is_empty(), "empty buffer");
            if let Some(after) = &b.after {
                ensure!(
                    store.get_blob(after)?.len() == bytes.len(),
                    "checkpoint size mismatch"
                );
                checkpoints += 1;
            }
        }
        ensure!(checkpoints > 0, "no GPU checkpoint");
        if let Some(w) = &self.writer {
            ensure!(
                store.get_blob(&w.shader)?.len() % 4 == 0,
                "truncated writer shader"
            );
            ensure!(w.groups.iter().all(|v| *v > 0), "empty writer dispatch");
            let input = store.get_blob(&w.inputs)?;
            let push = store.get_blob(&w.push)?;
            ensure!(
                w.input_address_push_offset
                    .checked_add(8)
                    .is_some_and(|n| n <= push.len())
                    && w.output_address_push_offset
                        .checked_add(8)
                        .is_some_and(|n| n <= push.len()),
                "writer relocation outside push constants"
            );
            ensure!(!w.patches.is_empty(), "empty writer patches");
            let mut set = None;
            let mut seen = std::collections::BTreeSet::new();
            for patch in &w.patches {
                ensure!(seen.insert(patch.descriptor), "duplicate writer descriptor");
                let d = self
                    .descriptors
                    .get(patch.descriptor)
                    .context("missing writer descriptor")?;
                ensure!(d.gpu_written, "writer patch refers to host descriptor");
                ensure!(
                    set.is_none_or(|s| s == d.set),
                    "writer spans multiple output descriptor sets"
                );
                set = Some(d.set);
                let raw = store.get_blob(&d.raw)?;
                let end = patch
                    .data_offset
                    .checked_add(raw.len())
                    .context("writer patch overflow")?;
                ensure!(
                    input.get(patch.data_offset..end) == Some(raw.as_slice()),
                    "writer input differs from consumed descriptor"
                );
                let dest_end = patch
                    .destination_offset
                    .checked_add(4)
                    .context("writer destination overflow")?;
                let dest = input
                    .get(patch.destination_offset..dest_end)
                    .context("writer destination out of bounds")?;
                ensure!(
                    u32::from_le_bytes(dest.try_into()?) as u64 == d.byte_offset,
                    "writer destination differs from consumed slot"
                );
            }
            ensure!(
                self.descriptors
                    .iter()
                    .enumerate()
                    .all(|(i, d)| !d.gpu_written || seen.contains(&i)),
                "GPU-written descriptor missing writer patch"
            );
        }
        Ok(())
    }
}

pub fn record(store: &Store, capture: &Capture) -> Result<i64> {
    capture.validate(store)?;
    // A queryable edge for each consumed descriptor; raw bytes remain content-addressed.
    store.db.execute_batch("CREATE VIEW IF NOT EXISTS descriptor_consumers AS SELECT e.id AS capture, json_extract(e.payload,'$.submission') AS submission, json_extract(e.payload,'$.command') AS command, json_extract(d.value,'$.set') AS set_index, json_extract(d.value,'$.binding') AS binding, json_extract(d.value,'$.descriptor_buffer') AS descriptor_buffer, json_extract(d.value,'$.byte_offset') AS byte_offset, json_extract(d.value,'$.raw') AS raw_hash, json_extract(d.value,'$.resource') AS resource FROM events e,json_each(e.payload,'$.descriptors') d WHERE e.kind='descriptor-consumer-v1';")?;
    store.db.execute_batch(include_str!("inspection.sql"))?;
    store.event(
        "descriptor-consumer-v1",
        capture.command,
        &serde_json::to_value(capture)?,
    )
}

pub fn load(store: &Store, id: i64) -> Result<Capture> {
    let payload: String = store
        .db
        .query_row(
            "SELECT payload FROM events WHERE id=? AND kind='descriptor-consumer-v1'",
            [id],
            |r| r.get(0),
        )
        .context("unknown descriptor consumer event")?;
    let capture: Capture = serde_json::from_str(&payload)?;
    capture.validate(store)?;
    Ok(capture)
}

/// Decode the NVIDIA `{address, range}` form only if every byte is independently
/// confirmed by the captured driver oracle and registered buffer semantics.
/// Other buffer encodings and all image/sampler tokens remain opaque.
pub fn proven_storage_encoding(
    store: &Store,
    capture: &Capture,
    descriptor: usize,
) -> Result<Option<(u64, u64)>> {
    let d = capture
        .descriptors
        .get(descriptor)
        .context("unknown descriptor")?;
    let Resource::StorageBuffer {
        buffer,
        offset,
        range,
    } = d.resource
    else {
        return Ok(None);
    };
    let b = capture.buffers.get(buffer).context("missing buffer")?;
    let address = b.address.checked_add(offset).context("address overflow")?;
    let raw = store.get_blob(&d.raw)?;
    if raw.len() != 16 || raw != store.get_blob(&d.oracle)? {
        return Ok(None);
    }
    let decoded = (
        u64::from_le_bytes(raw[..8].try_into()?),
        u64::from_le_bytes(raw[8..].try_into()?),
    );
    Ok((decoded == (address, range)).then_some(decoded))
}

/// Recreate resources and driver descriptors on a new Vulkan device, dispatch recorded SPIR-V,
/// and compare every captured output byte. Never submits captured descriptor/address bytes.
pub fn verify(path: &Path, id: i64) -> Result<()> {
    let store = Store::read(path)?;
    let capture = load(&store, id)?;
    require_native_provenance(&store, id, &capture)?;
    replay::verify(&store, &capture)
}

fn require_native_provenance(store: &Store, id: i64, capture: &Capture) -> Result<()> {
    let mut statement = store.db.prepare(
        "SELECT payload FROM events WHERE kind='descriptor-capture-identity' AND object=?",
    )?;
    let rows = statement
        .query_map([id], |r| r.get::<_, String>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    if rows.is_empty() {
        let native: i64 = store.db.query_row(
            "SELECT count(*) FROM events WHERE kind IN ('vkQueueSubmit','vkQueueSubmit2')",
            [],
            |r| r.get(0),
        )?;
        ensure!(
            native == 0,
            "native descriptor capture lacks submission identity"
        );
        return Ok(());
    }
    ensure!(rows.len() == 1, "ambiguous descriptor capture identity");
    let identity: serde_json::Value = serde_json::from_str(&rows[0])?;
    let through = identity["through_sequence"]
        .as_u64()
        .context("missing descriptor submission boundary")?;
    ensure!(
        through == capture.submission,
        "descriptor capture submission identity mismatch"
    );
    store.require_observed_calls(through)?;
    let hash = identity["manifest"]
        .as_str()
        .context("missing descriptor access manifest")?;
    let manifest: manifest::LayerManifest = serde_json::from_slice(&store.get_blob(hash)?)?;
    ensure!(
        manifest.consumer_shader == capture.shader && manifest.consumer_entry == capture.entry,
        "consumer differs from access manifest"
    );
    let writer = capture
        .writer
        .as_ref()
        .context("native capture missing descriptor writer")?;
    ensure!(
        manifest.writer.shader == writer.shader && manifest.writer.entry == writer.entry,
        "writer differs from access manifest"
    );
    ensure!(
        manifest.slots.len() == capture.descriptors.len(),
        "descriptor count differs from manifest"
    );
    for (slot, d) in manifest.slots.iter().zip(&capture.descriptors) {
        let ty = match d.resource {
            Resource::SampledImage { .. } => 2,
            Resource::StorageBuffer { .. } => 7,
            Resource::Sampler { .. } => 0,
        };
        ensure!(
            slot.set == d.set
                && slot.binding == d.binding
                && slot.descriptor_type == ty
                && slot.gpu_written == d.gpu_written,
            "descriptor slot differs from manifest"
        );
    }
    ensure!(
        manifest.writer.input_size == store.get_blob(&writer.inputs)?.len() as u64
            && manifest.writer.input_address_push_offset == writer.input_address_push_offset
            && manifest.writer.output_address_push_offset == writer.output_address_push_offset
            && serde_json::to_value(&manifest.writer.patches)?
                == serde_json::to_value(&writer.patches)?,
        "writer ABI differs from manifest"
    );
    let capture_id = identity["capture_id"]
        .as_str()
        .context("missing capture identity")?;
    let launches:i64=store.db.query_row("SELECT count(*) FROM events WHERE kind='capture_launch' AND json_extract(payload,'$.capture_id')=?",[capture_id],|r|r.get(0))?;
    ensure!(
        launches == 1,
        "descriptor capture does not match launcher identity"
    );
    Ok(())
}
