//! GPU addresses inside ExecuteIndirect's argument records (see [`occam_d3d_capture::d3d12::indirect`]). The addresses
//! are the game's; replay's buffers are elsewhere. Before each ExecuteIndirect, replay reads the records as its own
//! GPU holds them at that point (so records a dispatch of the frame wrote are read after it wrote them, as
//! gfxreconstruct patches at ExecuteCommandLists), maps every address to the game's buffer and offset by the
//! addresses the capture recorded at each buffer's creation (`gpu_address` in its description), and runs the
//! signature on a copy holding replay's addresses. The buffers the records name are among the event's reads (the
//! capture read the records after the frame), so the plan makes them, with their contents. A DispatchRays argument's
//! tables are replay's copies of the game's, rewritten as a direct DispatchRays' are (see [`super::rays`]).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

use occam_d3d_capture::d3d12::indirect::{Kind, Layout, addresses, layout, patch, shader_tables};
use serde_json::Value;
use windows::Win32::Graphics::Direct3D12::*;

use super::D3d12;
use crate::open::Capture;

/// The game's buffers by the GPU address each began at.
#[derive(Default)]
pub struct Addresses {
    starts: BTreeMap<u64, Vec<(i64, u64)>>,
    widest: u64,
}

impl Addresses {
    /// Every buffer of the capture with a recorded address (none in captures from before addresses were kept).
    pub fn of(c: &Capture) -> Addresses {
        let mut out = Addresses::default();
        for (id, d) in c.rows(
            "SELECT id, description FROM d12_objects WHERE kind LIKE 'ID3D12Resource%' \
             AND json_extract(description, '$.gpu_address') IS NOT NULL",
            [],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
        ) {
            let Ok(d) = serde_json::from_str::<Value>(&d) else {
                continue;
            };
            let (Some(start), Some(width)) = (d["gpu_address"].as_u64(), d["width"].as_u64())
            else {
                continue;
            };
            out.insert(id, start, width);
        }
        out
    }

    fn insert(&mut self, id: i64, start: u64, width: u64) {
        if start != 0 {
            self.starts.entry(start).or_default().push((id, width));
            self.widest = self.widest.max(width);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.starts.is_empty()
    }

    /// The buffers holding the game's `address`, and its offset in each (several where placed buffers share memory).
    pub fn find(&self, address: u64) -> Vec<(i64, u64)> {
        self.starts
            .range(address.saturating_sub(self.widest)..=address)
            .flat_map(|(&start, buffers)| {
                buffers
                    .iter()
                    .filter(move |&&(_, width)| address - start < width)
                    .map(move |&(id, _)| (id, address - start))
            })
            .collect()
    }
}

/// What an ExecuteIndirect runs on.
pub(super) enum Arguments {
    /// The argument buffer as it is: its signature puts no address in a record.
    AsRecorded,
    /// A copy of its records with replay's addresses, from offset 0.
    Patched(ID3D12Resource),
    /// Nothing: replay could not place an address (the warning says why).
    Skip,
    /// A direct DispatchRays' description, its tables replay's copies.
    Rays(D3D12_DISPATCH_RAYS_DESC),
}

/// Returns true when every indirect record in `raw` (for a single-argument Draw=0, DrawIndexed=1, Dispatch=2, or
/// DispatchMesh=10 command signature) has a zero vertex/index/instance/group count.
fn all_simple_indirect_zero(raw: &[u8], stride: usize, arg_ty: u64) -> bool {
    if stride == 0 || raw.len() < stride {
        return false;
    }
    let word = |rec: &[u8], at: usize| -> u32 {
        rec.get(at..at + 4)
            .and_then(|s| s.try_into().ok())
            .map_or(0, u32::from_le_bytes)
    };
    raw.chunks_exact(stride).all(|rec| match arg_ty {
        // D3D12_DRAW_ARGUMENTS: VertexCountPerInstance, InstanceCount, ...
        // D3D12_DRAW_INDEXED_ARGUMENTS: IndexCountPerInstance, InstanceCount, ...
        0 | 1 => word(rec, 0) == 0 || word(rec, 4) == 0,
        // D3D12_DISPATCH_ARGUMENTS / D3D12_DISPATCH_MESH_ARGUMENTS: ThreadGroupCountX, Y, Z
        2 | 10 => word(rec, 0) == 0 || word(rec, 4) == 0 || word(rec, 8) == 0,
        _ => false,
    })
}

impl D3d12 {
    /// The game's buffers by address.
    pub(super) fn addresses_of(&mut self, c: &Capture) -> Rc<Addresses> {
        self.addresses
            .get_or_insert_with(|| Rc::new(Addresses::of(c)))
            .clone()
    }

    /// The arguments ExecuteIndirect event `seq` (`a`: signature, max count, argument buffer and offset, count buffer
    /// and offset) runs on. Reading the records runs what the open list holds, so it is called before the event
    /// records anything of its own.
    pub(super) fn indirect_arguments(
        &mut self,
        c: &Capture,
        seq: i64,
        a: &Value,
    ) -> Result<Arguments, String> {
        let u = |i: usize| a[i].as_u64().unwrap_or(0);
        let (signature, max, buffer, offset, count, count_offset) =
            (u(0) as i64, u(1), u(2) as i64, u(3), u(4) as i64, u(5));
        let Some(desc) = c
            .row(
                "SELECT description FROM d12_objects WHERE id = ?1 AND kind = 'ID3D12CommandSignature'",
                [signature],
                |r| r.get::<_, String>(0),
            )
            .and_then(|d| serde_json::from_str::<Value>(&d).ok())
        else {
            // signature() says so.
            return Ok(Arguments::AsRecorded);
        };
        let layout = match layout(&desc) {
            Ok(l) => l,
            Err(e) => {
                self.warn(format!(
                    "command signature #{signature} has {e}: its ExecuteIndirect is not replayed"
                ));
                return Ok(Arguments::Skip);
            }
        };
        if max == 0 {
            return Ok(Arguments::Skip);
        }
        if layout.addresses.is_empty() {
            // If the capture saved exact ExecuteIndirect argument bytes (e.g. from complete-pass / indirect-args),
            // and the argument buffer had no captured contents, replay from the captured argument bytes directly.
            if c.has_table("d12_indirect_arguments")
                && let Some((blob_key, arg_bytes)) = c.row(
                    "SELECT blob, arg_bytes FROM d12_indirect_arguments WHERE event = ?1 AND blob IS NOT NULL",
                    [seq],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64)),
                )
            {
                let has_buf_content = c
                    .row("SELECT content IS NOT NULL FROM resources WHERE id = ?1", [buffer], |r| {
                        r.get::<_, bool>(0)
                    })
                    .unwrap_or(false);
                if !has_buf_content && arg_bytes > 0 {
                    let bytes = c.blob(&blob_key)?;
                    if !bytes.is_empty() {
                        let (copy, p) = self.staging(D3D12_HEAP_TYPE_UPLOAD, bytes.len() as u64)?;
                        unsafe { core::slice::from_raw_parts_mut(p, bytes.len()) }.copy_from_slice(&bytes);
                        return Ok(Arguments::Patched(copy));
                    }
                }
            }
            // Check count buffer when unpopulated or on WARP (avoids WARP/GBV eagerly JIT-crashing on 0-count calls).
            let mut effective_max = max;
            if count != 0
                && (!self.populated.contains(&count) || self.warp)
                && self.resources.contains_key(&count)
            {
                let n = self.read_range(count, count_offset, 4)?;
                let cval = u64::from(u32::from_le_bytes(n[..4].try_into().expect("4 bytes")));
                effective_max = max.min(cval);
                if effective_max == 0 {
                    if !self.populated.contains(&count) {
                        self.warn(format!(
                            "ExecuteIndirect (event {seq}): count buffer #{count} (+{count_offset}) has no captured \
                             contents and read 0; skipping 0-count indirect call"
                        ));
                    }
                    return Ok(Arguments::Skip);
                }
            }
            // Check argument buffer when unpopulated (missing contents in capture and no prior writer in this plan),
            // or on WARP for simple Draw/DrawIndexed/Dispatch/DispatchMesh signatures whose records are all zero.
            if self.resources.contains_key(&buffer) {
                let width = self.made(buffer)?.desc.Width;
                let stride = layout.stride.max(1) as u64;
                let bytes =
                    (effective_max.saturating_mul(stride)).min(width.saturating_sub(offset));
                if bytes == 0 {
                    self.warn(format!(
                        "ExecuteIndirect (event {seq}): argument buffer #{buffer} (+{offset}) has 0 bytes \
                         available; skipping"
                    ));
                    return Ok(Arguments::Skip);
                }
                let unpopulated = !self.populated.contains(&buffer);
                let simple_arg_type = desc["arguments"]
                    .as_array()
                    .filter(|arr| arr.len() == 1)
                    .and_then(|arr| arr[0]["type"].as_u64())
                    .filter(|t| matches!(t, 0 | 1 | 2 | 10));
                if unpopulated || (self.warp && simple_arg_type.is_some() && bytes <= 65536) {
                    let check_len = bytes.min(65536);
                    let raw = self.read_range(buffer, offset, check_len)?;
                    if unpopulated && raw.iter().all(|&b| b == 0) {
                        self.warn(format!(
                            "ExecuteIndirect (event {seq}): argument buffer #{buffer} (+{offset}) has no captured \
                             contents and read all zeros; skipping 0-argument indirect call (replay with earlier \
                             writers in slice/frame mode, --rule \"seed {buffer} ...\", or recapture with \
                             indirect-args)"
                        ));
                        return Ok(Arguments::Skip);
                    }
                    if self.warp
                        && let Some(arg_ty) = simple_arg_type
                        && bytes <= 65536
                        && all_simple_indirect_zero(&raw, stride as usize, arg_ty)
                    {
                        return Ok(Arguments::Skip);
                    }
                }
            }
            return Ok(Arguments::AsRecorded);
        }
        self.patched(c, seq, &layout, (max, buffer, offset, count, count_offset))
    }

    fn patched(
        &mut self,
        c: &Capture,
        seq: i64,
        layout: &Layout,
        (max, buffer, offset, count, count_offset): (u64, i64, u64, i64, u64),
    ) -> Result<Arguments, String> {
        let addresses_of = self.addresses_of(c);
        if addresses_of.is_empty() {
            self.warn(
                "ExecuteIndirect with GPU addresses in its argument records is not replayed: the capture records no \
                 buffer's address (occam before 2026-11-05)",
            );
            return Ok(Arguments::Skip);
        }
        let records = if count == 0 {
            max
        } else {
            let n = self.read_range(count, count_offset, 4)?;
            max.min(u64::from(u32::from_le_bytes(
                n[..4].try_into().expect("4 bytes"),
            )))
        };
        // The copy holds as many records as the call may run (the debug layer checks the buffer holds them); only
        // those the count lets it run are patched.
        let width = self.made(buffer)?.desc.Width;
        let bytes = (max * layout.stride as u64).min(width.saturating_sub(offset));
        let records = records.min(bytes / layout.stride.max(1) as u64);
        if records == 0 {
            if count != 0 && !self.populated.contains(&count) {
                self.warn(format!(
                    "ExecuteIndirect (event {seq}): count buffer #{count} (+{count_offset}) has no captured \
                     contents and read 0; skipping 0-count indirect call"
                ));
            }
            return Ok(Arguments::Skip);
        }
        let mut records_bytes = self.read_range(buffer, offset, bytes)?;
        if !self.populated.contains(&buffer) && records_bytes.iter().all(|&b| b == 0) {
            self.warn(format!(
                "ExecuteIndirect (event {seq}): argument buffer #{buffer} (+{offset}) has no captured contents \
                 and read all zeros; skipping 0-argument indirect call (replay with earlier writers in \
                 slice/frame mode, --rule \"seed {buffer} ...\", or recapture with indirect-args)"
            ));
            return Ok(Arguments::Skip);
        }
        // Every address the records hold, placed: the game's buffer and offset, and that buffer as replay made it.
        let mut placed: HashMap<u64, u64> = HashMap::new();
        let mut unplaced = None;
        addresses(&records_bytes, layout, records as usize, |game, _| {
            if placed.contains_key(&game) || unplaced.is_some() {
                return;
            }
            let found = addresses_of.find(game);
            let made: Vec<(i64, u64)> = found
                .iter()
                .copied()
                .filter(|(id, _)| self.resources.contains_key(id))
                .collect();
            let Some(&(first, at)) = made.first() else {
                unplaced = Some(match found.first() {
                    None => format!("address {game:#x} is in no buffer the capture describes"),
                    Some((id, _)) => format!(
                        "address {game:#x} is in #{id}, which replay did not make: the capture's events do not name \
                         it"
                    ),
                });
                return;
            };
            let mine = self.address(first, at);
            let others: BTreeSet<u64> = made.iter().map(|&(id, at)| self.address(id, at)).collect();
            if others.len() > 1 {
                self.warn(format!(
                    "ExecuteIndirect (event {seq}): address {game:#x} is in buffers sharing memory that replay \
                     placed apart; #{first}'s is used"
                ));
            }
            placed.insert(game, mine);
        });
        if let Some(why) = unplaced {
            self.warn(format!(
                "ExecuteIndirect (event {seq}) is not replayed: {why}"
            ));
            return Ok(Arguments::Skip);
        }
        // The tables each DispatchRays argument names, as the game's records name them.
        let rays = shader_tables(&records_bytes, layout, records as usize);
        patch(&mut records_bytes, layout, records as usize, |game| {
            placed
                .get(&game)
                .copied()
                .ok_or_else(|| format!("address {game:#x} was not placed"))
        })?;
        if let Some(start) = layout
            .addresses
            .iter()
            .find(|a| a.kind == Kind::ShaderTable)
            .map(|a| a.at)
        {
            let state_object = c
                .row(
                    "SELECT s.root_args_json FROM d12_draw_state s JOIN draws d ON d.n = s.draw WHERE d.event = ?1",
                    [seq],
                    |r| r.get::<_, String>(0),
                )
                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                .and_then(|s| s["state_object"].as_i64())
                .unwrap_or(0);
            let staged = match self.indirect_tables(c, seq, state_object, &rays) {
                Ok(s) => s,
                Err(why) => {
                    self.warn(format!(
                        "ExecuteIndirect (event {seq}) is not replayed: {why}"
                    ));
                    return Ok(Arguments::Skip);
                }
            };
            for (record, fields) in staged.iter().enumerate() {
                for &(field, address) in fields {
                    let at = record * layout.stride + start + field;
                    records_bytes[at..at + 8].copy_from_slice(&address.to_le_bytes());
                }
            }
        }
        let (copy, p) = self.staging(D3D12_HEAP_TYPE_UPLOAD, bytes)?;
        unsafe { core::ptr::copy_nonoverlapping(records_bytes.as_ptr(), p, records_bytes.len()) };
        Ok(Arguments::Patched(copy))
    }

    /// `len` bytes of buffer `id` from `offset`, as replay's GPU holds them now.
    pub(super) fn read_range(&mut self, id: i64, offset: u64, len: u64) -> Result<Vec<u8>, String> {
        self.first_use_now(id)?;
        let m = self.made(id)?;
        if !m.buffer() {
            return Err(format!("#{id} is not a buffer"));
        }
        if offset + len > m.desc.Width {
            return Err(format!(
                "#{id}: bytes {offset}..{} are past its end",
                offset + len
            ));
        }
        let r = m.resource.clone();
        if m.heap.mapped() {
            let mut p = core::ptr::null_mut();
            let range = D3D12_RANGE {
                Begin: offset as usize,
                End: (offset + len) as usize,
            };
            unsafe {
                r.Map(0, Some(&range), Some(&mut p))
                    .map_err(|e| format!("#{id} Map: {e}"))?;
                let out =
                    core::slice::from_raw_parts(p.cast::<u8>().add(offset as usize), len as usize)
                        .to_vec();
                r.Unmap(0, Some(&D3D12_RANGE::default()));
                return Ok(out);
            }
        }
        let (readback, p) = self.staging(D3D12_HEAP_TYPE_READBACK, len)?;
        unsafe { self.list.CopyBufferRegion(&readback, 0, &r, offset, len) };
        self.flush()?;
        Ok(unsafe { core::slice::from_raw_parts(p.cast_const(), len as usize) }.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_map_to_buffers_and_offsets() {
        let mut a = Addresses::default();
        a.insert(1, 0x1000, 0x100);
        a.insert(2, 0x2000, 0x10000);
        // Two placed buffers sharing memory.
        a.insert(3, 0x2000, 0x100);
        assert_eq!(a.find(0x1010), vec![(1, 0x10)]);
        assert_eq!(a.find(0x1100), vec![]);
        let mut shared = a.find(0x2010);
        shared.sort();
        assert_eq!(shared, vec![(2, 0x10), (3, 0x10)]);
        assert_eq!(a.find(0x2f00), vec![(2, 0xf00)]);
        assert_eq!(a.find(0x10), vec![]);
    }
}
