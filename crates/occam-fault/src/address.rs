//! Live GPU virtual address (BDA), buffer/image/memory, and sparse-binding tracker
//! with a bounded recent-unbind/destroy ring for post-mortem VA reverse lookup.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};

pub const MAX_RECENT_UNBINDS: usize = 4096;

/// Fixed 10-bucket power-of-two size histogram labels for live `VkDeviceMemory` allocations.
pub const MEM_SIZE_BUCKETS: [&str; 10] = [
    "<4KiB",
    "4KiB..64KiB",
    "64KiB..256KiB",
    "256KiB..1MiB",
    "1MiB..4MiB",
    "4MiB..16MiB",
    "16MiB..64MiB",
    "64MiB..256MiB",
    "256MiB..1GiB",
    ">=1GiB",
];

#[inline]
pub fn mem_size_bucket_index(bytes: u64) -> usize {
    const K: u64 = 1024;
    const M: u64 = 1024 * 1024;
    const G: u64 = 1024 * 1024 * 1024;
    if bytes < 4 * K {
        0
    } else if bytes < 64 * K {
        1
    } else if bytes < 256 * K {
        2
    } else if bytes < M {
        3
    } else if bytes < 4 * M {
        4
    } else if bytes < 16 * M {
        5
    } else if bytes < 64 * M {
        6
    } else if bytes < 256 * M {
        7
    } else if bytes < G {
        8
    } else {
        9
    }
}

/// Zero-alloc O(1) live allocation counters & size histogram per `(device, memoryTypeIndex)`.
#[derive(Clone, Debug, Default)]
pub struct MemoryTypeCounters {
    pub live_count: u64,
    pub live_bytes: u64,
    pub peak_live_count: u64,
    pub peak_live_bytes: u64,
    pub total_allocs: u64,
    pub total_frees: u64,
    pub bucket_counts: [u64; 10],
    pub bucket_bytes: [u64; 10],
}

impl MemoryTypeCounters {
    #[inline]
    pub fn record_alloc(&mut self, size: u64) {
        self.live_count = self.live_count.saturating_add(1);
        self.live_bytes = self.live_bytes.saturating_add(size);
        self.total_allocs = self.total_allocs.saturating_add(1);
        if self.live_count > self.peak_live_count {
            self.peak_live_count = self.live_count;
        }
        if self.live_bytes > self.peak_live_bytes {
            self.peak_live_bytes = self.live_bytes;
        }
        let b = mem_size_bucket_index(size);
        self.bucket_counts[b] = self.bucket_counts[b].saturating_add(1);
        self.bucket_bytes[b] = self.bucket_bytes[b].saturating_add(size);
    }

    #[inline]
    pub fn record_free(&mut self, size: u64) {
        self.live_count = self.live_count.saturating_sub(1);
        self.live_bytes = self.live_bytes.saturating_sub(size);
        self.total_frees = self.total_frees.saturating_add(1);
        let b = mem_size_bucket_index(size);
        self.bucket_counts[b] = self.bucket_counts[b].saturating_sub(1);
        self.bucket_bytes[b] = self.bucket_bytes[b].saturating_sub(size);
    }
}

/// Serializable size bucket entry in an OOM report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SizeBucketEntry {
    pub bucket: String,
    pub count: u64,
    pub bytes: u64,
}

/// Live `VkDeviceMemory` breakdown for one `memoryTypeIndex` at OOM time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryTypeBreakdown {
    pub memory_type_index: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heap_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub property_flags: Vec<String>,
    pub live_count: u64,
    pub live_bytes: u64,
    pub peak_live_count: u64,
    pub peak_live_bytes: u64,
    pub total_allocs: u64,
    pub total_frees: u64,
    pub size_histogram: Vec<SizeBucketEntry>,
}

/// Live `VkDeviceMemory` summary for one of the largest allocations on the faulting device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveMemorySample {
    pub handle: u64,
    pub handle_hex: String,
    pub size: u64,
    pub memory_type_index: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heap_index: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub debug_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SparseExtent {
    pub offset: u64,
    pub size: u64,
    pub memory: u64,
    pub memory_offset: u64,
    pub flags: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BufferBinding {
    Unbound,
    Dedicated {
        memory: u64,
        memory_offset: u64,
        bound_seq: u64,
        bound_ns: u64,
    },
    Sparse {
        extents: BTreeMap<u64, SparseExtent>,
    },
}

#[derive(Clone, Debug)]
pub struct BufferRecord {
    pub handle: u64,
    pub device: u64,
    pub size: u64,
    pub usage: u32,
    pub flags: u32,
    pub sparse: bool,
    pub bda: Option<u64>,
    pub binding: BufferBinding,
    pub created_seq: u64,
    pub created_ns: u64,
    pub debug_name: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ImageRecord {
    pub handle: u64,
    pub device: u64,
    pub format: i32,
    pub extent: [u32; 3],
    pub usage: u32,
    pub flags: u32,
    pub memory: Option<(u64, u64)>,
    pub created_seq: u64,
    pub created_ns: u64,
    pub debug_name: Option<String>,
}

#[derive(Clone, Debug)]
pub struct MemoryRecord {
    pub handle: u64,
    pub device: u64,
    pub size: u64,
    pub memory_type: u32,
    pub created_seq: u64,
    pub created_ns: u64,
    pub freed: bool,
    pub freed_seq: Option<u64>,
    pub freed_ns: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnbindKind {
    SparseBufferUnbind,
    SparseImageOpaqueUnbind,
    SparseImageUnbind,
    BufferDestroyed,
    ImageDestroyed,
    MemoryFreed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecentUnbind {
    pub seq: u64,
    pub submit_id: u64,
    pub timestamp_ns: u64,
    pub kind: UnbindKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queue: Option<u64>,
    pub resource_handle: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub debug_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub va_start: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub va_size: Option<u64>,
    pub resource_offset: u64,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_memory: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_memory_offset: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveBufferMatch {
    pub buffer: u64,
    pub buffer_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub debug_name: Option<String>,
    pub base_va: u64,
    pub base_va_hex: String,
    pub buffer_size: u64,
    pub offset: u64,
    pub offset_hex: String,
    pub sparse: bool,
    pub binding_state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_freed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sparse_tile_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sparse_tile_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nearest_sparse_tile: Option<NearestSparseTile>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NearestSparseTile {
    pub direction: String,
    pub tile_offset: u64,
    pub tile_size: u64,
    pub distance_bytes: u64,
    pub memory: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RecentUnbindMatch {
    pub kind: UnbindKind,
    pub resource_handle: u64,
    pub resource_handle_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub debug_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub va_start: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub va_start_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub va_size: Option<u64>,
    pub resource_offset: u64,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset_in_unbind: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_memory: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_memory_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queue: Option<u64>,
    pub seq: u64,
    pub submit_id: u64,
    pub submits_ago: u64,
    pub ms_ago: f64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeighborBuffer {
    pub buffer: u64,
    pub buffer_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub debug_name: Option<String>,
    pub base_va: u64,
    pub base_va_hex: String,
    pub size: u64,
    pub sparse: bool,
    /// Positive distance past buffer end (for `nearest_below`) or before buffer start (for `nearest_above`).
    pub distance_bytes: u64,
    pub distance_hex: String,
    /// Signed offset from `base_va` (positive for `nearest_below`, negative for `nearest_above`).
    pub offset_from_base: i64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AddressLookup {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live_buffer: Option<LiveBufferMatch>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recent_unbind: Option<RecentUnbindMatch>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nearest_below: Option<NeighborBuffer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nearest_above: Option<NeighborBuffer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub precision_note: Option<String>,
}

/// Sparse interval helpers. Keep extents sorted and non-overlapping.
pub fn insert_sparse_extent(
    extents: &mut BTreeMap<u64, SparseExtent>,
    offset: u64,
    size: u64,
    memory: u64,
    memory_offset: u64,
    flags: u32,
) -> Vec<SparseExtent> {
    if size == 0 {
        return Vec::new();
    }
    let removed = remove_sparse_extent(extents, offset, size);
    extents.insert(
        offset,
        SparseExtent {
            offset,
            size,
            memory,
            memory_offset,
            flags,
        },
    );
    removed
}

pub fn remove_sparse_extent(
    extents: &mut BTreeMap<u64, SparseExtent>,
    offset: u64,
    size: u64,
) -> Vec<SparseExtent> {
    if size == 0 {
        return Vec::new();
    }
    let end = offset.saturating_add(size);
    let mut to_remove = Vec::new();
    let mut to_insert = Vec::new();
    let mut overwritten = Vec::new();

    // Check any extent starting before `offset` that might overlap `offset`.
    if let Some((&k, ext)) = extents.range(..offset).next_back() {
        let ext_end = ext.offset.saturating_add(ext.size);
        if ext_end > offset {
            to_remove.push(k);
            overwritten.push(ext.clone());
            // Left remainder [ext.offset, offset)
            let left_len = offset - ext.offset;
            if left_len > 0 {
                to_insert.push(SparseExtent {
                    offset: ext.offset,
                    size: left_len,
                    memory: ext.memory,
                    memory_offset: ext.memory_offset,
                    flags: ext.flags,
                });
            }
            // Right remainder [end, ext_end)
            if ext_end > end {
                let delta = end - ext.offset;
                to_insert.push(SparseExtent {
                    offset: end,
                    size: ext_end - end,
                    memory: ext.memory,
                    memory_offset: ext.memory_offset.saturating_add(delta),
                    flags: ext.flags,
                });
            }
        }
    }

    // Check all extents starting in [offset, end).
    for (&k, ext) in extents.range(offset..end) {
        to_remove.push(k);
        overwritten.push(ext.clone());
        let ext_end = ext.offset.saturating_add(ext.size);
        if ext_end > end {
            let delta = end - ext.offset;
            to_insert.push(SparseExtent {
                offset: end,
                size: ext_end - end,
                memory: ext.memory,
                memory_offset: ext.memory_offset.saturating_add(delta),
                flags: ext.flags,
            });
        }
    }

    for k in to_remove {
        extents.remove(&k);
    }
    for ext in to_insert {
        extents.insert(ext.offset, ext);
    }
    overwritten
}

fn find_sparse_extent(extents: &BTreeMap<u64, SparseExtent>, offset: u64) -> Option<&SparseExtent> {
    let (_, ext) = extents.range(..=offset).next_back()?;
    if offset < ext.offset.saturating_add(ext.size) {
        Some(ext)
    } else {
        None
    }
}

fn find_nearest_sparse_tile(
    extents: &BTreeMap<u64, SparseExtent>,
    offset: u64,
) -> Option<NearestSparseTile> {
    let below = extents.range(..=offset).next_back().and_then(|(_, e)| {
        let end = e.offset.saturating_add(e.size);
        (end <= offset).then(|| NearestSparseTile {
            direction: "after_end".into(),
            tile_offset: e.offset,
            tile_size: e.size,
            distance_bytes: offset - end,
            memory: e.memory,
        })
    });
    let above = extents.range(offset..).next().and_then(|(_, e)| {
        (e.offset > offset).then(|| NearestSparseTile {
            direction: "before_start".into(),
            tile_offset: e.offset,
            tile_size: e.size,
            distance_bytes: e.offset - offset,
            memory: e.memory,
        })
    });
    match (below, above) {
        (Some(b), Some(a)) => {
            if b.distance_bytes <= a.distance_bytes {
                Some(b)
            } else {
                Some(a)
            }
        }
        (Some(b), None) => Some(b),
        (None, Some(a)) => Some(a),
        (None, None) => None,
    }
}

#[derive(Default)]
pub struct AddressTracker {
    pub buffers: HashMap<u64, BufferRecord>,
    /// Live BDA base -> buffer handles (usually 1, Vec handles rare aliasing cleanly).
    pub bda_index: BTreeMap<u64, Vec<u64>>,
    pub images: HashMap<u64, ImageRecord>,
    pub memories: HashMap<u64, MemoryRecord>,
    /// Lightweight per-`(device, memory_type_index)` live counters + size histogram.
    pub mem_type_counters: HashMap<(u64, u32), MemoryTypeCounters>,
    pub recent_unbinds: VecDeque<RecentUnbind>,
    pub debug_names: HashMap<u64, String>,
}

/// A created `VkBuffer`, as `on_create_buffer` records it.
pub struct BufferCreate {
    pub device: u64,
    pub handle: u64,
    pub size: u64,
    pub usage: u32,
    pub flags: u32,
    pub sparse: bool,
}

/// A created `VkImage`, as `on_create_image` records it.
pub struct ImageCreate {
    pub device: u64,
    pub handle: u64,
    pub format: i32,
    pub extent: [u32; 3],
    pub usage: u32,
    pub flags: u32,
}

impl AddressTracker {
    pub fn set_debug_name(&mut self, handle: u64, name: String) {
        if let Some(buf) = self.buffers.get_mut(&handle) {
            buf.debug_name = Some(name.clone());
        }
        if let Some(img) = self.images.get_mut(&handle) {
            img.debug_name = Some(name.clone());
        }
        // Cap debug_names map so leaked handles never cause unbounded RAM growth.
        if self.debug_names.len() >= 65_536 && !self.debug_names.contains_key(&handle) {
            return;
        }
        self.debug_names.insert(handle, name);
    }

    pub fn on_allocate_memory(
        &mut self,
        device: u64,
        handle: u64,
        size: u64,
        memory_type: u32,
        seq: u64,
        ts_ns: u64,
    ) {
        if let Some(old) = self.memories.insert(
            handle,
            MemoryRecord {
                handle,
                device,
                size,
                memory_type,
                created_seq: seq,
                created_ns: ts_ns,
                freed: false,
                freed_seq: None,
                freed_ns: None,
            },
        ) && !old.freed
            && let Some(c) = self
                .mem_type_counters
                .get_mut(&(old.device, old.memory_type))
        {
            c.record_free(old.size);
        }
        self.mem_type_counters
            .entry((device, memory_type))
            .or_default()
            .record_alloc(size);
    }

    pub fn on_free_memory(&mut self, handle: u64, seq: u64, submit_id: u64, ts_ns: u64) {
        let size = if let Some(m) = self.memories.get_mut(&handle) {
            if !m.freed
                && let Some(c) = self.mem_type_counters.get_mut(&(m.device, m.memory_type))
            {
                c.record_free(m.size);
            }
            m.freed = true;
            m.freed_seq = Some(seq);
            m.freed_ns = Some(ts_ns);
            m.size
        } else {
            0
        };
        let debug_name = self.debug_names.remove(&handle);
        self.push_unbind(RecentUnbind {
            seq,
            submit_id,
            timestamp_ns: ts_ns,
            kind: UnbindKind::MemoryFreed,
            queue: None,
            resource_handle: handle,
            debug_name,
            va_start: None,
            va_size: None,
            resource_offset: 0,
            size,
            previous_memory: Some(handle),
            previous_memory_offset: Some(0),
        });
        // Prevent unbounded growth of freed memory tombstones.
        if self.memories.len() > 65_536 {
            self.memories.retain(|_, m| !m.freed);
        }
    }

    /// Exact count of live (non-freed) `VkDeviceMemory` allocations across all devices.
    pub fn live_memory_count(&self) -> usize {
        self.mem_type_counters
            .values()
            .map(|c| c.live_count as usize)
            .sum()
    }

    /// Snapshot per-`memoryTypeIndex` live count, bytes, and size histogram for `device`.
    pub fn memory_type_breakdown(
        &self,
        device: u64,
        mem_type_heaps: &[(u32, Vec<String>)],
    ) -> Vec<MemoryTypeBreakdown> {
        let mut rows: Vec<(u32, &MemoryTypeCounters)> = self
            .mem_type_counters
            .iter()
            .filter(|((d, _), c)| *d == device && (c.live_count > 0 || c.total_allocs > 0))
            .map(|((_, mt), c)| (*mt, c))
            .collect();
        rows.sort_by_key(|(mt, _)| *mt);
        rows.into_iter()
            .map(|(mt, c)| {
                let (heap_index, property_flags) = mem_type_heaps
                    .get(mt as usize)
                    .map(|(h, f)| (Some(*h), f.clone()))
                    .unwrap_or((None, Vec::new()));
                let size_histogram: Vec<SizeBucketEntry> = MEM_SIZE_BUCKETS
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| c.bucket_counts[*i] > 0)
                    .map(|(i, label)| SizeBucketEntry {
                        bucket: (*label).to_string(),
                        count: c.bucket_counts[i],
                        bytes: c.bucket_bytes[i],
                    })
                    .collect();
                MemoryTypeBreakdown {
                    memory_type_index: mt,
                    heap_index,
                    property_flags,
                    live_count: c.live_count,
                    live_bytes: c.live_bytes,
                    peak_live_count: c.peak_live_count,
                    peak_live_bytes: c.peak_live_bytes,
                    total_allocs: c.total_allocs,
                    total_frees: c.total_frees,
                    size_histogram,
                }
            })
            .collect()
    }

    /// Top-N largest live `VkDeviceMemory` allocations for `device`.
    pub fn largest_live_memories(
        &self,
        device: u64,
        mem_type_heaps: &[(u32, Vec<String>)],
        limit: usize,
    ) -> Vec<LiveMemorySample> {
        let mut live: Vec<&MemoryRecord> = self
            .memories
            .values()
            .filter(|m| m.device == device && !m.freed)
            .collect();
        live.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.handle.cmp(&b.handle)));
        live.into_iter()
            .take(limit)
            .map(|m| LiveMemorySample {
                handle: m.handle,
                handle_hex: format!("0x{:x}", m.handle),
                size: m.size,
                memory_type_index: m.memory_type,
                heap_index: mem_type_heaps.get(m.memory_type as usize).map(|(h, _)| *h),
                debug_name: self.debug_names.get(&m.handle).cloned(),
            })
            .collect()
    }

    pub fn on_create_buffer(&mut self, b: BufferCreate, seq: u64, ts_ns: u64) {
        let BufferCreate {
            device,
            handle,
            size,
            usage,
            flags,
            sparse,
        } = b;
        // Remove stale BDA index entry if handle was recycled.
        if let Some(old) = self.buffers.remove(&handle) {
            self.remove_from_bda_index(old.bda, handle);
        }
        let debug_name = self.debug_names.get(&handle).cloned();
        let binding = if sparse {
            BufferBinding::Sparse {
                extents: BTreeMap::new(),
            }
        } else {
            BufferBinding::Unbound
        };
        self.buffers.insert(
            handle,
            BufferRecord {
                handle,
                device,
                size,
                usage,
                flags,
                sparse,
                bda: None,
                binding,
                created_seq: seq,
                created_ns: ts_ns,
                debug_name,
            },
        );
    }

    pub fn on_buffer_device_address(&mut self, handle: u64, address: u64) {
        if address == 0 {
            return;
        }
        if let Some(buf) = self.buffers.get_mut(&handle) {
            if buf.bda == Some(address) {
                return;
            }
            let old = buf.bda.replace(address);
            if old.is_some() {
                self.remove_from_bda_index(old, handle);
            }
            let entry = self.bda_index.entry(address).or_default();
            if !entry.contains(&handle) {
                entry.push(handle);
            }
        }
    }

    pub fn on_bind_buffer_memory(
        &mut self,
        handle: u64,
        memory: u64,
        memory_offset: u64,
        seq: u64,
        ts_ns: u64,
    ) {
        if let Some(buf) = self.buffers.get_mut(&handle) {
            buf.binding = BufferBinding::Dedicated {
                memory,
                memory_offset,
                bound_seq: seq,
                bound_ns: ts_ns,
            };
        }
    }

    pub fn on_destroy_buffer(&mut self, handle: u64, seq: u64, submit_id: u64, ts_ns: u64) {
        let removed = self.buffers.remove(&handle);
        let debug_name = self
            .debug_names
            .remove(&handle)
            .or_else(|| removed.as_ref().and_then(|b| b.debug_name.clone()));
        if let Some(buf) = removed {
            self.remove_from_bda_index(buf.bda, handle);
            let (prev_mem, prev_off) = match &buf.binding {
                BufferBinding::Dedicated {
                    memory,
                    memory_offset,
                    ..
                } => (Some(*memory), Some(*memory_offset)),
                _ => (None, None),
            };
            self.push_unbind(RecentUnbind {
                seq,
                submit_id,
                timestamp_ns: ts_ns,
                kind: UnbindKind::BufferDestroyed,
                queue: None,
                resource_handle: handle,
                debug_name,
                va_start: buf.bda,
                va_size: buf.bda.map(|_| buf.size),
                resource_offset: 0,
                size: buf.size,
                previous_memory: prev_mem,
                previous_memory_offset: prev_off,
            });
        }
    }

    pub fn on_create_image(&mut self, i: ImageCreate, seq: u64, ts_ns: u64) {
        let ImageCreate {
            device,
            handle,
            format,
            extent,
            usage,
            flags,
        } = i;
        let debug_name = self.debug_names.get(&handle).cloned();
        self.images.insert(
            handle,
            ImageRecord {
                handle,
                device,
                format,
                extent,
                usage,
                flags,
                memory: None,
                created_seq: seq,
                created_ns: ts_ns,
                debug_name,
            },
        );
    }

    pub fn on_bind_image_memory(&mut self, handle: u64, memory: u64, memory_offset: u64) {
        if let Some(img) = self.images.get_mut(&handle) {
            img.memory = Some((memory, memory_offset));
        }
    }

    pub fn on_destroy_image(&mut self, handle: u64, seq: u64, submit_id: u64, ts_ns: u64) {
        let removed = self.images.remove(&handle);
        let debug_name = self
            .debug_names
            .remove(&handle)
            .or_else(|| removed.as_ref().and_then(|i| i.debug_name.clone()));
        if let Some(img) = removed {
            self.push_unbind(RecentUnbind {
                seq,
                submit_id,
                timestamp_ns: ts_ns,
                kind: UnbindKind::ImageDestroyed,
                queue: None,
                resource_handle: handle,
                debug_name,
                va_start: None,
                va_size: None,
                resource_offset: 0,
                size: 0,
                previous_memory: img.memory.map(|(m, _)| m),
                previous_memory_offset: img.memory.map(|(_, o)| o),
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn on_sparse_buffer_bind(
        &mut self,
        queue: u64,
        buffer: u64,
        resource_offset: u64,
        size: u64,
        memory: u64,
        memory_offset: u64,
        flags: u32,
        seq: u64,
        submit_id: u64,
        ts_ns: u64,
    ) {
        let (bda, debug_name, removed) = match self.buffers.get_mut(&buffer) {
            Some(buf) => {
                buf.sparse = true;
                if !matches!(buf.binding, BufferBinding::Sparse { .. }) {
                    buf.binding = BufferBinding::Sparse {
                        extents: BTreeMap::new(),
                    };
                }
                let removed = match &mut buf.binding {
                    BufferBinding::Sparse { extents } => {
                        if memory == 0 {
                            remove_sparse_extent(extents, resource_offset, size)
                        } else {
                            insert_sparse_extent(
                                extents,
                                resource_offset,
                                size,
                                memory,
                                memory_offset,
                                flags,
                            )
                        }
                    }
                    _ => Vec::new(),
                };
                (buf.bda, buf.debug_name.clone(), removed)
            }
            None => (None, self.debug_names.get(&buffer).cloned(), Vec::new()),
        };

        if memory == 0 {
            let va_start = bda.map(|base| base.saturating_add(resource_offset));
            let prev = removed.first();
            self.push_unbind(RecentUnbind {
                seq,
                submit_id,
                timestamp_ns: ts_ns,
                kind: UnbindKind::SparseBufferUnbind,
                queue: Some(queue),
                resource_handle: buffer,
                debug_name,
                va_start,
                va_size: va_start.map(|_| size),
                resource_offset,
                size,
                previous_memory: prev.map(|p| p.memory),
                previous_memory_offset: prev.map(|p| p.memory_offset),
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn on_sparse_image_unbind(
        &mut self,
        queue: u64,
        image: u64,
        opaque: bool,
        resource_offset: u64,
        size: u64,
        seq: u64,
        submit_id: u64,
        ts_ns: u64,
    ) {
        let debug_name = self
            .images
            .get(&image)
            .and_then(|i| i.debug_name.clone())
            .or_else(|| self.debug_names.get(&image).cloned());
        self.push_unbind(RecentUnbind {
            seq,
            submit_id,
            timestamp_ns: ts_ns,
            kind: if opaque {
                UnbindKind::SparseImageOpaqueUnbind
            } else {
                UnbindKind::SparseImageUnbind
            },
            queue: Some(queue),
            resource_handle: image,
            debug_name,
            va_start: None,
            va_size: None,
            resource_offset,
            size,
            previous_memory: None,
            previous_memory_offset: None,
        });
    }

    pub fn clear_device(&mut self, device: u64) {
        let dead_buffers: Vec<u64> = self
            .buffers
            .iter()
            .filter(|(_, b)| b.device == device)
            .map(|(h, _)| *h)
            .collect();
        for h in dead_buffers {
            if let Some(b) = self.buffers.remove(&h) {
                self.remove_from_bda_index(b.bda, h);
            }
        }
        self.images.retain(|_, i| i.device != device);
        self.memories.retain(|_, m| m.device != device);
        self.mem_type_counters.retain(|(d, _), _| *d != device);
    }

    fn remove_from_bda_index(&mut self, bda: Option<u64>, handle: u64) {
        let Some(base) = bda else {
            return;
        };
        if let Some(list) = self.bda_index.get_mut(&base) {
            list.retain(|&h| h != handle);
            if list.is_empty() {
                self.bda_index.remove(&base);
            }
        }
    }

    fn push_unbind(&mut self, ev: RecentUnbind) {
        if self.recent_unbinds.len() >= MAX_RECENT_UNBINDS {
            self.recent_unbinds.pop_front();
        }
        self.recent_unbinds.push_back(ev);
    }

    /// Reverse-lookup a faulting GPU virtual address against live BDA buffers,
    /// sparse tile maps, recent unbinds/destroys, and nearest neighboring buffers.
    pub fn resolve_va(
        &self,
        va: u64,
        precision: u64,
        fault_ns: u64,
        current_submit_id: u64,
    ) -> AddressLookup {
        // 1. Check live BDA buffers containing `va`.
        // Scan backwards from `..=va` (usually hits on the very first entry; continue only if
        // an earlier huge buffer like a 256 GiB sparse aperture encloses smaller buffers).
        let mut live_hit: Option<&BufferRecord> = None;
        for (&base, handles) in self.bda_index.range(..=va).rev() {
            for &h in handles {
                if let Some(buf) = self.buffers.get(&h)
                    && va >= base
                    && va < base.saturating_add(buf.size)
                {
                    // Prefer the smallest enclosing buffer if overlapping.
                    if live_hit.is_none_or(|prev| buf.size < prev.size) {
                        live_hit = Some(buf);
                    }
                }
            }
            // If we already found a non-sparse exact buffer or we've walked > 512 entries, stop.
            if live_hit.is_some() {
                break;
            }
        }
        // Also check if any sparse buffer encloses `va` when a smaller non-enclosing buffer sat between
        // the sparse buffer's base and `va`.
        if live_hit.is_none() {
            for buf in self.buffers.values() {
                if let Some(base) = buf.bda
                    && va >= base
                    && va < base.saturating_add(buf.size)
                    && live_hit.is_none_or(|prev| buf.size < prev.size)
                {
                    live_hit = Some(buf);
                }
            }
        }

        if let Some(buf) = live_hit {
            let base = buf.bda.unwrap_or(0);
            let offset = va - base;
            match &buf.binding {
                BufferBinding::Dedicated {
                    memory,
                    memory_offset,
                    ..
                } => {
                    let mem_freed = self.memories.get(memory).map(|m| m.freed).unwrap_or(false);
                    let recent_unbind = if mem_freed {
                        self.find_recent_memory_free(*memory, fault_ns, current_submit_id)
                    } else {
                        None
                    };
                    let status = if mem_freed {
                        "mapped_dedicated_memory_freed"
                    } else {
                        "mapped_dedicated"
                    };
                    return AddressLookup {
                        status: status.into(),
                        live_buffer: Some(LiveBufferMatch {
                            buffer: buf.handle,
                            buffer_hex: format!("0x{:x}", buf.handle),
                            debug_name: buf.debug_name.clone(),
                            base_va: base,
                            base_va_hex: format!("0x{:x}", base),
                            buffer_size: buf.size,
                            offset,
                            offset_hex: format!("0x{:x}", offset),
                            sparse: buf.sparse,
                            binding_state: status.into(),
                            memory: Some(*memory),
                            memory_offset: Some(memory_offset.saturating_add(offset)),
                            memory_freed: Some(mem_freed),
                            sparse_tile_offset: None,
                            sparse_tile_size: None,
                            nearest_sparse_tile: None,
                        }),
                        recent_unbind,
                        nearest_below: None,
                        nearest_above: None,
                        precision_note: None,
                    };
                }
                BufferBinding::Sparse { extents } => {
                    if let Some(ext) = find_sparse_extent(extents, offset) {
                        let mem_freed = self
                            .memories
                            .get(&ext.memory)
                            .map(|m| m.freed)
                            .unwrap_or(false);
                        let status = if mem_freed {
                            "mapped_sparse_tile_memory_freed"
                        } else {
                            "mapped_sparse_tile"
                        };
                        let recent_unbind = if mem_freed {
                            self.find_recent_memory_free(ext.memory, fault_ns, current_submit_id)
                        } else {
                            None
                        };
                        return AddressLookup {
                            status: status.into(),
                            live_buffer: Some(LiveBufferMatch {
                                buffer: buf.handle,
                                buffer_hex: format!("0x{:x}", buf.handle),
                                debug_name: buf.debug_name.clone(),
                                base_va: base,
                                base_va_hex: format!("0x{:x}", base),
                                buffer_size: buf.size,
                                offset,
                                offset_hex: format!("0x{:x}", offset),
                                sparse: true,
                                binding_state: status.into(),
                                memory: Some(ext.memory),
                                memory_offset: Some(
                                    ext.memory_offset.saturating_add(offset - ext.offset),
                                ),
                                memory_freed: Some(mem_freed),
                                sparse_tile_offset: Some(ext.offset),
                                sparse_tile_size: Some(ext.size),
                                nearest_sparse_tile: None,
                            }),
                            recent_unbind,
                            nearest_below: None,
                            nearest_above: None,
                            precision_note: None,
                        };
                    }
                    // Unmapped hole inside a live sparse buffer! Check recent sparse unbinds first.
                    let recent = self.find_recent_unbind_for_va(
                        va,
                        precision,
                        Some((buf.handle, offset)),
                        fault_ns,
                        current_submit_id,
                    );
                    let nearest_tile = find_nearest_sparse_tile(extents, offset);
                    let status = if recent.is_some() {
                        "recently_unbound_sparse_tile"
                    } else {
                        "unmapped_sparse_hole"
                    };
                    return AddressLookup {
                        status: status.into(),
                        live_buffer: Some(LiveBufferMatch {
                            buffer: buf.handle,
                            buffer_hex: format!("0x{:x}", buf.handle),
                            debug_name: buf.debug_name.clone(),
                            base_va: base,
                            base_va_hex: format!("0x{:x}", base),
                            buffer_size: buf.size,
                            offset,
                            offset_hex: format!("0x{:x}", offset),
                            sparse: true,
                            binding_state: status.into(),
                            memory: None,
                            memory_offset: None,
                            memory_freed: None,
                            sparse_tile_offset: None,
                            sparse_tile_size: None,
                            nearest_sparse_tile: nearest_tile,
                        }),
                        recent_unbind: recent,
                        nearest_below: None,
                        nearest_above: None,
                        precision_note: None,
                    };
                }
                BufferBinding::Unbound => {
                    return AddressLookup {
                        status: "unbound_buffer".into(),
                        live_buffer: Some(LiveBufferMatch {
                            buffer: buf.handle,
                            buffer_hex: format!("0x{:x}", buf.handle),
                            debug_name: buf.debug_name.clone(),
                            base_va: base,
                            base_va_hex: format!("0x{:x}", base),
                            buffer_size: buf.size,
                            offset,
                            offset_hex: format!("0x{:x}", offset),
                            sparse: buf.sparse,
                            binding_state: "unbound".into(),
                            memory: None,
                            memory_offset: None,
                            memory_freed: None,
                            sparse_tile_offset: None,
                            sparse_tile_size: None,
                            nearest_sparse_tile: None,
                        }),
                        recent_unbind: None,
                        nearest_below: None,
                        nearest_above: None,
                        precision_note: None,
                    };
                }
            }
        }

        // 2. Not inside any live BDA buffer -> check recent destroys / unbinds AND nearest neighbors.
        let recent =
            self.find_recent_unbind_for_va(va, precision, None, fault_ns, current_submit_id);
        let (nearest_below, nearest_above) = self.find_nearest_neighbors(va);

        // Check precision window overlap if exact VA missed live buffers.
        let precision_note = if precision > 1 {
            let mask = precision.saturating_sub(1);
            let win_start = va & !mask;
            let win_end = win_start.saturating_add(precision);
            let mut hits = Vec::new();
            for buf in self.buffers.values() {
                if let Some(base) = buf.bda {
                    let end = base.saturating_add(buf.size);
                    if base < win_end && end > win_start {
                        hits.push(format!(
                            "buffer 0x{:x} [0x{:x}..0x{:x})",
                            buf.handle, base, end
                        ));
                    }
                }
            }
            if hits.is_empty() {
                None
            } else {
                Some(format!(
                    "precision window [0x{:x}..0x{:x}) overlaps {}",
                    win_start,
                    win_end,
                    hits.join(", ")
                ))
            }
        } else {
            None
        };

        let status = match &recent {
            Some(r) if r.kind == UnbindKind::BufferDestroyed => "recently_destroyed_buffer",
            Some(_) => "recently_unbound_va",
            None if nearest_below.is_some() || nearest_above.is_some() => "unmapped_near_buffer",
            None => "unmapped",
        };

        AddressLookup {
            status: status.into(),
            live_buffer: None,
            recent_unbind: recent,
            nearest_below,
            nearest_above,
            precision_note,
        }
    }

    fn find_recent_memory_free(
        &self,
        memory: u64,
        fault_ns: u64,
        current_submit_id: u64,
    ) -> Option<RecentUnbindMatch> {
        self.recent_unbinds
            .iter()
            .rev()
            .find(|ev| ev.kind == UnbindKind::MemoryFreed && ev.resource_handle == memory)
            .map(|ev| make_unbind_match(ev, None, fault_ns, current_submit_id))
    }

    fn find_recent_unbind_for_va(
        &self,
        va: u64,
        precision: u64,
        buffer_and_offset: Option<(u64, u64)>,
        fault_ns: u64,
        current_submit_id: u64,
    ) -> Option<RecentUnbindMatch> {
        // Exact match first (newest first).
        for ev in self.recent_unbinds.iter().rev() {
            if let (Some(va_start), Some(va_size)) = (ev.va_start, ev.va_size)
                && va >= va_start
                && va < va_start.saturating_add(va_size)
            {
                return Some(make_unbind_match(
                    ev,
                    Some(va - va_start),
                    fault_ns,
                    current_submit_id,
                ));
            }
            if let Some((buf, off)) = buffer_and_offset
                && ev.resource_handle == buf
                && off >= ev.resource_offset
                && off < ev.resource_offset.saturating_add(ev.size)
            {
                return Some(make_unbind_match(
                    ev,
                    Some(off - ev.resource_offset),
                    fault_ns,
                    current_submit_id,
                ));
            }
        }
        // Fallback: precision window overlap (when hardware reports page-aligned VA).
        if precision > 1 {
            let mask = precision.saturating_sub(1);
            let win_start = va & !mask;
            let win_end = win_start.saturating_add(precision);
            for ev in self.recent_unbinds.iter().rev() {
                if let (Some(va_start), Some(va_size)) = (ev.va_start, ev.va_size) {
                    let va_end = va_start.saturating_add(va_size);
                    if va_start < win_end && va_end > win_start {
                        let off = va.saturating_sub(va_start);
                        return Some(make_unbind_match(
                            ev,
                            Some(off),
                            fault_ns,
                            current_submit_id,
                        ));
                    }
                }
            }
        }
        None
    }

    fn find_nearest_neighbors(&self, va: u64) -> (Option<NeighborBuffer>, Option<NeighborBuffer>) {
        let mut best_below: Option<NeighborBuffer> = None;
        let mut best_above: Option<NeighborBuffer> = None;

        for buf in self.buffers.values() {
            let Some(base) = buf.bda else {
                continue;
            };
            let end = base.saturating_add(buf.size);
            if end <= va {
                let dist = va - end;
                if best_below
                    .as_ref()
                    .is_none_or(|cur| dist < cur.distance_bytes)
                {
                    best_below = Some(NeighborBuffer {
                        buffer: buf.handle,
                        buffer_hex: format!("0x{:x}", buf.handle),
                        debug_name: buf.debug_name.clone(),
                        base_va: base,
                        base_va_hex: format!("0x{:x}", base),
                        size: buf.size,
                        sparse: buf.sparse,
                        distance_bytes: dist,
                        distance_hex: format!("+0x{:x}", dist),
                        offset_from_base: (va - base).min(i64::MAX as u64) as i64,
                    });
                }
            } else if base > va {
                let dist = base - va;
                if best_above
                    .as_ref()
                    .is_none_or(|cur| dist < cur.distance_bytes)
                {
                    best_above = Some(NeighborBuffer {
                        buffer: buf.handle,
                        buffer_hex: format!("0x{:x}", buf.handle),
                        debug_name: buf.debug_name.clone(),
                        base_va: base,
                        base_va_hex: format!("0x{:x}", base),
                        size: buf.size,
                        sparse: buf.sparse,
                        distance_bytes: dist,
                        distance_hex: format!("-0x{:x}", dist),
                        offset_from_base: -((dist).min(i64::MAX as u64) as i64),
                    });
                }
            }
        }
        (best_below, best_above)
    }
}

fn make_unbind_match(
    ev: &RecentUnbind,
    offset_in_unbind: Option<u64>,
    fault_ns: u64,
    current_submit_id: u64,
) -> RecentUnbindMatch {
    let delta_ns = fault_ns.saturating_sub(ev.timestamp_ns);
    RecentUnbindMatch {
        kind: ev.kind,
        resource_handle: ev.resource_handle,
        resource_handle_hex: format!("0x{:x}", ev.resource_handle),
        debug_name: ev.debug_name.clone(),
        va_start: ev.va_start,
        va_start_hex: ev.va_start.map(|v| format!("0x{:x}", v)),
        va_size: ev.va_size,
        resource_offset: ev.resource_offset,
        size: ev.size,
        offset_in_unbind,
        previous_memory: ev.previous_memory,
        previous_memory_offset: ev.previous_memory_offset,
        queue: ev.queue,
        seq: ev.seq,
        submit_id: ev.submit_id,
        submits_ago: current_submit_id.saturating_sub(ev.submit_id),
        ms_ago: (delta_ns as f64) / 1_000_000.0,
    }
}
