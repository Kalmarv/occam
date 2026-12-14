#![allow(unsafe_op_in_unsafe_fn)]
//! Offline compute replay. No original process or external replay tool is used.
use anyhow::{Context, Result, bail, ensure};
use ash::{Entry, vk};
use occam_vk_store::{Buffer, Dispatch, Store};
use std::{
    collections::{HashMap, HashSet},
    ffi::CString,
    path::Path,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayOutput {
    pub buffer: u64,
    pub offset: u64,
    pub bytes: Vec<u8>,
}

fn load_capture(path: &Path, id: i64) -> Result<Dispatch> {
    let store = Store::read(path)?;
    // Pin a coherent database view while reading the associated blobs.
    store.db.execute_batch("BEGIN")?;
    let capture = store.dispatch(id)?;
    store.require_dispatch_journal(id, &capture)?;
    validate_contract(&capture, &store.dispatch_contract(id)?)?;
    Ok(capture)
}

/// Re-execute the captured operation and return fresh GPU bytes for all declared
/// accesses. Expected output bytes do not affect replay or its returned bytes.
pub fn replay(path: &Path, id: i64) -> Result<Vec<ReplayOutput>> {
    let capture = load_capture(path, id)?;
    validate_impl(&capture, false)?;
    unsafe { replay_gpu(&capture) }.with_context(|| format!("dispatch {id} ({})", capture.label))
}

pub fn verify(path: &Path, id: i64) -> Result<()> {
    let capture = load_capture(path, id)?;
    ensure!(
        capture.label.starts_with("native-layer/"),
        "verification requires a native journal-linked dispatch"
    );
    validate(&capture)?;
    ensure!(
        capture
            .accesses
            .iter()
            .any(|a| a.write && a.before != a.after),
        "unchanged writable checkpoints cannot distinguish this dispatch from a skipped dispatch"
    );
    let outputs = unsafe { replay_gpu(&capture) }
        .with_context(|| format!("dispatch {id} ({})", capture.label))?;
    compare(&capture, &outputs)
}

/// Compare a replay result without executing Vulkan again.
pub fn compare(capture: &Dispatch, outputs: &[ReplayOutput]) -> Result<()> {
    ensure!(
        capture.accesses.iter().any(|a| a.write),
        "no writable output checkpoint"
    );
    ensure!(
        outputs.len() == capture.accesses.len(),
        "replay output count mismatch"
    );
    for (index, (a, output)) in capture.accesses.iter().zip(outputs).enumerate() {
        ensure!(
            output.buffer == a.buffer
                && output.offset == a.offset
                && output.bytes.len() as u64 == a.size,
            "replay output slot/range mismatch at {index}"
        );
        let expected = a.after.as_ref().context("missing output checkpoint")?;
        ensure!(
            expected.len() == output.bytes.len(),
            "output checkpoint length mismatch"
        );
        if let Some(j) = output.bytes.iter().zip(expected).position(|(x, y)| x != y) {
            bail!(
                "output mismatch access {index}, buffer {}, byte {:#x}: expected {:02x}, got {:02x}",
                a.buffer,
                a.offset + j as u64,
                expected[j],
                output.bytes[j]
            );
        }
    }
    Ok(())
}

/// Only reviewed shader contracts can establish complete BDA reachability.
/// A declaration alone cannot prove that an arbitrary shader has no indirect
/// pointer reads. Bind the known shader and exact slots to its access semantics.
pub fn validate_contract(d: &Dispatch, manifest: &serde_json::Value) -> Result<()> {
    let known: serde_json::Value = serde_json::from_str(include_str!("../copy-xor.json"))?;
    ensure!(
        *manifest == known,
        "unknown or modified compute access contract"
    );
    let code: Vec<_> = d.spirv.iter().flat_map(|v| v.to_le_bytes()).collect();
    ensure!(
        blake3::hash(&code).to_hex().as_str() == known["shader_blake3"].as_str().unwrap(),
        "shader differs from reviewed access contract; arbitrary GPU pointer access unsupported"
    );
    ensure!(
        d.entry == "main" && d.push.len() == 24,
        "entry/push differs from access contract"
    );
    let count = u32::from_le_bytes(d.push[16..20].try_into()?);
    ensure!(
        count > 0 && d.groups == [count.div_ceil(256), 1, 1],
        "dispatch groups differ from contract push count"
    );
    let size = u64::from(count) * 4;
    ensure!(
        d.accesses.len() == 2 && d.relocations.len() == 2,
        "access/relocation slot count differs from contract"
    );
    for (i, a) in d.accesses.iter().enumerate() {
        let push_offset = (i * 8) as u32;
        let matches: Vec<_> = d
            .relocations
            .iter()
            .filter(|r| r.push_offset == push_offset)
            .collect();
        ensure!(
            matches.len() == 1,
            "missing/duplicate contract relocation slot {push_offset}"
        );
        let r = matches[0];
        ensure!(
            a.buffer == r.buffer
                && a.offset == r.offset
                && a.size == size
                && a.read == (i == 0)
                && a.write == (i == 1),
            "access slot {i} range/role differs from contract"
        );
    }
    Ok(())
}

fn end(offset: u64, size: u64) -> Result<u64> {
    offset.checked_add(size).context("range overflow")
}

/// Resolve a virtual range into allocation-relative spans; gaps are never filled in.
fn spans(b: &Buffer, offset: u64, size: u64) -> Result<Vec<(u64, u64, usize)>> {
    let limit = end(offset, size)?;
    ensure!(limit <= b.size, "range exceeds buffer {}", b.id);
    let mut cursor = offset;
    let mut out = Vec::new();
    let mut binds: Vec<_> = b.binds.iter().collect();
    binds.sort_by_key(|m| m.offset);
    for m in binds {
        let stop = end(m.offset, m.size)?;
        if stop <= cursor {
            continue;
        }
        if cursor == limit {
            break;
        }
        ensure!(
            m.offset <= cursor,
            "unbound gap in buffer {} at {cursor:#x}",
            b.id
        );
        let n = (stop.min(limit) - cursor) as usize;
        out.push((m.allocation, end(m.memory_offset, cursor - m.offset)?, n));
        cursor += n as u64;
    }
    ensure!(
        cursor == limit,
        "unbound tail in buffer {} at {cursor:#x}",
        b.id
    );
    Ok(out)
}

pub fn validate(d: &Dispatch) -> Result<()> {
    validate_impl(d, true)
}

fn validate_impl(d: &Dispatch, expected: bool) -> Result<()> {
    ensure!(
        d.complete_accesses,
        "capture does not declare complete resource accesses"
    );
    ensure!(d.gaps.is_empty(), "capture gaps: {:?}", d.gaps);
    ensure!(!d.accesses.is_empty(), "no captured accesses to verify");
    ensure!(
        d.accesses.iter().any(|a| a.write),
        "no writable output checkpoint"
    );
    ensure!(
        d.push.len().is_multiple_of(4),
        "push constants are not word aligned"
    );
    ensure!(!d.entry.is_empty(), "empty shader entry");
    CString::new(d.entry.as_str())?;
    ensure!(
        d.spirv.len() >= 5 && d.spirv[0] == 0x07230203,
        "invalid SPIR-V header"
    );
    ensure!(
        d.spirv[1] <= 0x00010600,
        "SPIR-V newer than Vulkan 1.3 unsupported"
    );
    let mut i = 5;
    while i < d.spirv.len() {
        let n = (d.spirv[i] >> 16) as usize;
        let op = d.spirv[i] & 65535;
        ensure!(
            n > 0 && i + n <= d.spirv.len(),
            "malformed SPIR-V instruction"
        );
        if op == 17 {
            ensure!(
                n == 2 && matches!(d.spirv[i + 1], 1 | 11 | 5347),
                "unsupported SPIR-V capability"
            );
        }
        if op == 14 {
            ensure!(
                n == 3 && d.spirv[i + 1] == 5348 && d.spirv[i + 2] == 1,
                "unsupported SPIR-V memory model"
            );
        }
        ensure!(op != 331, "execution-mode IDs unsupported");
        // Descriptor-backed variables require a separate replay path; silently
        // constructing an empty descriptor layout would produce invalid execution.
        if op == 59 {
            // OpVariable
            ensure!(n >= 4, "malformed OpVariable");
            ensure!(
                !matches!(d.spirv[i + 3], 0 | 2 | 12),
                "descriptor resources unsupported by BDA replay"
            );
        }
        // Specialization constants lack captured specialization state in schema v1.
        ensure!(
            !(48..=52).contains(&op),
            "specialization constants unsupported"
        );
        i += n;
    }
    local_size(d)?;
    let mut ids = HashSet::new();
    for a in &d.allocations {
        ensure!(
            a.size > 0 && ids.insert(a.id),
            "invalid/duplicate allocation"
        );
    }
    ids.clear();
    for b in &d.buffers {
        ensure!(
            b.size > 0 && b.address != 0 && ids.insert(b.id),
            "invalid/duplicate buffer"
        );
        end(b.address, b.size)?;
        let mut binds: Vec<_> = b.binds.iter().collect();
        binds.sort_by_key(|m| m.offset);
        let mut previous = 0;
        for m in binds {
            ensure!(
                m.size > 0 && m.offset >= previous,
                "overlapping/empty bindings"
            );
            previous = end(m.offset, m.size)?;
            ensure!(previous <= b.size, "binding outside buffer");
            let a = d
                .allocations
                .iter()
                .find(|a| a.id == m.allocation)
                .context("unknown bound allocation")?;
            ensure!(
                end(m.memory_offset, m.size)? <= a.size,
                "binding outside allocation"
            );
        }
        if !b.sparse {
            ensure!(
                b.binds.len() == 1 && b.binds[0].offset == 0 && b.binds[0].size == b.size,
                "incomplete ordinary buffer binding"
            );
        }
    }
    for (i, b) in d.buffers.iter().enumerate() {
        for other in &d.buffers[..i] {
            ensure!(
                b.address >= end(other.address, other.size)?
                    || other.address >= end(b.address, b.size)?,
                "ambiguous captured address ranges"
            );
        }
    }
    // Physical aliases require sparse residency aliasing features and introduce
    // ambiguous snapshots. Reject them explicitly in the initial compute path.
    let bindings: Vec<_> = d.buffers.iter().flat_map(|b| b.binds.iter()).collect();
    for (i, m) in bindings.iter().enumerate() {
        for n in &bindings[..i] {
            ensure!(
                m.allocation != n.allocation
                    || m.memory_offset >= end(n.memory_offset, n.size)?
                    || n.memory_offset >= end(m.memory_offset, m.size)?,
                "physical binding aliases unsupported"
            );
        }
    }
    for (i, a) in d.accesses.iter().enumerate() {
        ensure!(a.size > 0 && (a.read || a.write), "empty access");
        ensure!(
            a.offset % 4 == 0 && a.size % 4 == 0,
            "unaligned buffer transfer access unsupported"
        );
        let b = d
            .buffers
            .iter()
            .find(|b| b.id == a.buffer)
            .context("access references unknown buffer")?;
        spans(b, a.offset, a.size)?;
        ensure!(
            a.before.as_ref().map(|v| v.len() as u64) == Some(a.size),
            "missing/truncated input snapshot"
        );
        if expected {
            ensure!(
                a.after.as_ref().map(|v| v.len() as u64) == Some(a.size),
                "missing/truncated output snapshot"
            );
        }
        if expected && !a.write {
            ensure!(a.before == a.after, "read-only capture changed");
        }
        for bytes in [
            a.before.as_ref(),
            if expected { a.after.as_ref() } else { None },
        ]
        .into_iter()
        .flatten()
        {
            for p in (0..bytes.len().saturating_sub(7)).step_by(4) {
                let address = u64::from_le_bytes(bytes[p..p + 8].try_into()?);
                ensure!(
                    !d.buffers
                        .iter()
                        .any(|b| address >= b.address && address < b.address + b.size),
                    "embedded possible BDA in resource snapshot; data relocations unsupported"
                );
            }
        }
        for other in &d.accesses[..i] {
            ensure!(
                a.buffer != other.buffer
                    || a.offset >= end(other.offset, other.size)?
                    || other.offset >= end(a.offset, a.size)?,
                "overlapping declared accesses unsupported"
            );
        }
    }
    let mut offsets = HashSet::new();
    for r in &d.relocations {
        let p = r.push_offset as usize;
        ensure!(
            p.is_multiple_of(4) && p.checked_add(8).is_some_and(|e| e <= d.push.len()),
            "invalid BDA push offset"
        );
        ensure!(
            (p..p + 8).all(|v| offsets.insert(v)),
            "overlapping BDA relocations"
        );
        let b = d
            .buffers
            .iter()
            .find(|b| b.id == r.buffer)
            .context("relocation references unknown buffer")?;
        ensure!(r.offset < b.size, "relocation outside buffer");
        ensure!(
            u64::from_le_bytes(d.push[p..p + 8].try_into()?) == end(b.address, r.offset)?,
            "captured BDA disagrees with relocation"
        );
        ensure!(
            d.accesses
                .iter()
                .any(|a| a.buffer == b.id && r.offset >= a.offset && r.offset < a.offset + a.size),
            "relocation outside declared access"
        );
    }
    ensure!(
        !d.relocations.is_empty(),
        "BDA replay requires explicit relocations"
    );
    // Never guess an unrecorded relocation. Conservatively reject address-shaped
    // values inside known resource ranges unless their exact offset was recorded.
    for p in (0..d.push.len().saturating_sub(7)).step_by(4) {
        let address = u64::from_le_bytes(d.push[p..p + 8].try_into()?);
        if d.buffers
            .iter()
            .any(|b| address >= b.address && address < b.address + b.size)
        {
            ensure!(
                d.relocations.iter().any(|r| r.push_offset as usize == p),
                "unrecorded possible BDA at push offset {p}"
            );
        }
    }
    Ok(())
}

fn local_size(c: &Dispatch) -> Result<[u32; 3]> {
    let mut i = 5;
    let mut entry = None;
    let mut modes = Vec::new();
    while i < c.spirv.len() {
        let n = (c.spirv[i] >> 16) as usize;
        let op = c.spirv[i] & 65535;
        if op == 15 {
            ensure!(n >= 4, "malformed entry point");
            let bytes: Vec<_> = c.spirv[i + 3..i + n]
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .take_while(|b| *b != 0)
                .collect();
            if bytes == c.entry.as_bytes() {
                ensure!(
                    c.spirv[i + 1] == 5 && entry.is_none(),
                    "ambiguous/non-compute entry"
                );
                entry = Some(c.spirv[i + 2]);
            }
        }
        if op == 16 {
            ensure!(n >= 3, "malformed execution mode");
            ensure!(
                c.spirv[i + 2] == 17 && n == 6,
                "unsupported compute execution mode"
            );
            modes.push((
                c.spirv[i + 1],
                [c.spirv[i + 3], c.spirv[i + 4], c.spirv[i + 5]],
            ));
        }
        i += n;
    }
    let entry = entry.context("captured compute entry not present")?;
    let selected: Vec<_> = modes.iter().filter(|(id, _)| *id == entry).collect();
    ensure!(selected.len() == 1, "missing/ambiguous literal local size");
    let size = selected[0].1;
    ensure!(size.iter().all(|v| *v > 0), "zero local size");
    Ok(size)
}

struct Gpu {
    _entry: Entry,
    instance: ash::Instance,
    device: Option<ash::Device>,
    buffers: Vec<vk::Buffer>,
    memories: Vec<vk::DeviceMemory>,
    pipeline: vk::Pipeline,
    layout: vk::PipelineLayout,
    shader: vk::ShaderModule,
    pool: vk::CommandPool,
    fence: vk::Fence,
}
impl Drop for Gpu {
    fn drop(&mut self) {
        unsafe {
            if let Some(d) = &self.device {
                let _ = d.device_wait_idle();
                d.destroy_fence(self.fence, None);
                d.destroy_command_pool(self.pool, None);
                d.destroy_pipeline(self.pipeline, None);
                d.destroy_pipeline_layout(self.layout, None);
                d.destroy_shader_module(self.shader, None);
                for b in &self.buffers {
                    d.destroy_buffer(*b, None);
                }
                for m in &self.memories {
                    d.free_memory(*m, None);
                }
                d.destroy_device(None);
            }
            self.instance.destroy_instance(None);
        }
    }
}

unsafe fn replay_gpu(c: &Dispatch) -> Result<Vec<ReplayOutput>> {
    let entry = Entry::load().context("load Vulkan loader")?;
    let app = vk::ApplicationInfo::default().api_version(vk::API_VERSION_1_3);
    let instance = entry.create_instance(
        &vk::InstanceCreateInfo::default().application_info(&app),
        None,
    )?;
    let mut gpu = Gpu {
        _entry: entry,
        instance,
        device: None,
        buffers: vec![],
        memories: vec![],
        pipeline: vk::Pipeline::null(),
        layout: vk::PipelineLayout::null(),
        shader: vk::ShaderModule::null(),
        pool: vk::CommandPool::null(),
        fence: vk::Fence::null(),
    };
    let sparse = c.buffers.iter().any(|b| b.sparse);
    let mut selected = None;
    for pd in gpu.instance.enumerate_physical_devices()? {
        if gpu.instance.get_physical_device_properties(pd).api_version < vk::API_VERSION_1_3 {
            continue;
        }
        let mut bda = vk::PhysicalDeviceBufferDeviceAddressFeatures::default();
        let mut features = vk::PhysicalDeviceFeatures2::default().push_next(&mut bda);
        gpu.instance
            .get_physical_device_features2(pd, &mut features);
        let f = features.features;
        if bda.buffer_device_address == 0
            || f.shader_int64 == 0
            || (sparse && (f.sparse_binding == 0 || f.sparse_residency_buffer == 0))
        {
            continue;
        }
        let needed = vk::QueueFlags::COMPUTE
            | if sparse {
                vk::QueueFlags::SPARSE_BINDING
            } else {
                vk::QueueFlags::empty()
            };
        if let Some(q) = gpu
            .instance
            .get_physical_device_queue_family_properties(pd)
            .iter()
            .position(|q| q.queue_count > 0 && q.queue_flags.contains(needed))
        {
            selected = Some((pd, q as u32));
            break;
        }
    }
    let (pd, q) =
        selected.context("no Vulkan BDA/int64 compute device with required sparse features")?;
    let properties = gpu.instance.get_physical_device_properties(pd);
    occam_vk_store::report_replay_device(
        properties.device_name_as_c_str()?,
        properties.vendor_id,
        properties.device_id,
        properties.driver_version,
        properties.api_version,
    );
    let limits = properties.limits;
    let local = local_size(c)?;
    let mut invocations = 1u64;
    for (i, n) in local.iter().enumerate() {
        ensure!(
            *n <= limits.max_compute_work_group_size[i],
            "local size exceeds device limit"
        );
        invocations = invocations
            .checked_mul(*n as u64)
            .context("local size overflow")?;
    }
    ensure!(
        invocations <= limits.max_compute_work_group_invocations as u64,
        "local invocations exceed device limit"
    );
    ensure!(
        c.push.len() <= limits.max_push_constants_size as usize,
        "push constants exceed device limit"
    );
    for i in 0..3 {
        ensure!(
            c.groups[i] <= limits.max_compute_work_group_count[i],
            "dispatch exceeds device group limit"
        );
    }
    let queues = [vk::DeviceQueueCreateInfo::default()
        .queue_family_index(q)
        .queue_priorities(&[1.0])];
    let features = vk::PhysicalDeviceFeatures::default()
        .shader_int64(true)
        .sparse_binding(sparse)
        .sparse_residency_buffer(sparse);
    let mut bda =
        vk::PhysicalDeviceBufferDeviceAddressFeatures::default().buffer_device_address(true);
    gpu.device = Some(
        gpu.instance.create_device(
            pd,
            &vk::DeviceCreateInfo::default()
                .queue_create_infos(&queues)
                .enabled_features(&features)
                .push_next(&mut bda),
            None,
        )?,
    );
    let device = gpu.device.as_ref().unwrap();
    let queue = device.get_device_queue(q, 0);
    let memory = gpu.instance.get_physical_device_memory_properties(pd);
    let mut requirements = HashMap::new();
    let mut handles = HashMap::new();
    for b in &c.buffers {
        let flags = if b.sparse {
            vk::BufferCreateFlags::SPARSE_BINDING | vk::BufferCreateFlags::SPARSE_RESIDENCY
        } else {
            vk::BufferCreateFlags::empty()
        };
        let handle = device.create_buffer(
            &vk::BufferCreateInfo::default()
                .flags(flags)
                .size(b.size)
                .usage(
                    vk::BufferUsageFlags::STORAGE_BUFFER
                        | vk::BufferUsageFlags::SHADER_DEVICE_ADDRESS
                        | vk::BufferUsageFlags::TRANSFER_SRC
                        | vk::BufferUsageFlags::TRANSFER_DST,
                ),
            None,
        )?;
        gpu.buffers.push(handle);
        handles.insert(b.id, handle);
        let req = device.get_buffer_memory_requirements(handle);
        for m in &b.binds {
            ensure!(
                m.offset % req.alignment == 0 && m.memory_offset % req.alignment == 0,
                "captured bindings incompatible with replay alignment"
            );
            ensure!(
                !b.sparse || m.size % req.alignment == 0 || m.offset + m.size == b.size,
                "sparse binding size incompatible with replay alignment"
            );
            if !b.sparse {
                let a = c.allocations.iter().find(|a| a.id == m.allocation).unwrap();
                ensure!(
                    end(m.memory_offset, req.size)? <= a.size,
                    "allocation too small for replay requirements"
                );
            }
        }
        requirements.insert(b.id, req);
    }
    let mut memories = HashMap::new();
    for a in &c.allocations {
        let mut bits = u32::MAX;
        let mut used = false;
        for b in &c.buffers {
            if b.binds.iter().any(|m| m.allocation == a.id) {
                bits &= requirements[&b.id].memory_type_bits;
                used = true;
            }
        }
        ensure!(used, "unused allocation in capture");
        let ty = (0..memory.memory_type_count)
            .find(|i| bits & (1 << i) != 0)
            .context("no compatible replay memory")?;
        let mut flags =
            vk::MemoryAllocateFlagsInfo::default().flags(vk::MemoryAllocateFlags::DEVICE_ADDRESS);
        let m = device.allocate_memory(
            &vk::MemoryAllocateInfo::default()
                .allocation_size(a.size)
                .memory_type_index(ty)
                .push_next(&mut flags),
            None,
        )?;
        gpu.memories.push(m);
        memories.insert(a.id, m);
    }
    for b in &c.buffers {
        if b.sparse {
            let binds: Vec<_> = b
                .binds
                .iter()
                .map(|m| {
                    vk::SparseMemoryBind::default()
                        .resource_offset(m.offset)
                        .size(m.size)
                        .memory(memories[&m.allocation])
                        .memory_offset(m.memory_offset)
                })
                .collect();
            let buffers = [vk::SparseBufferMemoryBindInfo::default()
                .buffer(handles[&b.id])
                .binds(&binds)];
            device.queue_bind_sparse(
                queue,
                &[vk::BindSparseInfo::default().buffer_binds(&buffers)],
                vk::Fence::null(),
            )?;
        } else {
            let m = &b.binds[0];
            device.bind_buffer_memory(handles[&b.id], memories[&m.allocation], m.memory_offset)?;
        }
    }
    device.queue_wait_idle(queue)?;
    // Three disjoint staging regions: upload, device-read input proof, output.
    let total = c.accesses.iter().try_fold(0u64, |n, a| end(n, a.size))?;
    let stage_size = total.checked_mul(3).context("staging size overflow")?;
    let staging = device.create_buffer(
        &vk::BufferCreateInfo::default()
            .size(stage_size)
            .usage(vk::BufferUsageFlags::TRANSFER_SRC | vk::BufferUsageFlags::TRANSFER_DST),
        None,
    )?;
    gpu.buffers.push(staging);
    let req = device.get_buffer_memory_requirements(staging);
    let ty = (0..memory.memory_type_count)
        .find(|i| {
            req.memory_type_bits & (1 << i) != 0
                && memory.memory_types[*i as usize]
                    .property_flags
                    .contains(vk::MemoryPropertyFlags::HOST_VISIBLE)
        })
        .context("no host-visible staging memory")?;
    let stage_memory = device.allocate_memory(
        &vk::MemoryAllocateInfo::default()
            .allocation_size(req.size)
            .memory_type_index(ty),
        None,
    )?;
    gpu.memories.push(stage_memory);
    device.bind_buffer_memory(staging, stage_memory, 0)?;
    let mapped =
        device.map_memory(stage_memory, 0, vk::WHOLE_SIZE, vk::MemoryMapFlags::empty())? as *mut u8;
    std::ptr::write_bytes(mapped, 0, usize::try_from(stage_size)?);
    let mut cursor = 0usize;
    for a in &c.accesses {
        let bytes = a.before.as_ref().unwrap();
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), mapped.add(cursor), bytes.len());
        cursor += bytes.len();
    }
    let mapped_ranges = [vk::MappedMemoryRange::default()
        .memory(stage_memory)
        .size(vk::WHOLE_SIZE)];
    device.flush_mapped_memory_ranges(&mapped_ranges)?;
    let mut push = c.push.clone();
    for r in &c.relocations {
        let address = device.get_buffer_device_address(
            &vk::BufferDeviceAddressInfo::default().buffer(handles[&r.buffer]),
        );
        ensure!(address != 0, "replay buffer has no device address");
        push[r.push_offset as usize..r.push_offset as usize + 8]
            .copy_from_slice(&end(address, r.offset)?.to_le_bytes());
    }
    gpu.shader =
        device.create_shader_module(&vk::ShaderModuleCreateInfo::default().code(&c.spirv), None)?;
    let ranges = if push.is_empty() {
        vec![]
    } else {
        vec![
            vk::PushConstantRange::default()
                .stage_flags(vk::ShaderStageFlags::COMPUTE)
                .size(push.len() as u32),
        ]
    };
    gpu.layout = device.create_pipeline_layout(
        &vk::PipelineLayoutCreateInfo::default().push_constant_ranges(&ranges),
        None,
    )?;
    let name = CString::new(c.entry.as_str())?;
    let stage = vk::PipelineShaderStageCreateInfo::default()
        .stage(vk::ShaderStageFlags::COMPUTE)
        .module(gpu.shader)
        .name(&name);
    gpu.pipeline = match device.create_compute_pipelines(
        vk::PipelineCache::null(),
        &[vk::ComputePipelineCreateInfo::default()
            .stage(stage)
            .layout(gpu.layout)],
        None,
    ) {
        Ok(v) => v[0],
        Err((v, e)) => {
            for p in v {
                device.destroy_pipeline(p, None);
            }
            bail!("compute pipeline creation: {e:?}");
        }
    };
    gpu.pool = device.create_command_pool(
        &vk::CommandPoolCreateInfo::default().queue_family_index(q),
        None,
    )?;
    let cmd = device.allocate_command_buffers(
        &vk::CommandBufferAllocateInfo::default()
            .command_pool(gpu.pool)
            .level(vk::CommandBufferLevel::PRIMARY)
            .command_buffer_count(1),
    )?[0];
    device.begin_command_buffer(cmd, &vk::CommandBufferBeginInfo::default())?;
    barrier(
        device,
        cmd,
        vk::PipelineStageFlags::HOST,
        vk::PipelineStageFlags::TRANSFER,
        vk::AccessFlags::HOST_WRITE,
        vk::AccessFlags::TRANSFER_READ,
    );
    let mut cursor = 0;
    for a in &c.accesses {
        device.cmd_copy_buffer(
            cmd,
            staging,
            handles[&a.buffer],
            &[vk::BufferCopy::default()
                .src_offset(cursor)
                .dst_offset(a.offset)
                .size(a.size)],
        );
        cursor += a.size;
    }
    barrier(
        device,
        cmd,
        vk::PipelineStageFlags::TRANSFER,
        vk::PipelineStageFlags::TRANSFER,
        vk::AccessFlags::TRANSFER_WRITE,
        vk::AccessFlags::TRANSFER_READ,
    );
    let mut cursor = total;
    for a in &c.accesses {
        device.cmd_copy_buffer(
            cmd,
            handles[&a.buffer],
            staging,
            &[vk::BufferCopy::default()
                .src_offset(a.offset)
                .dst_offset(cursor)
                .size(a.size)],
        );
        cursor += a.size;
    }
    let input = [vk::MemoryBarrier::default()
        .src_access_mask(vk::AccessFlags::TRANSFER_WRITE | vk::AccessFlags::TRANSFER_READ)
        .dst_access_mask(vk::AccessFlags::SHADER_READ | vk::AccessFlags::SHADER_WRITE)];
    device.cmd_pipeline_barrier(
        cmd,
        vk::PipelineStageFlags::TRANSFER,
        vk::PipelineStageFlags::COMPUTE_SHADER,
        vk::DependencyFlags::empty(),
        &input,
        &[],
        &[],
    );
    device.cmd_bind_pipeline(cmd, vk::PipelineBindPoint::COMPUTE, gpu.pipeline);
    if !push.is_empty() {
        device.cmd_push_constants(cmd, gpu.layout, vk::ShaderStageFlags::COMPUTE, 0, &push);
    }
    device.cmd_dispatch(cmd, c.groups[0], c.groups[1], c.groups[2]);
    let output = [vk::MemoryBarrier::default()
        .src_access_mask(vk::AccessFlags::SHADER_WRITE)
        .dst_access_mask(vk::AccessFlags::TRANSFER_READ)];
    device.cmd_pipeline_barrier(
        cmd,
        vk::PipelineStageFlags::COMPUTE_SHADER,
        vk::PipelineStageFlags::TRANSFER,
        vk::DependencyFlags::empty(),
        &output,
        &[],
        &[],
    );
    let mut cursor = total * 2;
    for a in &c.accesses {
        device.cmd_copy_buffer(
            cmd,
            handles[&a.buffer],
            staging,
            &[vk::BufferCopy::default()
                .src_offset(a.offset)
                .dst_offset(cursor)
                .size(a.size)],
        );
        cursor += a.size;
    }
    barrier(
        device,
        cmd,
        vk::PipelineStageFlags::TRANSFER,
        vk::PipelineStageFlags::HOST,
        vk::AccessFlags::TRANSFER_WRITE,
        vk::AccessFlags::HOST_READ,
    );
    device.end_command_buffer(cmd)?;
    gpu.fence = device.create_fence(&vk::FenceCreateInfo::default(), None)?;
    let commands = [cmd];
    device.queue_submit(
        queue,
        &[vk::SubmitInfo::default().command_buffers(&commands)],
        gpu.fence,
    )?;
    device.wait_for_fences(&[gpu.fence], true, 60_000_000_000)?;
    device.invalidate_mapped_memory_ranges(&mapped_ranges)?;
    let mut cursor = 0usize;
    let mut outputs = Vec::new();
    for (index, a) in c.accesses.iter().enumerate() {
        {
            let expected = a.before.as_ref().unwrap();
            let actual =
                std::slice::from_raw_parts(mapped.add(total as usize + cursor), a.size as usize);
            if let Some(j) = actual.iter().zip(expected).position(|(x, y)| x != y) {
                bail!(
                    "input mismatch access {index}, buffer {}, byte {:#x}: expected {:02x}, got {:02x}",
                    a.buffer,
                    a.offset + j as u64,
                    expected[j],
                    actual[j]
                );
            }
        }
        let bytes =
            std::slice::from_raw_parts(mapped.add((total * 2) as usize + cursor), a.size as usize)
                .to_vec();
        outputs.push(ReplayOutput {
            buffer: a.buffer,
            offset: a.offset,
            bytes,
        });
        cursor += a.size as usize;
    }
    Ok(outputs)
}

unsafe fn barrier(
    d: &ash::Device,
    cmd: vk::CommandBuffer,
    src: vk::PipelineStageFlags,
    dst: vk::PipelineStageFlags,
    src_access: vk::AccessFlags,
    dst_access: vk::AccessFlags,
) {
    d.cmd_pipeline_barrier(
        cmd,
        src,
        dst,
        vk::DependencyFlags::empty(),
        &[vk::MemoryBarrier::default()
            .src_access_mask(src_access)
            .dst_access_mask(dst_access)],
        &[],
        &[],
    );
}
