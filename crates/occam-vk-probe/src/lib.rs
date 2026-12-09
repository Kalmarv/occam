#![allow(unsafe_op_in_unsafe_fn)]
//! Explicit native dispatch capture. The caller supplies live allocation/bind metadata,
//! complete reachable ranges, and a GPU transfer readback callback (never expected data).
//! This is an opt-in boundary, not automatic discovery of arbitrary shader BDA accesses.
pub use anyhow::Error;
use anyhow::{ensure, Context, Result};
pub use serde_json::json;
pub use occam_vk_store::{Access, Allocation, Bind, Buffer, Dispatch, Relocation, Store};

/// Capture both sides of an actual synchronous operation. `issue` must issue the
/// supplied shader/push/groups unchanged and wait for completion. `gpu_read` must
/// copy the declared range to host-visible staging on the GPU and wait/invalidate
/// as necessary. Caller holds resources stable until this function returns.
/// Failed readback/issue never produces a replayable dispatch record.
pub fn capture(
    store: &mut Store,
    mut dispatch: Dispatch,
    mut gpu_read: impl FnMut(&Access) -> Result<Vec<u8>>,
    issue: impl FnOnce(&Dispatch) -> Result<()>,
) -> Result<i64> {
    validate(&dispatch)?;
    let contract = copy_xor_contract();
    let shader: Vec<u8> = dispatch
        .spirv
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    ensure!(
        store.blob(&shader)? == contract["shader_blake3"].as_str().unwrap(),
        "unreviewed shader access contract"
    );
    ensure!(
        dispatch.entry == "main" && dispatch.push.len() == 24,
        "copy_xor entry/push contract mismatch"
    );
    let count = u32::from_le_bytes(dispatch.push[16..20].try_into()?);
    ensure!(
        dispatch.groups == [count.div_ceil(256), 1, 1],
        "copy_xor group contract mismatch"
    );
    ensure!(
        dispatch.accesses.len() == 2 && dispatch.relocations.len() == 2,
        "copy_xor range/relocation contract mismatch"
    );
    for (i, a) in dispatch.accesses.iter().enumerate() {
        let r = &dispatch.relocations[i];
        ensure!(
            a.size == u64::from(count) * 4
                && a.read == (i == 0)
                && a.write == (i == 1)
                && r.push_offset == i as u32 * 8
                && r.buffer == a.buffer
                && r.offset == a.offset,
            "copy_xor exact access contract mismatch"
        );
    }
    for access in &mut dispatch.accesses {
        ensure!(
            access.before.is_none() && access.after.is_none(),
            "caller-supplied snapshots forbidden"
        );
        let bytes = gpu_read(access).context("GPU first-use readback")?;
        ensure!(
            bytes.len() as u64 == access.size,
            "short first-use readback"
        );
        access.before = Some(bytes);
    }
    issue(&dispatch).context("issuing captured operation")?;
    for access in &mut dispatch.accesses {
        let bytes = gpu_read(access).context("GPU checkpoint readback")?;
        ensure!(
            bytes.len() as u64 == access.size,
            "short checkpoint readback"
        );
        access.after = Some(bytes);
    }
    store.record_dispatch_with_contract(&dispatch, &contract)
}

/// Reviewed access declaration for the exact original xcl-vk copy/XOR shader.
pub fn copy_xor_contract() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "../copy-xor.json"
    ))
    .unwrap()
}

fn validate(d: &Dispatch) -> Result<()> {
    ensure!(
        d.complete_accesses && d.gaps.is_empty(),
        "incomplete declared access contract"
    );
    ensure!(
        d.spirv.first() == Some(&0x07230203),
        "missing actual SPIR-V"
    );
    ensure!(
        !d.entry.is_empty() && d.groups.iter().all(|&n| n > 0),
        "invalid operation"
    );
    for a in &d.accesses {
        let b = d
            .buffers
            .iter()
            .find(|b| b.id == a.buffer)
            .context("unknown access buffer")?;
        let end = a.offset.checked_add(a.size).context("access overflow")?;
        ensure!(
            a.size > 0 && end <= b.size && (a.read || a.write),
            "invalid access range"
        );
        let mut intervals: Vec<_> = b.binds.iter().collect();
        intervals.sort_by_key(|b| b.offset);
        let mut cursor = a.offset;
        for bind in intervals {
            let alloc = d
                .allocations
                .iter()
                .find(|x| x.id == bind.allocation)
                .context("unknown allocation")?;
            let bind_end = bind
                .offset
                .checked_add(bind.size)
                .context("bind overflow")?;
            ensure!(
                bind.memory_offset
                    .checked_add(bind.size)
                    .is_some_and(|e| e <= alloc.size),
                "bind outside allocation"
            );
            ensure!(bind_end <= b.size, "bind outside buffer");
            if bind.offset <= cursor && bind_end > cursor {
                cursor = bind_end;
            }
        }
        ensure!(cursor >= end, "declared range crosses unbound sparse hole");
    }
    for r in &d.relocations {
        let b = d
            .buffers
            .iter()
            .find(|b| b.id == r.buffer)
            .context("unknown relocation buffer")?;
        let p = r.push_offset as usize;
        let bytes: [u8; 8] = d
            .push
            .get(p..p.checked_add(8).context("push offset overflow")?)
            .context("relocation outside actual push bytes")?
            .try_into()?;
        ensure!(
            b.address.checked_add(r.offset) == Some(u64::from_le_bytes(bytes)),
            "relocation differs from issued BDA"
        );
        ensure!(
            d.accesses.iter().any(|a| a.buffer == r.buffer
                && r.offset >= a.offset
                && r.offset - a.offset < a.size),
            "relocation has no declared access"
        );
    }
    Ok(())
}
