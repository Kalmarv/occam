//! Concise (~20-line) human/agent-first summary formatter for `FaultReport`.

use crate::report::{FaultAddressReport, FaultReport, OomReport, OpDetail};
use std::fmt::Write;

pub fn format_summary(report: &FaultReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "OCCAM FAULT REPORT | {} ({}) | trigger={} | uptime={:.1}ms",
        report.device.name,
        if report.device.driver_info.is_empty() {
            format!("drv {}", report.device.driver_version)
        } else {
            report.device.driver_info.clone()
        },
        report.trigger_api,
        report.uptime_ms
    );

    if report.device_fault.queried {
        let desc = if report.device_fault.description.is_empty() {
            "<none>"
        } else {
            &report.device_fault.description
        };
        let _ = writeln!(
            out,
            "FAULT: {} (addrs={}, vendor_infos={}, vendor_bin={}B)",
            desc,
            report.device_fault.addresses.len(),
            report.device_fault.vendor_infos.len(),
            report.device_fault.vendor_binary_bytes
        );
        for v in report.device_fault.vendor_infos.iter().take(2) {
            let _ = writeln!(
                out,
                "  VENDOR: code={} data={} {}",
                v.vendor_fault_code_hex, v.vendor_fault_data_hex, v.description
            );
        }
        for addr in report.device_fault.addresses.iter().take(4) {
            format_address_line(&mut out, addr);
        }
    } else {
        let _ = writeln!(
            out,
            "FAULT: VK_EXT_device_fault not queried (enabled={})",
            report.device.device_fault_enabled
        );
    }

    if !report.in_flight_ops.is_empty() {
        let _ = writeln!(out, "IN-FLIGHT OPS ({}):", report.in_flight_ops.len());
        for op in report.in_flight_ops.iter().take(4) {
            format_op_line(&mut out, "  >> ", op);
        }
    } else {
        let _ = writeln!(out, "IN-FLIGHT OPS: none reported by queue checkpoints");
    }

    for q in report.queues.iter().take(3) {
        if !q.checkpoints.is_empty() {
            let markers: Vec<String> = q
                .checkpoints
                .iter()
                .take(4)
                .map(|c| {
                    let stages = c.stages.join("|");
                    match c.op_id {
                        Some(id) => format!("{}:op#{}({})", stages, id, c.phase),
                        None => format!("{}:raw=0x{:x}", stages, c.marker_raw),
                    }
                })
                .collect();
            let _ = writeln!(out, "  CHECKPOINTS q={}: {}", q.queue_hex, markers.join(", "));
        }
    }

    if !report.last_completed_ops.is_empty() {
        let _ = writeln!(out, "LAST COMPLETED:");
        for op in report.last_completed_ops.iter().take(2) {
            format_op_line(&mut out, "  ok ", op);
        }
    }

    if !report.recent_ops.is_empty() {
        let _ = writeln!(
            out,
            "RECENT OPS (last {}):",
            report.recent_ops.len().min(5)
        );
        let start = report.recent_ops.len().saturating_sub(5);
        for op in &report.recent_ops[start..] {
            format_op_line(&mut out, "  -  ", op);
        }
    }

    if !report.recent_sparse_binds.is_empty() {
        let _ = writeln!(
            out,
            "RECENT SPARSE BINDS (last {} of {}):",
            report.recent_sparse_binds.len().min(6),
            report.stats.total_sparse_binds
        );
        for sb in report.recent_sparse_binds.iter().take(6) {
            let waits = if sb.wait_semaphores.is_empty() {
                String::new()
            } else {
                let s: Vec<String> = sb
                    .wait_semaphores
                    .iter()
                    .take(3)
                    .map(|w| match w.timeline_value {
                        Some(v) => format!("{}={v}", w.semaphore_hex),
                        None => w.semaphore_hex.clone(),
                    })
                    .collect();
                format!(" wait=[{}]", s.join(","))
            };
            let sigs = if sb.signal_semaphores.is_empty() {
                String::new()
            } else {
                let s: Vec<String> = sb
                    .signal_semaphores
                    .iter()
                    .take(3)
                    .map(|w| match w.timeline_value {
                        Some(v) => format!("{}={v}", w.semaphore_hex),
                        None => w.semaphore_hex.clone(),
                    })
                    .collect();
                format!(" sig=[{}]", s.join(","))
            };
            let first_entry = sb
                .entries
                .first()
                .map(|e| {
                    let va = e
                        .va_start_hex
                        .as_deref()
                        .map(|v| format!(" va={v}"))
                        .unwrap_or_default();
                    let op = if e.is_unbind { "UNBIND" } else { "BIND" };
                    format!(
                        " first={op}({} {}+0x{:x} sz=0x{:x}{va})",
                        e.kind, e.resource_hex, e.resource_offset, e.size
                    )
                })
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "  sb#{} seq={} sub#{} q={} -{:.2}ms buf={} img_opq={} img={} unbinds={} res={}{}{}{}",
                sb.sparse_bind_id,
                sb.seq,
                sb.submit_id,
                sb.queue_hex,
                sb.ms_ago,
                sb.buffer_bind_count,
                sb.image_opaque_bind_count,
                sb.image_bind_count,
                sb.unbind_count,
                sb.result,
                waits,
                sigs,
                first_entry
            );
        }
    }

    if !report.oom_events.is_empty() {
        let _ = writeln!(
            out,
            "PRIOR OOM EVENTS ({} total, showing last {}):",
            report.stats.oom_count,
            report.oom_events.len().min(3)
        );
        for oom in report.oom_events.iter().rev().take(3) {
            let _ = writeln!(
                out,
                "  oom#{} {} req={}B mt={} heap={:?} win32={:?} nt={:?} live={} ({:.1}MiB)",
                oom.oom_seq,
                oom.vk_result_name,
                oom.allocation_size,
                oom.memory_type_index,
                oom.heap_index,
                oom.win32_last_error_hex,
                oom.nt_last_status_hex,
                oom.total_live_allocs,
                oom.total_live_bytes as f64 / (1024.0 * 1024.0)
            );
        }
    }

    if let Some(af) = &report.aftermath
        && af.enabled
    {
        let _ = writeln!(
            out,
            "AFTERMATH: status={} waited={}ms dumps={} nvdbg={} spv={}",
            af.status,
            af.waited_ms,
            af.dumps.len(),
            af.nvdbg_count,
            af.registered_spirv_count
        );
        for d in &af.dumps {
            if let Some(p) = &d.dump_path {
                let _ = writeln!(out, "  dump: {p}");
            }
            for line in crate::aftermath::format_aftermath_summary(d).lines() {
                let _ = writeln!(out, "  {line}");
            }
        }
    }

    let _ = writeln!(
        out,
        "STATS: bufs={} (bda={}) imgs={} mems={} shaders={} ops={} submits={} sparse={} unbinds={} ooms={} spirv_cache={:.1}MiB",
        report.stats.live_buffers,
        report.stats.live_bda_buffers,
        report.stats.live_images,
        report.stats.live_memories,
        report.stats.tracked_shaders,
        report.stats.total_ops_recorded,
        report.stats.total_submits,
        report.stats.total_sparse_binds,
        report.stats.recent_unbinds_recorded,
        report.stats.oom_count,
        (report.stats.spirv_cache_bytes as f64) / (1024.0 * 1024.0)
    );
    out
}

/// Concise agent-first summary formatter for `OomReport` (`oom_report.json`).
pub fn format_oom_summary(report: &OomReport) -> String {
    let mut out = String::new();
    let mib = |b: u64| b as f64 / (1024.0 * 1024.0);
    let _ = writeln!(
        out,
        "OCCAM OOM REPORT | {} ({}) | {} ({}) | uptime={:.1}ms | oom#{}",
        report.device.name,
        if report.device.driver_info.is_empty() {
            format!("drv {}", report.device.driver_version)
        } else {
            report.device.driver_info.clone()
        },
        report.vk_result_name,
        report.vk_result,
        report.uptime_ms,
        report.oom_count
    );
    let flags = if report.memory_type_flags.is_empty() {
        String::new()
    } else {
        format!(" [{}]", report.memory_type_flags.join("|"))
    };
    let heap_str = report
        .heap_index
        .map(|h| h.to_string())
        .unwrap_or_else(|| "?".into());
    let _ = writeln!(
        out,
        "REQUEST: size={} ({:.2} MiB) | memoryTypeIndex={} heapIndex={}{flags} | GetLastError={} RtlGetLastNtStatus={}",
        report.allocation_size,
        mib(report.allocation_size),
        report.memory_type_index,
        heap_str,
        report.win32_last_error_hex.as_deref().unwrap_or("n/a"),
        report.nt_last_status_hex.as_deref().unwrap_or("n/a"),
    );
    let _ = writeln!(
        out,
        "LIVE TOTAL: {} VkDeviceMemory allocations ({:.1} MiB tracked)",
        report.total_live_allocs,
        mib(report.total_live_bytes)
    );
    if !report.heaps.is_empty() {
        let _ = writeln!(out, "HEAPS (VK_EXT_memory_budget + tracked):");
        for h in &report.heaps {
            let kind = if h.device_local { "DEVICE_LOCAL" } else { "HOST" };
            let budget_s = match (h.usage, h.budget) {
                (Some(u), Some(b)) => {
                    format!("vk_usage={:.1}MiB / vk_budget={:.1}MiB", mib(u), mib(b))
                }
                _ => "vk_budget=n/a".into(),
            };
            let _ = writeln!(
                out,
                "  heap[{}] ({kind}, size={:.0}MiB): {budget_s} | tracked={} allocs ({:.1}MiB)",
                h.heap_index,
                mib(h.size),
                h.tracked_live_count,
                mib(h.tracked_live_bytes)
            );
        }
    }
    if !report.memory_types.is_empty() {
        let _ = writeln!(out, "LIVE BY memoryTypeIndex:");
        for mt in &report.memory_types {
            let hist: Vec<String> = mt
                .size_histogram
                .iter()
                .map(|b| format!("{}={}({:.1}M)", b.bucket, b.count, mib(b.bytes)))
                .collect();
            let mt_heap = mt
                .heap_index
                .map(|h| h.to_string())
                .unwrap_or_else(|| "?".into());
            let _ = writeln!(
                out,
                "  mt[{}] (heap={} [{}]): live={} ({:.1}MiB) peak={} ({:.1}MiB) | {}",
                mt.memory_type_index,
                mt_heap,
                mt.property_flags.join("|"),
                mt.live_count,
                mib(mt.live_bytes),
                mt.peak_live_count,
                mib(mt.peak_live_bytes),
                hist.join(", ")
            );
        }
    }
    if !report.caller_stack.is_empty() {
        let frames: Vec<String> = report
            .caller_stack
            .iter()
            .take(8)
            .map(|f| match (&f.module, &f.module_offset_hex) {
                (Some(m), Some(off)) => format!("{m}+{off}"),
                _ => f.address_hex.clone(),
            })
            .collect();
        let _ = writeln!(out, "CALLER STACK: {}", frames.join(" <- "));
    }
    out
}

fn format_address_line(out: &mut String, addr: &FaultAddressReport) {
    let mut detail = format!(
        "  ADDR: {} va={} (prec=0x{:x}) -> {}",
        addr.address_type,
        addr.reported_address_hex,
        addr.address_precision,
        addr.lookup.status
    );
    if let Some(buf) = &addr.lookup.live_buffer {
        let name = buf
            .debug_name
            .as_deref()
            .map(|n| format!(" '{}'", n))
            .unwrap_or_default();
        let _ = write!(
            detail,
            " | buf={}{} base={} size=0x{:x} off=+{}",
            buf.buffer_hex, name, buf.base_va_hex, buf.buffer_size, buf.offset_hex
        );
        if let Some(tile_off) = buf.sparse_tile_offset {
            let _ = write!(
                detail,
                " tile=[0x{:x}+0x{:x}]",
                tile_off,
                buf.sparse_tile_size.unwrap_or(0)
            );
        }
    }
    if let Some(u) = &addr.lookup.recent_unbind {
        let name = u
            .debug_name
            .as_deref()
            .map(|n| format!(" '{}'", n))
            .unwrap_or_default();
        let _ = write!(
            detail,
            " | UNBIND {:?} res={}{} off=0x{:x} size=0x{:x} ({:.2}ms / {} submits ago)",
            u.kind,
            u.resource_handle_hex,
            name,
            u.resource_offset,
            u.size,
            u.ms_ago,
            u.submits_ago
        );
    }
    if addr.lookup.live_buffer.is_none() {
        if let Some(nb) = &addr.lookup.nearest_below {
            let name = nb
                .debug_name
                .as_deref()
                .map(|n| format!(" '{}'", n))
                .unwrap_or_default();
            let _ = write!(
                detail,
                " | OOB {} past end of buf={}{} (base={} size=0x{:x}, +0x{:x} from base)",
                nb.distance_hex,
                nb.buffer_hex,
                name,
                nb.base_va_hex,
                nb.size,
                nb.offset_from_base
            );
        } else if let Some(na) = &addr.lookup.nearest_above {
            let name = na
                .debug_name
                .as_deref()
                .map(|n| format!(" '{}'", n))
                .unwrap_or_default();
            let _ = write!(
                detail,
                " | {} before start of buf={}{} (base={} size=0x{:x})",
                na.distance_hex, na.buffer_hex, name, na.base_va_hex, na.size
            );
        }
    }
    if let Some(hint) = addr.push_constant_hints.first() {
        let _ = write!(
            detail,
            " | push_hint op#{}[+{}]={}",
            hint.op_id, hint.push_byte_offset, hint.push_va_hex
        );
    }
    let _ = writeln!(out, "{detail}");
}

fn format_op_line(out: &mut String, prefix: &str, op: &OpDetail) {
    let submit = op
        .submit_id
        .map(|s| format!(" submit#{}", s))
        .unwrap_or_default();
    let shaders = if op.shaders.is_empty() {
        String::new()
    } else {
        let s: Vec<String> = op
            .shaders
            .iter()
            .map(|sh| {
                let short = &sh.blake3[..sh.blake3.len().min(12)];
                let name = sh
                    .debug_name
                    .as_deref()
                    .map(|n| format!("('{}')", n))
                    .unwrap_or_default();
                format!("{}:{}..{}({})", sh.stage, short, name, sh.entry)
            })
            .collect();
        format!(" shaders=[{}]", s.join(","))
    };
    let push = op
        .push_constants_hex
        .as_deref()
        .map(|p| {
            if p.len() > 64 {
                format!(" push=0x{}..", &p[..64])
            } else {
                format!(" push=0x{}", p)
            }
        })
        .unwrap_or_default();
    let _ = writeln!(
        out,
        "{}op#{}{} {} {}{}{}",
        prefix, op.op_id, submit, op.op, op.args, shaders, push
    );
}
