//! Concise (~20-line) human/agent-first summary formatter for `FaultReport`.

use crate::report::{FaultAddressReport, FaultReport, OpDetail};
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

    let _ = writeln!(
        out,
        "STATS: bufs={} (bda={}) imgs={} shaders={} ops={} submits={} unbinds={} spirv_cache={:.1}MiB",
        report.stats.live_buffers,
        report.stats.live_bda_buffers,
        report.stats.live_images,
        report.stats.tracked_shaders,
        report.stats.total_ops_recorded,
        report.stats.total_submits,
        report.stats.recent_unbinds_recorded,
        (report.stats.spirv_cache_bytes as f64) / (1024.0 * 1024.0)
    );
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
