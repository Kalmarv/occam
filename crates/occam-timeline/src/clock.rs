//! Raw Windows QPC clock utilities shared across `occam.exe`, injected layers, and producers.

use std::sync::OnceLock;

/// Returns the system QPC frequency (ticks per second).
/// Cached after the first call since `QueryPerformanceFrequency` is invariant after boot.
#[inline]
pub fn qpc_freq() -> u64 {
    static FREQ: OnceLock<u64> = OnceLock::new();
    *FREQ.get_or_init(query_qpc_freq)
}

#[cfg(windows)]
fn query_qpc_freq() -> u64 {
    use windows::Win32::System::Performance::QueryPerformanceFrequency;
    let mut freq = 0i64;
    let _ = unsafe { QueryPerformanceFrequency(&mut freq) };
    if freq > 0 { freq as u64 } else { 10_000_000 }
}

#[cfg(not(windows))]
fn query_qpc_freq() -> u64 {
    1_000_000_000
}

/// Returns the current raw QPC counter tick.
/// Directly comparable across processes (including injected Vulkan layers and ETW raw timestamps).
#[inline]
#[cfg(windows)]
pub fn qpc_now() -> i64 {
    use windows::Win32::System::Performance::QueryPerformanceCounter;
    let mut now = 0i64;
    let _ = unsafe { QueryPerformanceCounter(&mut now) };
    now
}

#[inline]
#[cfg(not(windows))]
pub fn qpc_now() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

/// Convert a QPC tick delta into milliseconds.
#[inline]
pub fn qpc_delta_to_ms(delta_qpc: i64, freq: u64) -> f64 {
    if freq == 0 {
        return 0.0;
    }
    (delta_qpc as f64) * 1000.0 / (freq as f64)
}

/// Convert a QPC tick delta into nanoseconds.
#[inline]
pub fn qpc_delta_to_ns(delta_qpc: i64, freq: u64) -> i64 {
    if freq == 0 {
        return 0;
    }
    ((delta_qpc as i128) * 1_000_000_000i128 / (freq as i128)) as i64
}

/// Convert milliseconds into QPC ticks.
#[inline]
pub fn ms_to_qpc(ms: f64, freq: u64) -> i64 {
    if !ms.is_finite() || freq == 0 {
        return 0;
    }
    (ms * (freq as f64) / 1000.0).round() as i64
}

/// Convert nanoseconds into QPC ticks.
#[inline]
pub fn ns_to_qpc(ns: i64, freq: u64) -> i64 {
    if freq == 0 {
        return 0;
    }
    ((ns as i128) * (freq as i128) / 1_000_000_000i128) as i64
}

/// Linear calibration between an external nanosecond clock (e.g. CUPTI GPU timestamps)
/// and raw Windows QPC ticks across a bracketed measurement window.
#[derive(Clone, Copy, Debug)]
pub struct NsToQpcCalibration {
    pub anchor_ns: u64,
    pub anchor_qpc: i64,
    pub qpc_freq_hz: u64,
}

impl NsToQpcCalibration {
    /// Build a calibration mapping a sequence of nanosecond timestamps onto `[start_qpc, end_qpc]`.
    /// Uses the first sample's `start_ns` anchored at `start_qpc` (or midpoint-aligned if the span
    /// fits cleanly inside `[start_qpc, end_qpc]`).
    pub fn from_window(
        window_start_qpc: i64,
        window_end_qpc: i64,
        first_ns: u64,
        last_ns: u64,
        qpc_freq_hz: u64,
    ) -> Self {
        let span_ns = last_ns.saturating_sub(first_ns);
        let span_qpc = ns_to_qpc(span_ns.min(i64::MAX as u64) as i64, qpc_freq_hz);
        let window_qpc = window_end_qpc.saturating_sub(window_start_qpc);
        let slack = window_qpc.saturating_sub(span_qpc).max(0);
        // Center the GPU sample span inside the host QPC bracket to minimize half-window bias.
        let anchor_qpc = window_start_qpc.saturating_add(slack / 2);
        Self {
            anchor_ns: first_ns,
            anchor_qpc,
            qpc_freq_hz,
        }
    }

    #[inline]
    pub fn to_qpc(&self, ts_ns: u64) -> i64 {
        let delta_ns = (ts_ns as i128) - (self.anchor_ns as i128);
        let delta_qpc = (delta_ns * (self.qpc_freq_hz as i128)) / 1_000_000_000i128;
        self.anchor_qpc.saturating_add(delta_qpc as i64)
    }
}
