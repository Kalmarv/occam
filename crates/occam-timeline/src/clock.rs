//! Raw Windows QPC clock utilities shared across `occam.exe`, injected layers, and producers.

use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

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

/// Convert a QPC tick delta into microseconds.
#[inline]
pub fn qpc_delta_to_us(delta_qpc: i64, freq: u64) -> f64 {
    if freq == 0 {
        return 0.0;
    }
    (delta_qpc as f64) * 1_000_000.0 / (freq as f64)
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

/// A tightly bracketed hardware clock pair: `(qpc_mid, ext_ns)` sampled back-to-back,
/// with `half_bracket_qpc = (qpc_after - qpc_before) / 2` recording exact measurement uncertainty.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockPair {
    pub qpc: i64,
    pub ext_ns: u64,
    pub half_bracket_qpc: i64,
}

/// Sample `trials` back-to-back `(qpc_before, read_ns(), qpc_after)` pairs and return the
/// tightest pair (minimum bracket width) to eliminate OS preemption jitter.
pub fn sample_clock_pair<F: FnMut() -> Option<u64>>(
    mut read_ns: F,
    trials: usize,
) -> Option<ClockPair> {
    let n = trials.max(1);
    let mut best: Option<ClockPair> = None;
    for _ in 0..n {
        let q0 = qpc_now();
        let Some(ns) = read_ns() else {
            continue;
        };
        let q1 = qpc_now();
        let bracket = q1.saturating_sub(q0).max(0);
        let pair = ClockPair {
            qpc: q0.saturating_add(bracket / 2),
            ext_ns: ns,
            half_bracket_qpc: bracket / 2,
        };
        if best.is_none_or(|b| pair.half_bracket_qpc < b.half_bracket_qpc) {
            best = Some(pair);
        }
    }
    best
}

/// Metadata describing how an external nanosecond clock (e.g. CUPTI) was anchored to QPC.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClockCalibrationMeta {
    pub method: String,
    pub uncertainty_us: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drift_ppm: Option<f64>,
    pub anchor_qpc: i64,
    pub anchor_ns: u64,
}

/// Hardware clock-pair linear mapping from an external nanosecond clock (e.g. `cuptiGetTimestamp`)
/// onto raw Windows QPC ticks. Never guesses offsets from teardown-polluted outer brackets.
#[derive(Clone, Copy, Debug)]
pub struct NsToQpcCalibration {
    pub anchor_ns: u64,
    pub anchor_qpc: i64,
    pub qpc_freq_hz: u64,
    /// QPC ticks per external nanosecond (`qpc_freq_hz / 1e9` for 1-point, measured slope for 2-point).
    pub qpc_per_ns: f64,
    pub uncertainty_us: f64,
    pub drift_ppm: Option<f64>,
    pub two_point: bool,
}

impl NsToQpcCalibration {
    /// Single-point hardware clock-pair anchor (used for real-time streaming as samples arrive).
    pub fn from_pair(anchor: ClockPair, qpc_freq_hz: u64) -> Self {
        let nominal = (qpc_freq_hz as f64) / 1_000_000_000.0;
        Self {
            anchor_ns: anchor.ext_ns,
            anchor_qpc: anchor.qpc,
            qpc_freq_hz,
            qpc_per_ns: nominal,
            uncertainty_us: qpc_delta_to_us(anchor.half_bracket_qpc, qpc_freq_hz),
            drift_ppm: None,
            two_point: false,
        }
    }

    /// Two-point hardware clock-pair anchor across `[start, end]`, eliminating both offset error
    /// and any clock-rate drift between the external nanosecond clock and Windows QPC.
    pub fn from_pair_endpoints(start: ClockPair, end: ClockPair, qpc_freq_hz: u64) -> Self {
        let nominal = (qpc_freq_hz as f64) / 1_000_000_000.0;
        let dns = end.ext_ns.saturating_sub(start.ext_ns);
        let dqpc = end.qpc.saturating_sub(start.qpc);
        let max_half = start.half_bracket_qpc.max(end.half_bracket_qpc);
        let uncertainty_us = qpc_delta_to_us(max_half, qpc_freq_hz);

        // Require at least 1 ms span for a statistically clean slope estimate; otherwise use nominal rate.
        if dns >= 1_000_000 && dqpc > 0 {
            let measured = (dqpc as f64) / (dns as f64);
            let drift_ppm = if nominal > 0.0 {
                ((measured / nominal) - 1.0) * 1_000_000.0
            } else {
                0.0
            };
            // Sanity guard: accept measured slope within +/-5000 ppm (0.5%); otherwise fall back to nominal.
            if drift_ppm.abs() <= 5000.0 {
                return Self {
                    anchor_ns: start.ext_ns,
                    anchor_qpc: start.qpc,
                    qpc_freq_hz,
                    qpc_per_ns: measured,
                    uncertainty_us,
                    drift_ppm: Some((drift_ppm * 100.0).round() / 100.0),
                    two_point: true,
                };
            }
        }

        Self {
            anchor_ns: start.ext_ns,
            anchor_qpc: start.qpc,
            qpc_freq_hz,
            qpc_per_ns: nominal,
            uncertainty_us,
            drift_ppm: None,
            two_point: false,
        }
    }

    /// Explicit fallback when the external library lacks a synchronous timestamp query API.
    /// Anchors `first_ns` directly to `start_qpc` (no teardown-polluted centering).
    pub fn from_start_fallback(start_qpc: i64, first_ns: u64, qpc_freq_hz: u64) -> Self {
        let nominal = (qpc_freq_hz as f64) / 1_000_000_000.0;
        Self {
            anchor_ns: first_ns,
            anchor_qpc: start_qpc,
            qpc_freq_hz,
            qpc_per_ns: nominal,
            uncertainty_us: f64::NAN,
            drift_ppm: None,
            two_point: false,
        }
    }

    pub fn meta(&self, method: &str) -> ClockCalibrationMeta {
        ClockCalibrationMeta {
            method: method.to_string(),
            uncertainty_us: if self.uncertainty_us.is_finite() {
                (self.uncertainty_us * 100.0).round() / 100.0
            } else {
                -1.0
            },
            drift_ppm: self.drift_ppm,
            anchor_qpc: self.anchor_qpc,
            anchor_ns: self.anchor_ns,
        }
    }

    #[inline]
    pub fn to_qpc(&self, ts_ns: u64) -> i64 {
        let delta_ns = (ts_ns as i128) - (self.anchor_ns as i128);
        if self.two_point {
            let delta_qpc = ((delta_ns as f64) * self.qpc_per_ns).round() as i64;
            self.anchor_qpc.saturating_add(delta_qpc)
        } else {
            let delta_qpc = (delta_ns * (self.qpc_freq_hz as i128)) / 1_000_000_000i128;
            self.anchor_qpc.saturating_add(delta_qpc as i64)
        }
    }
}
