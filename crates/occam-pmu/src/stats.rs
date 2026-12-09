//! Compact statistical summaries (mean, active_mean, p50/p90/p99, min/max) for PMU & NVML series.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SeriesStats {
    pub count: usize,
    pub mean: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_mean: Option<f64>,
    pub min: f64,
    pub p50: f64,
    pub p90: f64,
    pub p99: f64,
    pub max: f64,
}

impl SeriesStats {
    pub fn from_values(values: &[f64]) -> Self {
        Self::from_values_with_active(values, None)
    }

    pub fn from_values_with_active(values: &[f64], active_mask: Option<&[bool]>) -> Self {
        let mut finite: Vec<f64> = values.iter().copied().filter(|v| v.is_finite()).collect();
        if finite.is_empty() {
            return Self::default();
        }
        let count = finite.len();
        let sum: f64 = finite.iter().sum();
        let mean = sum / count as f64;

        let active_mean = active_mask.and_then(|mask| {
            let mut a_sum = 0.0;
            let mut a_cnt = 0usize;
            for (&v, &act) in values.iter().zip(mask.iter()) {
                if act && v.is_finite() {
                    a_sum += v;
                    a_cnt += 1;
                }
            }
            (a_cnt > 0).then_some(a_sum / a_cnt as f64)
        });

        finite.sort_by(|a, b| a.total_cmp(b));
        let pct = |q: f64| -> f64 {
            if finite.len() == 1 {
                return finite[0];
            }
            let idx = ((finite.len() - 1) as f64 * q).round() as usize;
            finite[idx.min(finite.len() - 1)]
        };

        Self {
            count,
            mean,
            active_mean,
            min: finite[0],
            p50: pct(0.50),
            p90: pct(0.90),
            p99: pct(0.99),
            max: *finite.last().unwrap(),
        }
    }

    /// Preferred representative value for bottleneck classification: active_mean if available, else p90/mean.
    pub fn representative(&self) -> f64 {
        self.active_mean.unwrap_or(self.mean)
    }
}

/// GPU idle-gap statistics computed from a high-rate `gr__cycles_active` or NVML `sm_util_pct` timeline.
/// Directly measures CPU-submit starvation bubbles instead of letting them hide inside a mean utilization.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct IdleGapStats {
    /// Total samples analyzed in the timeline.
    pub sample_count: usize,
    /// Utilization percentage below which a sample is considered GPU-idle.
    pub idle_threshold_pct: f64,
    /// Total analyzed timeline duration in milliseconds.
    pub analyzed_duration_ms: f64,
    /// Percentage of analyzed timeline spent below `idle_threshold_pct` (`0.0..=100.0`).
    pub idle_pct: f64,
    /// Number of distinct contiguous idle runs ("bubbles") observed.
    pub idle_bubble_count: usize,
    /// Rate of idle bubbles per second across the analyzed timeline.
    pub idle_bubbles_per_sec: f64,
    /// Duration (ms) of the longest continuous idle bubble.
    pub longest_idle_bubble_ms: f64,
    /// Mean duration (ms) of idle bubbles (0.0 if none).
    pub mean_idle_bubble_ms: f64,
}

impl IdleGapStats {
    /// Compute idle-gap statistics across one or more contiguous timeline segments.
    /// Each segment is a slice of `(duration_ms, activity_pct)` samples; segments are NOT
    /// bridged across boundaries (e.g. separate multi-pass CUPTI windows).
    pub fn from_segments(segments: &[Vec<(f64, f64)>], idle_threshold_pct: f64) -> Option<Self> {
        let mut sample_count = 0usize;
        let mut total_ms = 0.0f64;
        let mut idle_ms = 0.0f64;
        let mut bubble_durations: Vec<f64> = Vec::new();

        for seg in segments {
            let mut in_bubble = false;
            let mut cur_bubble_ms = 0.0f64;
            for &(dt_ms, val) in seg {
                if !dt_ms.is_finite() || dt_ms <= 0.0 || !val.is_finite() {
                    continue;
                }
                sample_count += 1;
                total_ms += dt_ms;
                if val < idle_threshold_pct {
                    idle_ms += dt_ms;
                    if in_bubble {
                        cur_bubble_ms += dt_ms;
                    } else {
                        in_bubble = true;
                        cur_bubble_ms = dt_ms;
                    }
                } else if in_bubble {
                    bubble_durations.push(cur_bubble_ms);
                    in_bubble = false;
                    cur_bubble_ms = 0.0;
                }
            }
            if in_bubble && cur_bubble_ms > 0.0 {
                bubble_durations.push(cur_bubble_ms);
            }
        }

        if sample_count == 0 || total_ms <= 0.0 {
            return None;
        }

        let idle_bubble_count = bubble_durations.len();
        let longest_idle_bubble_ms = bubble_durations
            .iter()
            .copied()
            .fold(0.0f64, f64::max);
        let mean_idle_bubble_ms = if idle_bubble_count > 0 {
            bubble_durations.iter().sum::<f64>() / idle_bubble_count as f64
        } else {
            0.0
        };
        let total_secs = total_ms / 1000.0;
        let idle_bubbles_per_sec = if total_secs > 0.0 {
            idle_bubble_count as f64 / total_secs
        } else {
            0.0
        };

        Some(Self {
            sample_count,
            idle_threshold_pct,
            analyzed_duration_ms: total_ms,
            idle_pct: (idle_ms / total_ms * 100.0).clamp(0.0, 100.0),
            idle_bubble_count,
            idle_bubbles_per_sec,
            longest_idle_bubble_ms,
            mean_idle_bubble_ms,
        })
    }

    /// Convenience helper for a single `(elapsed_ms, activity_pct)` timeline with a fallback
    /// duration for the final sample.
    pub fn from_elapsed_timeline(
        points: &[(f64, f64)],
        default_step_ms: f64,
        idle_threshold_pct: f64,
    ) -> Option<Self> {
        if points.is_empty() {
            return None;
        }
        let mut seg = Vec::with_capacity(points.len());
        for i in 0..points.len() {
            let dt = if i + 1 < points.len() {
                let d = points[i + 1].0 - points[i].0;
                if d.is_finite() && d > 0.0 {
                    d
                } else {
                    default_step_ms
                }
            } else {
                default_step_ms
            };
            seg.push((dt, points[i].1));
        }
        Self::from_segments(&[seg], idle_threshold_pct)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_percentiles_and_active_mean() {
        let vals = [0.0, 0.0, 50.0, 60.0, 70.0, 80.0, 90.0, 100.0];
        let mask = [false, false, true, true, true, true, true, true];
        let s = SeriesStats::from_values_with_active(&vals, Some(&mask));
        assert_eq!(s.count, 8);
        assert!((s.mean - 56.25).abs() < 1e-6);
        assert!((s.active_mean.unwrap() - 75.0).abs() < 1e-6);
        assert_eq!(s.min, 0.0);
        assert_eq!(s.max, 100.0);
        assert!(s.p90 >= s.p50 && s.p99 >= s.p90);
    }

    #[test]
    fn empty_and_nan_safe() {
        let s = SeriesStats::from_values(&[f64::NAN, f64::INFINITY]);
        assert_eq!(s.count, 0);
        assert_eq!(s.mean, 0.0);
    }

    #[test]
    fn idle_gap_stats_detects_bubbles_without_bridging_passes() {
        // Pass 1: 10ms active, 20ms idle, 10ms active, 10ms idle (total 50ms, 30ms idle, 2 bubbles: 20ms & 10ms)
        let seg1 = vec![
            (10.0, 90.0),
            (10.0, 0.0),
            (10.0, 2.0),
            (10.0, 85.0),
            (10.0, 1.0),
        ];
        // Pass 2: starts idle 15ms then active 35ms (should NOT merge with Pass 1's trailing 10ms idle!)
        let seg2 = vec![(15.0, 0.0), (35.0, 95.0)];
        let gaps = IdleGapStats::from_segments(&[seg1, seg2], 5.0).unwrap();
        assert_eq!(gaps.sample_count, 7);
        assert!((gaps.analyzed_duration_ms - 100.0).abs() < 1e-6);
        assert!((gaps.idle_pct - 45.0).abs() < 1e-6);
        assert_eq!(gaps.idle_bubble_count, 3);
        assert!((gaps.longest_idle_bubble_ms - 20.0).abs() < 1e-6);
        assert!((gaps.mean_idle_bubble_ms - 15.0).abs() < 1e-6);
        assert!((gaps.idle_bubbles_per_sec - 30.0).abs() < 1e-6);
    }
}
