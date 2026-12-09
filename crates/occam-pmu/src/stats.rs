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
}
