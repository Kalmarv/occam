//! Zero-admin target-process OS trap, CPU, memory, and I/O telemetry.
//!
//! On Windows, uses `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `GetProcessTimes`
//! + `GetProcessMemoryInfo` + `GetProcessIoCounters` (~50 us/sample, zero admin required)
//! to catch VEH / `#PF` page-fault storms, kernel trap/driver overhead, commit spikes,
//! and host CPU saturation alongside GPU PMU/NVML telemetry.
//!
//! On non-Windows targets, `ProcessWatcher::open` gracefully returns `None`.

use serde::{Deserialize, Serialize};

use crate::stats::SeriesStats;

/// Single point-in-time / interval-delta OS telemetry sample for a target PID.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ProcSample {
    #[serde(default)]
    pub ts_qpc: i64,
    pub elapsed_ms: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_faults_per_sec: Option<f64>,
    /// Kernel-mode CPU usage normalized to 100% = 1 full logical core.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kernel_cpu_pct: Option<f64>,
    /// User-mode CPU usage normalized to 100% = 1 full logical core.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_cpu_pct: Option<f64>,
    /// Total process CPU usage (`kernel_cpu_pct + user_cpu_pct`, 100% = 1 core).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_cpu_pct: Option<f64>,
    /// Kernel share of process CPU time: `kernel / (kernel + user) * 100%`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kernel_share_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub working_set_mib: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_commit_mib: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub io_read_mb_s: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub io_write_mb_s: Option<f64>,
}

/// Aggregated target-process OS telemetry statistics (`mean`, `p50`, `p90`, `p99`, `max`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ProcSummary {
    pub pid: u32,
    pub sample_count: usize,
    pub total_page_faults: u64,
    pub page_faults_per_sec: SeriesStats,
    pub kernel_cpu_pct: SeriesStats,
    pub user_cpu_pct: SeriesStats,
    pub total_cpu_pct: SeriesStats,
    pub kernel_share_pct: SeriesStats,
    pub working_set_mib: SeriesStats,
    pub private_commit_mib: SeriesStats,
    pub io_read_mb_s: SeriesStats,
    pub io_write_mb_s: SeriesStats,
}

/// Aggregate raw `ProcSample` rows into a `ProcSummary`.
pub fn summarize_proc_samples(
    pid: u32,
    samples: &[ProcSample],
    total_page_faults: u64,
) -> ProcSummary {
    let collect = |f: fn(&ProcSample) -> Option<f64>| -> SeriesStats {
        let vals: Vec<f64> = samples.iter().filter_map(f).collect();
        SeriesStats::from_values(&vals)
    };
    ProcSummary {
        pid,
        sample_count: samples.len(),
        total_page_faults,
        page_faults_per_sec: collect(|s| s.page_faults_per_sec),
        kernel_cpu_pct: collect(|s| s.kernel_cpu_pct),
        user_cpu_pct: collect(|s| s.user_cpu_pct),
        total_cpu_pct: collect(|s| s.total_cpu_pct),
        kernel_share_pct: collect(|s| s.kernel_share_pct),
        working_set_mib: collect(|s| s.working_set_mib),
        private_commit_mib: collect(|s| s.private_commit_mib),
        io_read_mb_s: collect(|s| s.io_read_mb_s),
        io_write_mb_s: collect(|s| s.io_write_mb_s),
    }
}

#[cfg(windows)]
mod platform {
    #![allow(unsafe_op_in_unsafe_fn)]

    use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
    use windows::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
    };
    use windows::Win32::System::Threading::{
        GetProcessIoCounters, GetProcessTimes, IO_COUNTERS, OpenProcess,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    use super::{ProcSample, ProcSummary, summarize_proc_samples};

    #[inline]
    fn filetime_to_u64(ft: FILETIME) -> u64 {
        ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
    }

    struct RawSnapshot {
        ts_qpc: i64,
        kernel_100ns: Option<u64>,
        user_100ns: Option<u64>,
        page_faults: Option<u64>,
        working_set_bytes: Option<u64>,
        private_commit_bytes: Option<u64>,
        io_read_bytes: Option<u64>,
        io_write_bytes: Option<u64>,
    }

    /// Lightweight zero-admin Windows process counter sampler (`~50 us/sample`).
    pub struct ProcessWatcher {
        pid: u32,
        handle: HANDLE,
        prev: Option<RawSnapshot>,
        total_page_faults: u64,
        samples: Vec<ProcSample>,
    }

    impl Drop for ProcessWatcher {
        fn drop(&mut self) {
            if !self.handle.is_invalid() {
                unsafe {
                    let _ = CloseHandle(self.handle);
                }
            }
        }
    }

    impl ProcessWatcher {
        /// Open target PID with `PROCESS_QUERY_LIMITED_INFORMATION` (zero admin required).
        pub fn open(pid: u32) -> Option<Self> {
            let handle =
                unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()? };
            if handle.is_invalid() {
                return None;
            }
            Some(Self {
                pid,
                handle,
                prev: None,
                total_page_faults: 0,
                samples: Vec::new(),
            })
        }

        fn read_raw(&self) -> Option<RawSnapshot> {
            let ts_qpc = occam_timeline::qpc_now();
            let mut creation = FILETIME::default();
            let mut exit = FILETIME::default();
            let mut kernel = FILETIME::default();
            let mut user = FILETIME::default();
            let times_ok =
                unsafe { GetProcessTimes(self.handle, &mut creation, &mut exit, &mut kernel, &mut user) }
                    .is_ok();

            let mut pmc_ex = PROCESS_MEMORY_COUNTERS_EX::default();
            pmc_ex.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
            let mem_ok = unsafe {
                GetProcessMemoryInfo(
                    self.handle,
                    (&mut pmc_ex as *mut PROCESS_MEMORY_COUNTERS_EX).cast::<PROCESS_MEMORY_COUNTERS>(),
                    pmc_ex.cb,
                )
            }
            .is_ok();

            let mut io = IO_COUNTERS::default();
            let io_ok = unsafe { GetProcessIoCounters(self.handle, &mut io) }.is_ok();

            if !times_ok && !mem_ok && !io_ok {
                return None;
            }

            let private_commit = if mem_ok {
                let bytes = if pmc_ex.PrivateUsage > 0 {
                    pmc_ex.PrivateUsage
                } else {
                    pmc_ex.PagefileUsage
                };
                Some(bytes as u64)
            } else {
                None
            };

            Some(RawSnapshot {
                ts_qpc,
                kernel_100ns: times_ok.then(|| filetime_to_u64(kernel)),
                user_100ns: times_ok.then(|| filetime_to_u64(user)),
                page_faults: mem_ok.then_some(pmc_ex.PageFaultCount as u64),
                working_set_bytes: mem_ok.then_some(pmc_ex.WorkingSetSize as u64),
                private_commit_bytes: private_commit,
                io_read_bytes: io_ok.then_some(io.ReadTransferCount),
                io_write_bytes: io_ok.then_some(io.WriteTransferCount),
            })
        }

        /// Capture one telemetry sample at `elapsed_ms` and return it for optional per-sample logs.
        pub fn sample(&mut self, elapsed_ms: f64) -> Option<ProcSample> {
            let cur = self.read_raw()?;
            let mib = |b: u64| b as f64 / (1024.0 * 1024.0);

            let mut row = ProcSample {
                ts_qpc: cur.ts_qpc,
                elapsed_ms,
                working_set_mib: cur.working_set_bytes.map(mib),
                private_commit_mib: cur.private_commit_bytes.map(mib),
                ..Default::default()
            };

            if let Some(ref prev) = self.prev {
                let dt_s = occam_timeline::qpc_delta_to_ms(
                    cur.ts_qpc - prev.ts_qpc,
                    occam_timeline::qpc_freq(),
                ) / 1000.0;
                if dt_s > 1e-4 {
                    if let (Some(c_pf), Some(p_pf)) = (cur.page_faults, prev.page_faults) {
                        // PageFaultCount is a 32-bit wrapping counter in Win32 PROCESS_MEMORY_COUNTERS
                        let d_pf = (c_pf as u32).wrapping_sub(p_pf as u32) as u64;
                        self.total_page_faults = self.total_page_faults.saturating_add(d_pf);
                        row.page_faults_per_sec = Some(d_pf as f64 / dt_s);
                    }
                    if let (Some(ck), Some(pk), Some(cu), Some(pu)) =
                        (cur.kernel_100ns, prev.kernel_100ns, cur.user_100ns, prev.user_100ns)
                    {
                        let dk_s = ck.saturating_sub(pk) as f64 * 1e-7;
                        let du_s = cu.saturating_sub(pu) as f64 * 1e-7;
                        let k_pct = (dk_s / dt_s) * 100.0;
                        let u_pct = (du_s / dt_s) * 100.0;
                        let tot_pct = k_pct + u_pct;
                        row.kernel_cpu_pct = Some(k_pct);
                        row.user_cpu_pct = Some(u_pct);
                        row.total_cpu_pct = Some(tot_pct);
                        row.kernel_share_pct = Some(if tot_pct > 0.1 {
                            (k_pct / tot_pct) * 100.0
                        } else {
                            0.0
                        });
                    }
                    if let (Some(cr), Some(pr)) = (cur.io_read_bytes, prev.io_read_bytes) {
                        let dr = cr.saturating_sub(pr) as f64;
                        row.io_read_mb_s = Some(dr / dt_s / 1e6);
                    }
                    if let (Some(cw), Some(pw)) = (cur.io_write_bytes, prev.io_write_bytes) {
                        let dw = cw.saturating_sub(pw) as f64;
                        row.io_write_mb_s = Some(dw / dt_s / 1e6);
                    }
                }
            }

            self.prev = Some(cur);
            self.samples.push(row.clone());
            Some(row)
        }

        /// Produce the final aggregated `ProcSummary` across all captured samples.
        pub fn finish(self) -> Option<ProcSummary> {
            if self.samples.is_empty() {
                return None;
            }
            Some(summarize_proc_samples(
                self.pid,
                &self.samples,
                self.total_page_faults,
            ))
        }
    }
}

#[cfg(not(windows))]
mod platform {
    use super::{ProcSample, ProcSummary};

    pub struct ProcessWatcher;

    impl ProcessWatcher {
        pub fn open(_pid: u32) -> Option<Self> {
            None
        }
        pub fn sample(&mut self, _elapsed_ms: f64) -> Option<ProcSample> {
            None
        }
        pub fn finish(self) -> Option<ProcSummary> {
            None
        }
    }
}

pub use platform::ProcessWatcher;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarize_proc_samples_computes_stats() {
        let rows = vec![
            ProcSample {
                elapsed_ms: 0.0,
                working_set_mib: Some(100.0),
                private_commit_mib: Some(120.0),
                ..Default::default()
            },
            ProcSample {
                elapsed_ms: 20.0,
                page_faults_per_sec: Some(15_000.0),
                kernel_cpu_pct: Some(60.0),
                user_cpu_pct: Some(20.0),
                total_cpu_pct: Some(80.0),
                kernel_share_pct: Some(75.0),
                working_set_mib: Some(110.0),
                private_commit_mib: Some(130.0),
                io_read_mb_s: Some(12.0),
                io_write_mb_s: Some(4.0),
                ..Default::default()
            },
            ProcSample {
                elapsed_ms: 40.0,
                page_faults_per_sec: Some(25_000.0),
                kernel_cpu_pct: Some(70.0),
                user_cpu_pct: Some(30.0),
                total_cpu_pct: Some(100.0),
                kernel_share_pct: Some(70.0),
                working_set_mib: Some(120.0),
                private_commit_mib: Some(140.0),
                io_read_mb_s: Some(18.0),
                io_write_mb_s: Some(6.0),
                ..Default::default()
            },
        ];
        let sum = summarize_proc_samples(4242, &rows, 800);
        assert_eq!(sum.pid, 4242);
        assert_eq!(sum.sample_count, 3);
        assert_eq!(sum.total_page_faults, 800);
        assert!((sum.page_faults_per_sec.mean - 20_000.0).abs() < 1e-6);
        assert!((sum.page_faults_per_sec.max - 25_000.0).abs() < 1e-6);
        assert!((sum.kernel_share_pct.mean - 72.5).abs() < 1e-6);
        assert!((sum.working_set_mib.max - 120.0).abs() < 1e-6);
        assert!((sum.private_commit_mib.max - 140.0).abs() < 1e-6);
        assert!((sum.io_read_mb_s.mean - 15.0).abs() < 1e-6);
    }

    #[cfg(windows)]
    #[test]
    fn windows_self_process_watcher_detects_page_faults() {
        use windows::Win32::System::Memory::{
            MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
        };

        let mut watcher =
            ProcessWatcher::open(std::process::id()).expect("open current process without admin");
        let _ = watcher.sample(0.0);

        // Allocate and touch 16 MiB (4,096 x 4 KiB pages) to generate deterministic OS page faults.
        let bytes = 16 * 1024 * 1024;
        let ptr = unsafe { VirtualAlloc(None, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) };
        assert!(!ptr.is_null());
        let slice = unsafe { std::slice::from_raw_parts_mut(ptr as *mut u8, bytes) };
        for i in (0..bytes).step_by(4096) {
            slice[i] = (i & 0xFF) as u8;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
        let _ = watcher.sample(25.0);
        unsafe {
            let _ = VirtualFree(ptr, 0, MEM_RELEASE);
        }

        let summary = watcher.finish().expect("summary produced");
        assert!(
            summary.total_page_faults >= 2000,
            "expected >= 2000 page faults from 4096 touched pages, got {}",
            summary.total_page_faults
        );
        assert!(summary.page_faults_per_sec.max > 1_000.0);
        assert!(summary.working_set_mib.max > 1.0);
        assert!(summary.private_commit_mib.max > 1.0);
    }
}
