//! Zero-admin target-process OS trap, CPU, memory, and I/O telemetry.
//!
//! On Windows, uses `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`, `GetProcessTimes`,
//! `GetProcessMemoryInfo` and `GetProcessIoCounters` (~50 us/sample, zero admin required)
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

        pub fn pid(&self) -> u32 {
            self.pid
        }

        fn read_raw(&self) -> Option<RawSnapshot> {
            let ts_qpc = occam_timeline::qpc_now();
            let mut creation = FILETIME::default();
            let mut exit = FILETIME::default();
            let mut kernel = FILETIME::default();
            let mut user = FILETIME::default();
            let times_ok = unsafe {
                GetProcessTimes(
                    self.handle,
                    &mut creation,
                    &mut exit,
                    &mut kernel,
                    &mut user,
                )
            }
            .is_ok();

            let mut pmc_ex = PROCESS_MEMORY_COUNTERS_EX {
                cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
                ..Default::default()
            };
            let mem_ok = unsafe {
                GetProcessMemoryInfo(
                    self.handle,
                    (&mut pmc_ex as *mut PROCESS_MEMORY_COUNTERS_EX)
                        .cast::<PROCESS_MEMORY_COUNTERS>(),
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
                    if let (Some(ck), Some(pk), Some(cu), Some(pu)) = (
                        cur.kernel_100ns,
                        prev.kernel_100ns,
                        cur.user_100ns,
                        prev.user_100ns,
                    ) {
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
        pub fn pid(&self) -> u32 {
            0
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

/// Process entry from OS process enumeration (zero suspends).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessEntry {
    pub pid: u32,
    pub parent_pid: u32,
    pub exe_name: String,
}

/// Candidate process metrics used to pick the GPU-active / heaviest descendant.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcessCandidate {
    pub pid: u32,
    pub depth: usize,
    pub exe_name: String,
    pub d3dkmt_local_bytes: u64,
    pub d3dkmt_non_local_bytes: u64,
    pub private_commit_bytes: u64,
    pub working_set_bytes: u64,
}

impl ProcessCandidate {
    #[inline]
    pub fn total_gpu_bytes(&self) -> u64 {
        self.d3dkmt_local_bytes
            .saturating_add(self.d3dkmt_non_local_bytes)
    }
}

/// Result of resolving a root/launcher PID to its active GPU/worker descendant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedChildTarget {
    pub pid: u32,
    pub root_pid: u32,
    pub followed: bool,
    pub exe_name: Option<String>,
    pub d3dkmt_local_bytes: u64,
    pub d3dkmt_non_local_bytes: u64,
}

pub(crate) fn exe_matches(actual: &str, wanted: &str) -> bool {
    let w = std::path::Path::new(wanted)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(wanted)
        .trim();
    if w.is_empty() {
        return false;
    }
    if actual.eq_ignore_ascii_case(w) {
        return true;
    }
    let actual_stem = actual
        .strip_suffix(".exe")
        .or_else(|| actual.strip_suffix(".EXE"))
        .unwrap_or(actual);
    let wanted_stem = w
        .strip_suffix(".exe")
        .or_else(|| w.strip_suffix(".EXE"))
        .unwrap_or(w);
    actual_stem.eq_ignore_ascii_case(wanted_stem)
}

pub(crate) fn is_helper_process(exe: &str) -> bool {
    exe.eq_ignore_ascii_case("conhost.exe")
        || exe.eq_ignore_ascii_case("openconsole.exe")
        || exe.eq_ignore_ascii_case("werfault.exe")
        || exe.eq_ignore_ascii_case("werfaultsecure.exe")
}

/// Collect non-helper descendants of `root_pid` with BFS depth >= 1.
pub fn collect_descendants(
    procs: &[ProcessEntry],
    root_pid: u32,
    self_pid: u32,
) -> Vec<(&ProcessEntry, usize)> {
    let mut children_by_parent: std::collections::HashMap<u32, Vec<&ProcessEntry>> =
        std::collections::HashMap::new();
    for p in procs {
        if p.pid != 0 && p.pid != self_pid {
            children_by_parent.entry(p.parent_pid).or_default().push(p);
        }
    }
    let mut descendants: Vec<(&ProcessEntry, usize)> = Vec::new();
    let mut q = std::collections::VecDeque::new();
    q.push_back((root_pid, 0usize));
    while let Some((cur, depth)) = q.pop_front() {
        if let Some(kids) = children_by_parent.get(&cur) {
            for &k in kids {
                if k.pid == root_pid || descendants.iter().any(|(d, _)| d.pid == k.pid) {
                    continue;
                }
                descendants.push((k, depth + 1));
                q.push_back((k.pid, depth + 1));
            }
        }
    }
    descendants
}

/// Resolve a target PID from `--pid`, `--pid-of-child`, and/or `--exe-name` against a snapshot list.
pub fn resolve_target_pid_from_list(
    procs: &[ProcessEntry],
    pid: Option<u32>,
    pid_of_child: Option<u32>,
    exe_name: Option<&str>,
    self_pid: u32,
) -> anyhow::Result<u32> {
    if let Some(p) = pid {
        return Ok(p);
    }
    if let Some(ppid) = pid_of_child {
        let descendants = collect_descendants(procs, ppid, self_pid);
        if let Some(want) = exe_name {
            let matches: Vec<_> = descendants
                .into_iter()
                .filter(|(p, _)| exe_matches(&p.exe_name, want))
                .collect();
            return match matches.as_slice() {
                [] => anyhow::bail!(
                    "no live child/descendant of parent PID {ppid} matching --exe-name {want:?}"
                ),
                [(only, _)] => Ok(only.pid),
                many => {
                    let list = many
                        .iter()
                        .map(|(p, d)| format!("pid={} ({}, depth={d})", p.pid, p.exe_name))
                        .collect::<Vec<_>>()
                        .join(", ");
                    anyhow::bail!(
                        "multiple descendants of parent PID {ppid} match --exe-name {want:?}: {list}; pass --pid"
                    )
                }
            };
        }
        let non_helper: Vec<_> = descendants
            .iter()
            .copied()
            .filter(|(p, _)| !is_helper_process(&p.exe_name))
            .collect();
        let pool = if non_helper.is_empty() {
            descendants
        } else {
            non_helper
        };
        let direct: Vec<_> = pool.iter().copied().filter(|(_, d)| *d == 1).collect();
        let candidates = if !direct.is_empty() { direct } else { pool };
        return match candidates.as_slice() {
            [] => anyhow::bail!("no live child process found for parent PID {ppid}"),
            [(only, _)] => Ok(only.pid),
            many => {
                let list = many
                    .iter()
                    .map(|(p, d)| format!("pid={} ({}, depth={d})", p.pid, p.exe_name))
                    .collect::<Vec<_>>()
                    .join(", ");
                anyhow::bail!(
                    "multiple child processes found for parent PID {ppid}: {list}; narrow with --exe-name <NAME> or pass --pid"
                )
            }
        };
    }

    if let Some(want) = exe_name {
        let matches: Vec<&ProcessEntry> = procs
            .iter()
            .filter(|p| p.pid != 0 && p.pid != self_pid && exe_matches(&p.exe_name, want))
            .collect();
        return match matches.as_slice() {
            [] => anyhow::bail!("no running process matching --exe-name {want:?}"),
            [only] => Ok(only.pid),
            many => {
                let list = many
                    .iter()
                    .map(|p| format!("pid={} (parent={}, {})", p.pid, p.parent_pid, p.exe_name))
                    .collect::<Vec<_>>()
                    .join(", ");
                anyhow::bail!(
                    "multiple running processes match --exe-name {want:?}: {list}; narrow with --pid-of-child <PPID> or pass --pid"
                )
            }
        };
    }

    anyhow::bail!("specify one of --pid <PID>, --pid-of-child <PARENT_PID>, or --exe-name <NAME>")
}

/// Pure selection rule: pick the GPU-active or heaviest descendant over an idle launcher wrapper.
pub fn pick_best_descendant_candidate<'a>(
    root: &'a ProcessCandidate,
    descendants: &'a [ProcessCandidate],
    exe_name: Option<&str>,
    prefer_child: bool,
) -> &'a ProcessCandidate {
    let filtered: Vec<&ProcessCandidate> = descendants
        .iter()
        .filter(|c| !is_helper_process(&c.exe_name))
        .filter(|c| exe_name.is_none_or(|want| exe_matches(&c.exe_name, want)))
        .collect();

    if filtered.is_empty() {
        return root;
    }

    let best_desc = filtered
        .into_iter()
        .max_by_key(|c| {
            (
                c.total_gpu_bytes(),
                c.private_commit_bytes,
                c.working_set_bytes,
                std::cmp::Reverse(c.depth),
            )
        })
        .unwrap();

    let root_gpu = root.total_gpu_bytes();
    let desc_gpu = best_desc.total_gpu_bytes();

    // Always switch if a descendant holds GPU VRAM and the launcher holds none (or strictly less).
    if desc_gpu > 0 && (root_gpu == 0 || desc_gpu > root_gpu.saturating_add(1024 * 1024)) {
        return best_desc;
    }

    // If explicitly filtering by exe_name, switch as soon as a matching descendant exists.
    if exe_name.is_some() {
        return best_desc;
    }

    // When following a launched/wrapper process and no GPU VRAM is allocated yet,
    // follow a non-helper descendant if root has no GPU usage and the descendant is heavier
    // (or is a child spawned by a small launcher wrapper).
    if prefer_child
        && root_gpu == 0
        && (best_desc.private_commit_bytes > root.private_commit_bytes
            || best_desc.working_set_bytes > root.working_set_bytes
            || root.working_set_bytes < 128 * 1024 * 1024)
    {
        return best_desc;
    }

    root
}

#[cfg(windows)]
pub fn list_processes() -> anyhow::Result<Vec<ProcessEntry>> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
        .map_err(|e| anyhow::anyhow!("CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS): {e}"))?;
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut out = Vec::new();
    if unsafe { Process32FirstW(snap, &mut entry) }.is_ok() {
        loop {
            let end = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            out.push(ProcessEntry {
                pid: entry.th32ProcessID,
                parent_pid: entry.th32ParentProcessID,
                exe_name: String::from_utf16_lossy(&entry.szExeFile[..end]),
            });
            if unsafe { Process32NextW(snap, &mut entry) }.is_err() {
                break;
            }
        }
    }
    unsafe {
        let _ = CloseHandle(snap);
    }
    Ok(out)
}

#[cfg(not(windows))]
pub fn list_processes() -> anyhow::Result<Vec<ProcessEntry>> {
    Ok(Vec::new())
}

/// Resolve a live target PID from `--pid`, `--pid-of-child`, and/or `--exe-name`.
pub fn resolve_target_pid(
    pid: Option<u32>,
    pid_of_child: Option<u32>,
    exe_name: Option<&str>,
) -> anyhow::Result<u32> {
    if let Some(p) = pid {
        return Ok(p);
    }
    let procs = list_processes()?;
    resolve_target_pid_from_list(&procs, pid, pid_of_child, exe_name, std::process::id())
}

#[cfg(windows)]
fn query_candidate_metrics(
    pid: u32,
    depth: usize,
    exe_name: String,
    d3dkmt_adapter: Option<u32>,
) -> ProcessCandidate {
    use windows::Wdk::Graphics::Direct3D::{
        D3DKMT_MEMORY_SEGMENT_GROUP_LOCAL, D3DKMT_MEMORY_SEGMENT_GROUP_NON_LOCAL,
        D3DKMT_QUERYVIDEOMEMORYINFO, D3DKMTQueryVideoMemoryInfo,
    };
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let mut cand = ProcessCandidate {
        pid,
        depth,
        exe_name,
        ..Default::default()
    };

    let handle = unsafe {
        OpenProcess(PROCESS_QUERY_INFORMATION, false, pid)
            .or_else(|_| OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid))
    };
    let Ok(hproc) = handle else {
        return cand;
    };

    let mut pmc = PROCESS_MEMORY_COUNTERS_EX {
        cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
        ..Default::default()
    };
    if unsafe {
        GetProcessMemoryInfo(
            hproc,
            (&mut pmc as *mut PROCESS_MEMORY_COUNTERS_EX).cast::<PROCESS_MEMORY_COUNTERS>(),
            pmc.cb,
        )
    }
    .is_ok()
    {
        cand.working_set_bytes = pmc.WorkingSetSize as u64;
        cand.private_commit_bytes = if pmc.PrivateUsage > 0 {
            pmc.PrivateUsage as u64
        } else {
            pmc.PagefileUsage as u64
        };
    }

    if let Some(hadapter) = d3dkmt_adapter {
        let mut q_loc = D3DKMT_QUERYVIDEOMEMORYINFO {
            hProcess: hproc,
            hAdapter: hadapter,
            MemorySegmentGroup: D3DKMT_MEMORY_SEGMENT_GROUP_LOCAL,
            ..Default::default()
        };
        if unsafe { D3DKMTQueryVideoMemoryInfo(&mut q_loc) }.0 == 0 {
            cand.d3dkmt_local_bytes = q_loc.CurrentUsage;
        }
        let mut q_non = D3DKMT_QUERYVIDEOMEMORYINFO {
            hProcess: hproc,
            hAdapter: hadapter,
            MemorySegmentGroup: D3DKMT_MEMORY_SEGMENT_GROUP_NON_LOCAL,
            ..Default::default()
        };
        if unsafe { D3DKMTQueryVideoMemoryInfo(&mut q_non) }.0 == 0 {
            cand.d3dkmt_non_local_bytes = q_non.CurrentUsage;
        }
    }

    unsafe {
        let _ = CloseHandle(hproc);
    }
    cand
}

/// Inspect `root_pid` and its live descendants, returning the GPU-active / heaviest descendant
/// when appropriate (using D3DKMT VRAM + Win32 commit/WS, zero suspends).
#[cfg(windows)]
pub fn resolve_best_descendant(
    root_pid: u32,
    exe_name: Option<&str>,
    prefer_child: bool,
    d3dkmt_adapter: Option<u32>,
) -> ResolvedChildTarget {
    let Ok(procs) = list_processes() else {
        return ResolvedChildTarget {
            pid: root_pid,
            root_pid,
            followed: false,
            exe_name: None,
            d3dkmt_local_bytes: 0,
            d3dkmt_non_local_bytes: 0,
        };
    };
    let root_exe = procs
        .iter()
        .find(|p| p.pid == root_pid)
        .map(|p| p.exe_name.clone())
        .unwrap_or_default();
    let raw_desc = collect_descendants(&procs, root_pid, std::process::id());
    if raw_desc.is_empty() {
        return ResolvedChildTarget {
            pid: root_pid,
            root_pid,
            followed: false,
            exe_name: (!root_exe.is_empty()).then_some(root_exe),
            d3dkmt_local_bytes: 0,
            d3dkmt_non_local_bytes: 0,
        };
    }

    let root_cand = query_candidate_metrics(root_pid, 0, root_exe, d3dkmt_adapter);
    let desc_cands: Vec<ProcessCandidate> = raw_desc
        .into_iter()
        .filter(|(p, _)| !is_helper_process(&p.exe_name))
        .map(|(p, d)| query_candidate_metrics(p.pid, d, p.exe_name.clone(), d3dkmt_adapter))
        .collect();

    let chosen = pick_best_descendant_candidate(&root_cand, &desc_cands, exe_name, prefer_child);
    ResolvedChildTarget {
        pid: chosen.pid,
        root_pid,
        followed: chosen.pid != root_pid,
        exe_name: (!chosen.exe_name.is_empty()).then_some(chosen.exe_name.clone()),
        d3dkmt_local_bytes: chosen.d3dkmt_local_bytes,
        d3dkmt_non_local_bytes: chosen.d3dkmt_non_local_bytes,
    }
}

#[cfg(not(windows))]
pub fn resolve_best_descendant(
    root_pid: u32,
    _exe_name: Option<&str>,
    _prefer_child: bool,
    _d3dkmt_adapter: Option<u32>,
) -> ResolvedChildTarget {
    ResolvedChildTarget {
        pid: root_pid,
        root_pid,
        followed: false,
        exe_name: None,
        d3dkmt_local_bytes: 0,
        d3dkmt_non_local_bytes: 0,
    }
}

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

    #[test]
    fn picks_gpu_active_child_over_idle_launcher_wrapper() {
        let root = ProcessCandidate {
            pid: 1000,
            depth: 0,
            exe_name: "xcl-vk.exe".into(),
            d3dkmt_local_bytes: 0,
            d3dkmt_non_local_bytes: 0,
            private_commit_bytes: 42 * 1024 * 1024,
            working_set_bytes: 42 * 1024 * 1024,
        };
        let descs = vec![
            ProcessCandidate {
                pid: 1001,
                depth: 1,
                exe_name: "conhost.exe".into(),
                d3dkmt_local_bytes: 0,
                d3dkmt_non_local_bytes: 0,
                private_commit_bytes: 8 * 1024 * 1024,
                working_set_bytes: 8 * 1024 * 1024,
            },
            ProcessCandidate {
                pid: 1002,
                depth: 1,
                exe_name: "xcl-vk.exe".into(),
                d3dkmt_local_bytes: 14u64 * 1024 * 1024 * 1024,
                d3dkmt_non_local_bytes: 512 * 1024 * 1024,
                private_commit_bytes: 8u64 * 1024 * 1024 * 1024,
                working_set_bytes: 6u64 * 1024 * 1024 * 1024,
            },
        ];
        // Even with prefer_child=false, a GPU-active child wins over a 0-VRAM launcher!
        assert_eq!(
            pick_best_descendant_candidate(&root, &descs, None, false).pid,
            1002
        );
        assert_eq!(
            pick_best_descendant_candidate(&root, &descs, Some("xcl-vk"), true).pid,
            1002
        );
    }

    #[test]
    fn resolves_pid_of_child_and_exe_name() {
        let procs = vec![
            ProcessEntry {
                pid: 10,
                parent_pid: 1,
                exe_name: "xcl-vk.exe".into(),
            },
            ProcessEntry {
                pid: 11,
                parent_pid: 10,
                exe_name: "conhost.exe".into(),
            },
            ProcessEntry {
                pid: 20,
                parent_pid: 10,
                exe_name: "xcl-vk.exe".into(),
            },
        ];
        assert_eq!(
            resolve_target_pid_from_list(&procs, None, Some(10), None, 999).unwrap(),
            20
        );
        assert_eq!(
            resolve_target_pid_from_list(&procs, None, Some(10), Some("xcl-vk"), 999).unwrap(),
            20
        );
    }
}
