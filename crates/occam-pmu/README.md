# occam-pmu

Native GPU hardware PMU profiler, NVML/DXGI telemetry watcher, Windows target-process OS trap telemetry, Vulkan counter probe, and synthetic compute benchmark driver. Zero wrapping of `nsys`, `ncu`, or `nvidia-smi`.

## Modules

- `cupti_pm` — Dynamic `cupti64_*.dll` periodic sampler (`overview`, `memory`, `pcie`, `aperture`, `lmem`, `stalls`, `rt`, `all`), Blackwell L2 aperture split (`gpu_sysmem_read_gb_s`, `gpu_sysmem_write_gb_s`, `gpu_vram_{read,write}_gb_s`, `pcie_rx_non_sysmem_gb_s`), and preset validator.
- `nvml_watch` — Zero-admin continuous `nvml.dll` + DXGI `IDXGIAdapter3` + `D3DKMT` watcher with GPU idle-gap statistics.
- `proc_watch` — Zero-admin Windows target-process sampler (`page_faults_per_sec`, `kernel_cpu_pct`, `user_cpu_pct`, `kernel_share_pct`, working set, private commit, I/O) with automatic GPU-active child-process following (`--follow-child` default ON, `--no-follow-child`, `--pid-of-child`, `--exe-name`).
- `diagnose` — Bottleneck classifier separating SysMem reads vs Host→BAR1 uploads, SysMem writes, OS page-fault storms, barrier/drain starvation, CPU-submit idle gaps, GDDR7 BW, LMEM spills, and ALU saturation.
- `vk_pmu` / `spirv_gen` — `VK_KHR_performance_query` discovery and built-in `alu` / `gddr7` / `pcie` / `lmem` compute proofs.

## Quickstart

```powershell
occam pmu counters --verify-presets
occam pmu --metrics aperture --duration-ms 2000 -- myapp.exe
occam pmu --backend nvml --pid-of-child 12345 --exe-name xcl-vk --json
occam pmu bench --synthetic gddr7 --metrics memory
```

Set `OCCAM_NVPERF_DIR` or `OCCAM_CUPTI_DIR` to point at a newer `cupti64_*.dll` (e.g. Nsight 2025/2026 for full Blackwell `syslts__` counters).

Part of the [occam](../../README.md) workspace. MIT licensed.
