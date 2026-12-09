# occam

Unified Rust 2024 GPU, shader, binary, crash, CPU profiler, and Windows memory debugging toolkit.

## CLI Overview

| Command | Crate | What it does |
|---|---|---|
| `occam fault-watch` / `occam fault` | `occam-fault`, `occam-vk-layer` | Memory-bounded Vulkan flight-recorder & GPU fault triage (`VK_NV_device_diagnostic_checkpoints` breadcrumbs on NVIDIA + vendor-neutral `VK_EXT_device_fault` + live BDA/sparse VA reverse-lookup + 262,144-op ring + active faulting shader SPIR-V dump). |
| `occam spv` | `occam-spv` | SPIR-V static opcode census, `VK_KHR_pipeline_executable_properties` (Register/Stack/LMEM/SMEM/SASS + compile ms), and `VK_EXT_memory_budget` per-shader VRAM-jump scanner. |
| `occam bin` | `occam-bin` | Pure-Rust `sym` (PDB + `file:line` + `rustc-demangle` + PE export fallback), `.pdata`-bounded x64 `disasm` with IAT/symbol/string annotations, `pe` inspection (CodeView PDB GUID, sections, exports, imports), and wildcard AOB `scan`. |
| `occam dump` / `occam crash` | `occam-dump` | `.dmp` minidump inspection (`inspect`), out-of-process bounded diagnostic snapshots (`snapshot`: `MiniDumpWriteDump(0x21004)`, zero debugger attach), live `~*k` all-thread stacks (`stacks`), and second-chance exception catcher (`catch`: passes all first-chance exceptions back to target). |
| `occam profile` | `occam-profile` | Non-admin Windows CPU sampling profiler (`QueryThreadCycleTime` + `SuspendThread` + `GetThreadContext` + `StackWalkEx` + PDB/`rustc-demangle`) with folded stacks, self/inclusive top-N, `--module` frame charging, and `--raw-rva` mode. |
| `occam mem` | `occam-mem` | Out-of-process Windows virtual memory & GPU memory diagnostics (`map`, `peek`, `inspect`, `trace`, `etl`, `diff`, `timeline`, `flight`, `etw-caps`): `VirtualQueryEx`/`QueryWorkingSetEx`, `ReadProcessMemory`, `D3DKMTQueryVideoMemoryInfo`, and `DxgKrnl` + `SystemMemory` ETW. Opens processes strictly with `PROCESS_QUERY_INFORMATION \| PROCESS_VM_READ` and never calls `SuspendThread`. |
| `occam nsys` | `occam-nsys` | `rusqlite` summary over `nsys export --type sqlite` databases: GPU/DRAM/PCIe % metrics, VRAM allocation histogram, and top kernels/dispatches/Vulkan API/NVTX ranges as text or JSON. |
| `occam gpu` | `occam-gpu`, `occam-pmu` | Read-only dynamic NVML + DXGI (`IDXGIAdapter3`) + `D3DKMT` snapshot or continuous `watch` (SM/Mem util, PCIe RX/TX GB/s & % link, clocks, power, temp, throttle reasons, VRAM + shared DDR5, per-PID VRAM) as text or JSON. |
| `occam pmu` | `occam-pmu` | Native agent-first GPU hardware PMU profiler (zero wrapping of `nsys`/`ncu`/`nvidia-smi`): dynamic CUPTI/NvPerf periodic sampler (`overview`, `memory`, `stalls`, `pcie`, `lmem`, `rt`, `all`), NVML+DXGI fallback, `counters` (`VK_KHR_performance_query` + CUPTI catalog), `bench` (custom `.spv` or built-in `alu`/`gddr7`/`pcie`/`lmem` hardware proofs with GPU timestamps + pipeline stats), and automatic bottleneck classification. |
| `occam vk` | `occam-vk-*` | Native Vulkan capture, SQLite/BLAKE3 store inspection, address lookup, and replay/verification. |
| `occam d3d` | `occam-d3d-*` | Full Direct3D 11/12 capture inspector, exporter, pixel diff, shader/binding reflection, PSS process dumper (`occam d3d dump`), and hardware/WARP frame replayer. |

## Important Scope Notes

- **Vulkan fault-guard (`occam fault-watch`)**:
  - Hardware breadcrumb markers use `VK_NV_device_diagnostic_checkpoints`, which is **NVIDIA-only**. On non-NVIDIA GPUs, `occam-fault` still captures vendor-neutral `VK_EXT_device_fault` fault addresses/descriptions, live BDA/sparse VA reverse-lookup, and the 262,144-op host command ring.
  - Host RAM is strictly bounded (16 MiB default deduplicated SPIR-V cache via `OCCAM_FAULT_SPIRV_MEM_MB`, 262,144-entry op ring, 4,096-entry unbind ring), but recording every draw/dispatch acquires the recorder lock and emits enter/leave NV checkpoints by default. On ultra-high-draw-count workloads where CPU/command-buffer overhead matters, set `OCCAM_FAULT_CHECKPOINTS=submits` to skip per-draw NV checkpoints while keeping op tracking and `VK_EXT_device_fault` VA lookup.
- **Vulkan compute replay (`occam vk replay`)**:
  - Native Vulkan compute dispatch replay currently accepts only the reviewed `copy_xor` shader contract (`crates/occam-vk-layer/copy-xor.json`). Present-blit verification (`occam-vk-present`) covers complete blit-only frames; mixed graphics frames are handled by `occam-vk-frame`.
- **Hardware GPU PMU profiler (`occam pmu` / `occam gpu watch`)**:
  - **Zero wrapping**: calls `nvml.dll`, DXGI `IDXGIAdapter3`, `D3DKMT`, Vulkan (`ash`), and `cupti64_*.dll` (`cuptiPmSampling*` + `cuptiProfilerHost*`) directly via C/COM ABIs.
  - **Vulkan `VK_KHR_performance_query`**: `occam pmu counters` probes and enumerates per-queue-family counters when exposed by the Vulkan driver (NVIDIA Windows drivers on RTX 50-series do not currently expose `VK_KHR_performance_query`, in which case `occam pmu` uses native CUPTI hardware PMU periodic sampling + Vulkan GPU timestamps + `VK_KHR_pipeline_executable_properties`).
  - **Windows PMU privileges**: `occam gpu watch` and `occam pmu --backend nvml` require zero elevation and zero external SDK. Hardware PMU sampling (`--backend cupti` / `auto`) requires a CUPTI PM-sampling DLL (CUDA Toolkit 12.8+ or Nsight Systems 2025+, auto-discovered from `OCCAM_NVPERF_DIR` / `CUDA_PATH` / `%ProgramFiles%` / `PATH`) and Windows NVIDIA GPU performance-counter access (`Allow access to the GPU performance counters to all users` in NVIDIA Control Panel -> Developer -> Manage GPU Performance Counters, or elevated execution). Without counter privilege, `--backend auto` reports the exact actionable status and falls back to NVML + DXGI telemetry.
- **Direct3D CLI (`occam d3d`)**:
  - Built with zero `git` dependencies for crates.io compatibility. `dxil-reader` + Microsoft `dxcompiler`/`fxc` reflection, disassembly, bindless instrumentation, and full D3D11/D3D12 capture/replay/diff/export/dump are included; `--wgsl` lifting and `trace` dataflow analysis require the unpublished `iridia 0.6` crates and return an explicit message in crates.io builds.

## Building & Bundling

Build the full release bundle (`occam.exe`, `occam_vk_layer.dll`, `VkLayer_occam.json`, `occam_d3d_hook.dll`, and the 4 forwarding D3D shims `d3d11.dll`, `dxgi.dll`, `d3d12.dll`, `nvapi64.dll` -> `occam_d3d_hook.dll`):

```powershell
./tools/build.ps1
```

Regenerate the Direct3D COM forwarding vtables after changing the `windows` crate version:

```powershell
cargo xtask gen
```

## Environment Variables

- **Vulkan fault-guard**: `OCCAM_FAULT_GUARD=1`, `OCCAM_FAULT_OUT=<dir>`, `OCCAM_FAULT_SQLITE=1`, `OCCAM_FAULT_SPIRV_MEM_MB=<mb>`, `OCCAM_FAULT_SPIRV_CACHE_DIR=<dir>`, `OCCAM_FAULT_CHECKPOINTS=all|submits`
- **Vulkan capture/replay**: `OCCAM_DB=<path.sqlite>`, `OCCAM_CAPTURE_ID=<id>`, `OCCAM_COMPUTE_MANIFEST=<path>`, `OCCAM_DESCRIPTOR_MANIFEST=<path>`, `OCCAM_GRAPHICS=1`, `OCCAM_PRESENT_START=<n>`, `OCCAM_PRESENT_COUNT=<n>`, `OCCAM_VALIDATE=1`, `OCCAM_REPLAY_DB=<path>`
- **Hardware GPU PMU**: `OCCAM_NVPERF_DIR=<dir>`, `OCCAM_CUPTI_DIR=<dir>` (optional override for `cupti64_*.dll` discovery; otherwise auto-discovered from `CUDA_PATH`, `%ProgramFiles%\NVIDIA Corporation\Nsight Systems *`, `%ProgramFiles%\NVIDIA GPU Computing Toolkit\CUDA\v*`, and `PATH`)
- **Direct3D hook & CLI**: `OCCAM_DIR=<dir>` (default `%LOCALAPPDATA%\occam`), `OCCAM_BLOBS=<dir>`, `OCCAM_INDEX=<paths>`, `OCCAM_DXCOMPILER=<path>`

## Workspace Crates

- **Publishable (22 crates)**: `occam`, `occam-fault`, `occam-spv`, `occam-bin`, `occam-dump`, `occam-profile`, `occam-mem`, `occam-nsys`, `occam-gpu`, `occam-pmu`, `occam-vk-store`, `occam-vk-layer`, `occam-vk-replay`, `occam-vk-descriptors`, `occam-vk-graphics`, `occam-vk-present`, `occam-vk-frame`, `occam-vk-probe`, `occam-d3d-capture`, `occam-d3d-cli`, `occam-d3d11`, `occam-d3d-hook`
- **Internal / DLL shims (`publish = false`)**: `occam-d3d-shim-d3d11`, `occam-d3d-shim-dxgi`, `occam-d3d-shim-d3d12`, `occam-d3d-shim-nvapi64`, `xtask`

## License

MIT — see [LICENSE](LICENSE).
