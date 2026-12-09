<p align="center">
  <img src="docs/assets/occam-banner.svg" alt="occam — Native Rust GPU, Shader, Binary &amp; Memory Debugging Toolkit" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-0f172a?style=flat-square&labelColor=1e293b" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/rust-2024%20(1.99%2B)-0f172a?style=flat-square&labelColor=1e293b" alt="Rust 2024">
  <img src="https://img.shields.io/badge/crates-22%20publishable-0f172a?style=flat-square&labelColor=1e293b" alt="22 Publishable Crates">
  <img src="https://img.shields.io/badge/APIs-Vulkan%20%7C%20D3D11%2F12%20%7C%20CUPTI%20%7C%20NVML%20%7C%20Win32-0f172a?style=flat-square&labelColor=1e293b" alt="Native APIs">
</p>

**`occam`** is a native Rust debugging and hardware profiling toolkit for GPU workloads, shaders, Windows binaries, crash dumps, CPU sampling, and virtual/GPU memory.

One CLI replaces fragile chains of `nvidia-smi`, `nsys`/`ncu` wrappers, `cdb`/`WinDbg` scripts, `vkregs`, and ad-hoc capture glue — calling **Win32, NVML, DXGI, D3DKMT, ETW, CUPTI, Vulkan, and Direct3D 11/12 ABIs directly** with concise terminal verdicts and `--json` everywhere.

---

## Why `occam`?

- **Zero external CLI wrapping** — Dynamically loads `nvml.dll`, `cupti64_*.dll`, `vulkan-1.dll`, DXGI/D3DKMT, and Win32 APIs directly. No `nsys`, `ncu`, `nvidia-smi`, or `cdb` subprocess parsing.
- **Agent-first & human-scannable** — Every command prints a compact, high-signal terminal summary with explicit verdicts/warnings by default, and structured `--json` for scripts and coding agents.
- **Hardware-accurate bottleneck attribution** — Splits PCIe RX into **true GPU L2 SysMem read misses** vs **CPU→BAR1 (ReBAR) / DMA uploads**, tracks **20 ms zero-admin Windows page-fault & kernel-CPU telemetry**, and separates **barrier/drain starvation**, **CPU-submit idle bubbles**, **GDDR7 BW**, **LMEM spills**, and **ALU saturation**.
- **Memory-bounded & non-intrusive** — `occam mem` never calls `SuspendThread`; `occam fault-watch` bounds host RAM (16 MiB deduplicated SPIR-V cache + fixed rings); `occam gpu watch`, `occam pmu --backend nvml`, `occam profile`, and `occam bin` all run without admin privileges.

---

## Architecture

```mermaid
flowchart LR
    CLI["occam CLI"] --> PMU["occam-pmu / occam-gpu<br/>Hardware PMU & Telemetry"]
    CLI --> FAULT["occam-fault / occam-vk-layer<br/>Fault-Guard & VK Capture"]
    CLI --> SPV["occam-spv<br/>SPIR-V Census & SASS"]
    CLI --> SYS["occam-bin / dump / profile / mem<br/>PE/PDB, Crashes, CPU & VidMm"]
    CLI --> D3D["occam-d3d-cli / hook / capture<br/>D3D11/12 Capture & Replay"]

    PMU --> HW1["CUPTI PM Sampling · NVML · DXGI · Win32 Proc"]
    FAULT --> HW2["Vulkan 1.3+ · NV Checkpoints · EXT_device_fault"]
    SPV --> HW3["VK_KHR_pipeline_executable_properties · EXT_memory_budget"]
    SYS --> HW4["Win32 VirtualQueryEx · D3DKMT · DxgKrnl ETW · StackWalkEx"]
    D3D --> HW5["d3d11 / d3d12 / dxgi / nvapi64 Shims · WARP / HW Replay"]
```

---

## Quickstart

### Build the full release bundle (Windows)

```powershell
./tools/build.ps1
# Outputs target\occam\:
#   occam.exe, occam_vk_layer.dll, VkLayer_occam.json,
#   occam_d3d_hook.dll, and d3d-shims\{d3d11,d3d12,dxgi,nvapi64}.dll
```

### 1. Hardware GPU PMU, L2 Aperture Split & Windows OS Telemetry

```powershell
# Verify all CUPTI presets against the live GPU (zero admin required)
occam pmu counters --verify-presets

# Profile a target process (auto CUPTI + NVML + 20 ms Windows OS page-fault/CPU telemetry)
occam pmu --metrics aperture --duration-ms 2000 -- myapp.exe

# Zero-admin continuous GPU + target-process watcher (catches VEH / #PF page-fault storms)
occam gpu watch --duration-ms 3000 --pid 12345

# Built-in Vulkan compute hardware proofs (alu | gddr7 | pcie | lmem) or custom .spv
occam pmu bench --synthetic gddr7 --metrics memory
occam pmu bench --synthetic pcie --metrics aperture
```

Example terminal output (`occam pmu --backend nvml -- python pf_storm.py`):

```text
OCCAM PMU | NVIDIA GeForce RTX 5070 Ti (?) | backend=nvml (req=nvml)
VERDICT   | OS Page-Fault Storm (VEH/#PF overhead) (...)
WARNING   | OS page-fault storm: 2619591 faults/s (p50=2819734/s, p90=2892067/s, total=3944871, kernel_share=57.4%)
WARNING   | CPU-submit / host-wait limited: GR active=0.0% while PID 17468 CPU=100.6% (kern=58.1%, user=42.6%)
NVML UTIL | SM=0.0% (p90=0.0 max=0) | MemCtrl=0.0% (p90=0.0 max=0)
NVML PCIe | RX=0.00 GB/s (0.0% link, max=0.00) | TX=0.00 GB/s (0.0% link, max=0.00)
IDLE GAPS | src=nvml idle=100.0% | bubbles=1 (0.7/s) | longest=1519.3ms mean=1519.3ms
PROC OS   | pid=17468 | pf/s=2619591 (p90=2892067 max=2909700 tot=3944871) | CPU=100.6% (kern=58.1% kshare=57.4%)
```

### 2. Zero-Bloat Vulkan GPU Fault Triage (Aftermath Replacement)

```powershell
# Run any Vulkan app under bounded fault-guard (auto-locates VkLayer_occam.json)
occam fault-watch --out .\fault-out -- myapp.exe

# Summarize a captured fault report (or pass --json)
occam fault .\fault-out
```

### 3. SPIR-V Shader Cost, SASS & VRAM-Jump Scanning

```powershell
occam spv census .\shaders\          # Pure-CPU opcode census & spill risk indicators
occam spv stats .\shader.spv --sass  # Register/Stack/LMEM/SMEM/SASS + compile ms on live GPU
occam spv vram-scan .\shaders\       # Per-shader VRAM & host-heap delta via VK_EXT_memory_budget
```

### 4. PE/PDB Binaries, Crash Dumps, CPU Sampling & Zero-Suspend Memory

```powershell
occam bin sym app.exe 0x14002a310 --pdb app.pdb     # PDB + file:line + rustc-demangle
occam bin disasm app.exe MyHotFunc                  # .pdata-bounded x64 disasm w/ IAT & strings
occam dump stacks 12345 --lines                     # Live ~*k all-thread stacks (no debugger attach)
occam dump inspect crash.dmp --lines                # Minidump exception + symbolized threads
occam profile --pid 12345 --duration 5 --folded out.folded
occam mem map --pid 12345                           # Zero-suspend VirtualQueryEx + working set
occam mem inspect --pid 12345                       # Working-set + D3DKMT VRAM ground truth
```

### 5. Direct3D 11/12, Vulkan Capture & Nsight SQLite Summaries

```powershell
occam d3d info last                                 # Inspect latest D3D11/12 capture
occam d3d diff baseline candidate --out diff.png    # Pixel diff two captures/replays
occam vk inspect capture.sqlite                     # Query native Vulkan SQLite/BLAKE3 store
occam nsys trace.sqlite --json                      # Summarize nsys export --type sqlite
```

---

## Command Reference

| Command | Crate(s) | Admin? | `--json` | Purpose |
|---|---|:---:|:---:|---|
| `occam record`<br>`occam schema`<br>`occam sql` | [`occam-timeline`](crates/occam-timeline/README.md), [`occam`](crates/occam/README.md) | Optional<br>(ETW/CUPTI degrade cleanly) | Yes | Universal raw-QPC SQLite timeline (`slices`, `instants`, `counters`, `flows`) fusing CUPTI, NVML, Win32 OS, ETW, CPU samples & Vulkan fault-guard, plus bounded paged SQL & schema inspection. |
| `occam pmu` | [`occam-pmu`](crates/occam-pmu/README.md) | NVML: No<br>CUPTI: Counter perm | Yes | Native GPU hardware PMU (`overview`, `memory`, `pcie`, `aperture`, `stalls`, `lmem`, `rt`, `all`), L2 aperture split, GPU idle-gap stats, Windows OS process telemetry, `counters`, and `bench`. |
| `occam gpu` | [`occam-gpu`](crates/occam-gpu/README.md), [`occam-pmu`](crates/occam-pmu/README.md) | No | Yes | Read-only NVML + DXGI snapshot or continuous `watch` (clocks, power, PCIe RX/TX, VRAM/BAR1/DDR5, idle gaps, per-PID VRAM + OS page faults/CPU). |
| `occam fault-watch`<br>`occam fault` | [`occam-fault`](crates/occam-fault/README.md), [`occam-vk-layer`](crates/occam-vk-layer/README.md) | No | Yes | Memory-bounded Vulkan flight-recorder & GPU fault triage (`VK_NV_device_diagnostic_checkpoints` + `VK_EXT_device_fault` + live BDA/sparse VA reverse-lookup + faulting SPIR-V dump). |
| `occam spv` | [`occam-spv`](crates/occam-spv/README.md) | No | Yes | SPIR-V static opcode census, `VK_KHR_pipeline_executable_properties` (registers/LMEM/stack/SMEM/SASS + compile ms), and `VK_EXT_memory_budget` VRAM-jump scan. |
| `occam bin` | [`occam-bin`](crates/occam-bin/README.md) | No | Yes | Pure-Rust PDB/export `sym` (`file:line`, `rustc-demangle`), `.pdata`-bounded x64 `disasm`, `pe` inspection, and wildcard AOB `scan`. |
| `occam dump`<br>`occam crash` | [`occam-dump`](crates/occam-dump/README.md) | No | Yes | `.dmp` inspection, bounded out-of-process `snapshot` (`0x21004`, zero debugger attach), live `~*k` `stacks`, and second-chance exception `catch`. |
| `occam profile` | [`occam-profile`](crates/occam-profile/README.md) | No | Yes | Non-admin Windows CPU sampling profiler (`QueryThreadCycleTime` + `StackWalkEx` + PDB) with folded stacks, self/inclusive top-N, `--module` charging, and `--raw-rva`. |
| `occam mem` | [`occam-mem`](crates/occam-mem/README.md) | `map`/`peek`/`inspect`: No<br>ETW `trace`/`flight`: Yes | Yes | Zero-suspend out-of-process Windows virtual memory (`VirtualQueryEx`, `QueryWorkingSetEx`, `ReadProcessMemory`), `D3DKMT`, and `DxgKrnl` + `SystemMemory` ETW. |
| `occam nsys` | [`occam-nsys`](crates/occam-nsys/README.md) | No | Yes | `rusqlite` summary over `nsys export --type sqlite` databases: GPU/DRAM/PCIe %, VRAM histogram, top kernels/dispatches/Vulkan API/NVTX ranges. |
| `occam vk` | [`occam-vk-*`](crates/occam-vk-store/README.md) | No | SQL/JSON | Native Vulkan capture, SQLite/BLAKE3 store inspection, address lookup, and offline compute/present/frame replay verification. |
| `occam d3d` | [`occam-d3d-*`](crates/occam-d3d-cli/README.md) | No | Yes | Direct3D 11/12 capture inspector, exporter, pixel diff, shader/binding reflection, PSS process dumper, and hardware/WARP frame replayer. |

---

## Scope & Privilege Notes

- **Hardware PMU (`occam pmu`)**:
  - `occam gpu watch`, `occam pmu --backend nvml`, `occam pmu counters [--verify-presets]`, and Windows `PROC OS` telemetry need **zero elevation** and zero external SDK.
  - Hardware PMU sampling (`--backend cupti` / `auto`) dynamically loads `cupti64_*.dll` (CUDA Toolkit 12.8+ or Nsight Systems 2025/2026+, auto-discovered from `OCCAM_NVPERF_DIR` / `OCCAM_CUPTI_DIR` / `CUDA_PATH` / `%ProgramFiles%` / `PATH`). On Blackwell (`GB20x`), full `syslts__` / L2 aperture-split + `dram__sectors_op_*` counters require Nsight 2025/2026+ CUPTI (`cupti64_135.dll`); older CUDA 12.8 DLLs gracefully drop unsupported metrics via 1-pass greedy packing.
  - Windows NVIDIA drivers require either elevated execution or *Allow access to the GPU performance counters to all users* in NVIDIA Control Panel (`RmProfilingAdminOnly=0`). Without it, `--backend auto` reports `ERR_NVGPUCTRPERM` cleanly and falls back to NVML + DXGI + OS process telemetry.
- **Vulkan fault-guard (`occam fault-watch`)**:
  - Per-draw hardware breadcrumbs use `VK_NV_device_diagnostic_checkpoints` (**NVIDIA-only**). Non-NVIDIA GPUs still get vendor-neutral `VK_EXT_device_fault` addresses/descriptions, live BDA/sparse VA reverse-lookup, and the 262,144-op host ring.
  - Set `OCCAM_FAULT_CHECKPOINTS=submits` on ultra-high-draw-count workloads to skip per-draw NV checkpoints while keeping op tracking and VA lookup.
  - Default `VkLayer_occam.json` discovery checks `<exe_dir>`, sibling `<exe_dir>/../occam/`, workspace ancestors, `OCCAM_LAYER_DIR`, `VK_LAYER_PATH`, `CARGO_MANIFEST_DIR`, and CWD.
- **Vulkan replay (`occam vk replay`)**:
  - Compute replay enforces the reviewed `copy_xor` shader contract (`crates/occam-vk-layer/copy-xor.json`); `occam-vk-present` verifies complete blit-only frames; `occam-vk-frame` handles mixed graphics frames.
- **Direct3D CLI (`occam d3d`)**:
  - Zero `git` dependencies. Full D3D11/12 capture, replay, diff, export, reflection (`dxil-reader` + `dxcompiler`/`fxc` + `iridia`), `--wgsl` lifting, `trace` dataflow, and PSS dump are built in.

---

## Environment Variables

| Area | Variables |
|---|---|
| **Hardware GPU PMU** | `OCCAM_NVPERF_DIR`, `OCCAM_CUPTI_DIR` |
| **Vulkan Fault-Guard** | `OCCAM_LAYER_DIR`, `OCCAM_FAULT_GUARD=1`, `OCCAM_FAULT_OUT`, `OCCAM_FAULT_SQLITE=1`, `OCCAM_FAULT_SPIRV_MEM_MB`, `OCCAM_FAULT_SPIRV_CACHE_DIR`, `OCCAM_FAULT_CHECKPOINTS=all\|submits` |
| **Vulkan Capture / Replay** | `OCCAM_DB`, `OCCAM_CAPTURE_ID`, `OCCAM_COMPUTE_MANIFEST`, `OCCAM_DESCRIPTOR_MANIFEST`, `OCCAM_GRAPHICS=1`, `OCCAM_PRESENT_START`, `OCCAM_PRESENT_COUNT`, `OCCAM_VALIDATE=1`, `OCCAM_REPLAY_DB` |
| **Direct3D Hook & CLI** | `OCCAM_DIR` (default `%LOCALAPPDATA%\occam`), `OCCAM_BLOBS`, `OCCAM_INDEX`, `OCCAM_DXCOMPILER` |

---

## Building & Development

```powershell
# Run the full test suite
cargo test --workspace

# Build the release bundle (CLI + Vulkan layer + D3D hook & shims)
./tools/build.ps1

# Regenerate Direct3D COM forwarding vtables after updating the `windows` crate
cargo xtask gen
```

---

## Workspace Crates

Each crate includes its own compact `README.md` with API entry points and usage:

| Category | Crates |
|---|---|
| **CLI & Timeline** | [`occam`](crates/occam/README.md), [`occam-timeline`](crates/occam-timeline/README.md) |
| **GPU PMU & Telemetry** | [`occam-pmu`](crates/occam-pmu/README.md), [`occam-gpu`](crates/occam-gpu/README.md), [`occam-nsys`](crates/occam-nsys/README.md) |
| **Vulkan Fault & Shaders** | [`occam-fault`](crates/occam-fault/README.md), [`occam-spv`](crates/occam-spv/README.md), [`occam-vk-layer`](crates/occam-vk-layer/README.md) |
| **Vulkan Capture & Replay** | [`occam-vk-store`](crates/occam-vk-store/README.md), [`occam-vk-probe`](crates/occam-vk-probe/README.md), [`occam-vk-replay`](crates/occam-vk-replay/README.md), [`occam-vk-descriptors`](crates/occam-vk-descriptors/README.md), [`occam-vk-graphics`](crates/occam-vk-graphics/README.md), [`occam-vk-present`](crates/occam-vk-present/README.md), [`occam-vk-frame`](crates/occam-vk-frame/README.md) |
| **Windows Systems & Crashes** | [`occam-bin`](crates/occam-bin/README.md), [`occam-dump`](crates/occam-dump/README.md), [`occam-profile`](crates/occam-profile/README.md), [`occam-mem`](crates/occam-mem/README.md) |
| **Direct3D 11/12** | [`occam-d3d-cli`](crates/occam-d3d-cli/README.md), [`occam-d3d-capture`](crates/occam-d3d-capture/README.md), [`occam-d3d-hook`](crates/occam-d3d-hook/README.md), [`occam-d3d11`](crates/occam-d3d11/README.md) |
| **Internal Shims & Codegen** (`publish = false`) | [`d3d11`](crates/occam-d3d-shims/d3d11/README.md), [`d3d12`](crates/occam-d3d-shims/d3d12/README.md), [`dxgi`](crates/occam-d3d-shims/dxgi/README.md), [`nvapi64`](crates/occam-d3d-shims/nvapi64/README.md), [`xtask`](xtask/README.md) |

---

## License

MIT — see [LICENSE](LICENSE).
