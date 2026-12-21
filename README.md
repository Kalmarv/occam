<p align="center">
  <img src="docs/assets/occam-banner.svg" alt="occam — Native Rust GPU and Systems Debugger" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-0c1017?style=flat-square&labelColor=1b212d" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/rust-2024%20(1.99%2B)-0c1017?style=flat-square&labelColor=1b212d" alt="Rust 2024">
  <img src="https://img.shields.io/badge/crates-23%20publishable-0c1017?style=flat-square&labelColor=1b212d" alt="23 Publishable Crates">
  <img src="https://img.shields.io/badge/APIs-Vulkan%20%7C%20D3D11%2F12%20%7C%20NvPerf%20%7C%20CUPTI%20%7C%20Aftermath%20%7C%20NVML%20%7C%20Win32-0c1017?style=flat-square&labelColor=1b212d" alt="Native APIs">
</p>

**`occam`** is a native Rust debugging and hardware profiling toolkit for GPU workloads, shaders, Windows binaries, crash dumps, CPU sampling, and virtual/GPU memory.

One CLI calls **Win32, NVML, DXGI, D3DKMT, ETW, NvPerf, CUPTI, Aftermath, Vulkan, and Direct3D 11/12** directly — replacing `nvidia-smi`, `nsys`/`ncu`, `cdb`, and `vkregs` wrapper scripts with concise terminal verdicts and `--json` everywhere.

- **Direct native ABIs** — Dynamically loads `nvperf_target.dll`, `cupti64_*.dll`, `GFSDK_Aftermath_Lib.x64.dll`, `nvml.dll`, `vulkan-1.dll`, DXGI/D3DKMT, and Win32 with zero subprocess parsing.
- **Unified QPC timeline** — `occam record` fuses GPU PMU, NVML, Win32 OS, DxgKrnl/SystemMemory ETW, CPU stacks, and Vulkan submits into one WAL SQLite store (`occam sql` / `occam schema`).
- **Zero-CUDA PMU & accurate attribution** — Native NvPerf periodic sampling avoids CUDA/Vulkan context stalls; splits PCIe RX into GPU L2 SysMem misses vs CPU→BAR1 uploads and catches 20 ms Windows `#PF` storms.
- **Bounded & low-overhead** — Zero-suspend `occam mem`, 16 MiB bounded fault-guard SPIR-V cache, zero-overhead-until-frame-N `vk frame-dump`, and non-admin defaults wherever the OS permits.

---

## Architecture

```mermaid
flowchart LR
    CLI["occam CLI"] --> TL["occam-timeline<br/>Raw-QPC SQLite WAL & SQL"]
    CLI --> PMU["occam-pmu / occam-gpu<br/>Hardware PMU & Telemetry"]
    CLI --> VK["occam-fault / occam-vk-*<br/>Fault-Guard, Aftermath & Frame-Dump"]
    CLI --> SPV["occam-spv<br/>SPIR-V Census & SASS"]
    CLI --> SYS["occam-bin / decomp / dump / profile / mem<br/>PE/PDB/RE index, Decompiler, Crashes, CPU & VidMm"]
    CLI --> D3D["occam-d3d-*<br/>D3D11/12 Capture, Trace & Replay"]

    TL --> HW0["CUPTI QPC · ETW Flows · WAL Flush"]
    PMU --> HW1["NvPerf (zero-CUDA) · CUPTI · NVML · DXGI · Win32"]
    VK --> HW2["Vulkan 1.3+ · NV Checkpoints · EXT_device_fault · Aftermath"]
    SPV --> HW3["VK_KHR_pipeline_executable_properties · EXT_memory_budget"]
    SYS --> HW4["VirtualQueryEx · D3DKMT · DxgKrnl ETW · StackWalkEx"]
    D3D --> HW5["d3d11 / d3d12 / dxgi / nvapi64 Shims · iridia WGSL · Replay"]
```

---

## Quickstart

### Build release bundle (Windows)

```powershell
./tools/build.ps1
# Outputs target\occam\:
#   occam.exe, occam_vk_layer.dll, VkLayer_occam.json,
#   occam_d3d_hook.dll, and d3d-shims\{d3d11,d3d12,dxgi,nvapi64,occam_d3d_hook}.dll
```

### Unified Timeline (`record` / `schema` / `sql`)

```powershell
occam record --delay-ms 3000 --duration-ms 5000 --out trace.sqlite -- myapp.exe
occam schema trace.sqlite
occam sql trace.sqlite "SELECT track, count(*) FROM slices GROUP BY track"
```

### Hardware GPU PMU & OS Telemetry (`pmu` / `gpu`)

```powershell
occam pmu counters --verify-presets
occam pmu --metrics aperture --delay-ms 2000 --duration-ms 2000 -- myapp.exe
occam pmu --backend nvperf --metrics stalls_norm --pid 12345
occam pmu bench --synthetic gddr7 --metrics memory
occam gpu watch --duration-ms 3000 --pid 12345
```

### Vulkan Fault-Guard, Aftermath & Single-Frame Visual Debugger

```powershell
occam fault-watch --out .\fault-out -- myapp.exe         # auto-captures & decodes Aftermath if DLL found
occam fault .\fault-out                                  # fault_report.json, oom_report.json, or .nv-gpudmp
occam fault decode crash.nv-gpudmp --spirv-dir .\spv
occam vk frame-dump --frame 1800 --pixel 960,540 --dump-pngs --auto-exit -- myapp.exe
occam vk frame-summary .\occam_frame_dump --only-nan
```

### Shaders, Binaries, Crashes, CPU, Memory, D3D & Nsight

```powershell
occam spv census .\shaders\                              # opcode census & spill risk
occam spv stats .\shader.spv --sass                      # regs/LMEM/SMEM/SASS + compile ms
occam spv vram-scan .\shaders\                           # per-shader VRAM & host-heap delta
cuobjdump -sass k.cubin | occam spv sass-audit -         # SM120 SASS: spills, scoreboards, MUFU, R2UR, ...
occam bin sym app.exe 0x14002a310 --pdb app.pdb          # PDB + file:line + rustc-demangle
occam bin disasm app.exe MyHotFunc                       # index-annotated x64 disasm
occam bin disasm game.exe --around 0x615109,0xbda689 --insns 12  # aligned context around sites
occam bin trace game.exe 0xbda689 --depth 3              # every source of a value, across calls
occam bin trace game.exe 0x6842f80 --global 4 --forward  # where a setting ends up
occam bin icall game.exe 0x615109                        # vtable slot, installers, certainty
occam bin vcalls game.exe 0x258                          # call sites and targets of a vtable slot
occam bin vcalls game.exe 0x1b8 --vtable 0x61ceed0       # only calls whose receiver can have that vtable (or a derived one)
occam bin vcalls game.exe --func 0x2a1c40 --untyped      # calls that can reach that method; untraced receivers listed last
occam bin deps game.exe 0x28fde40                        # transitive TLS/import/indirect/global use
occam bin deps game.exe --targets-file cbs.txt --only strings  # per-root summary, strings in each closure
occam bin impact game.exe 0x21b8f30 --reach 6            # globals a cut leaves unset that others wait on or dereference
occam bin flow game.exe 0x928e5e0                        # a global's value through getters, globals and job callbacks
occam bin call-args game.exe 0x1ef8b50 --callee 0x1c86590 # each call's args in order: a registration/builder table
occam bin call-args game.exe 0x1ef8b50 --depth 1         # ... with its own args followed into its callers
occam bin hash game.exe --names names.txt --fold lower   # joaat/fnv/murmur3/crc32 of names: code immediates, data, table rows
occam bin split-imports game.exe 0x574d1a0 --by d3d12_xs # which callees bring in an import, and the one call cutting it
occam bin analyze game.exe                               # whole-binary pass once: subsystems, locks, callbacks, couplings
occam bin seams game.exe --by d3d12_xs --sink 0xad0ad0  # whole-binary cut points towards imports and internal sinks
occam bin reachable game.exe --from 0x81b270 --to 0x5a75e50,0x1adcc20  # direct call, vtable, global or callback?
occam bin field-scan game.exe --disp 0xc:2 --disp 0x18:8  # functions reading both fields through one base
occam bin field-scan game.exe --disp 0x194 --writes      # every store to [reg+0x194] in the binary
occam bin vcall-sources game.exe --tls 0x12a8 --slot 0x48  # vtable calls on objects from a TLS slot
occam bin xrefs game.exe "failed to load"                # who references a string / symbol / address
occam bin struct-access game.exe Player::Tick --depth 2  # struct layout from [rcx+off] accesses
occam bin struct-layout game.exe --rtti Player --json    # one layout merged across every method/reader
occam bin decompile game.exe Player::Tick --depth 1 --max-tokens 4000  # Ghidra decompile.exe, no JVM
occam bin ir game.exe Player::Tick --json                # typed bit-vector + IEEE-754 SSA/CFG for SMT tools
occam bin ir game.exe Player::Tick --inline-depth 2 --slice-ret --json  # callees inlined, sliced to the return
occam dump stacks 12345 --lines                          # live ~*k stacks, zero debugger attach
occam dump stacks 12345 --extra-pe game.exe@0x140000000  # ... unwinding a manually mapped image too
occam profile --pid 12345 --duration 5 --folded out.folded
occam mem inspect --at-s 30,90 -- myapp.exe              # timed Win32 + D3DKMT VRAM snapshots
occam mem flight -- myapp.exe                            # 10 s zero-disk ETW ring, dumps on TDR/fault
occam d3d diff baseline candidate --out diff.png         # D3D11/12 pixel diff (+ --wgsl / trace)
occam nsys trace.sqlite --json                           # Nsight Systems SQLite summary
```

---

## Command Reference

| Command | Crate(s) | Admin? | `--json` | Purpose |
|---|---|:---:|:---:|---|
| `occam record`<br>`occam schema`<br>`occam sql` | [`occam-timeline`](crates/occam-timeline/README.md), [`occam`](crates/occam/README.md) | Optional<br>(ETW/PMU degrade cleanly) | Yes | Raw-QPC SQLite WAL timeline fusing PMU, NVML, Win32 OS, ETW, CPU stacks & dormant-armed Vulkan layer (`vk_submit`→ETW flows), plus bounded SQL & schema inspection. |
| `occam pmu` | [`occam-pmu`](crates/occam-pmu/README.md) | NVML: No<br>PMU: Counter perm | Yes | Native GPU PMU (`nvperf` zero-CUDA default → `cupti` → `nvml`), presets (`overview`, `gb20x`, `memory`, `pcie`, `aperture`, `lmem`, `stalls`, `stalls_norm`, `rt`, `frontend`, `all`), L2 aperture split, idle gaps, OS `#PF`/CPU, `counters`, `bench`. |
| `occam gpu` | [`occam-gpu`](crates/occam-gpu/README.md), [`occam-pmu`](crates/occam-pmu/README.md) | No | Yes | NVML + DXGI snapshot or continuous `watch` (clocks, power, PCIe RX/TX, VRAM/BAR1/DDR5, idle gaps, per-PID VRAM + OS `#PF`/CPU). |
| `occam fault-watch`<br>`occam fault` | [`occam-fault`](crates/occam-fault/README.md), [`occam-vk-layer`](crates/occam-vk-layer/README.md) | No | Yes | Bounded Vulkan fault-guard (`VK_NV_device_diagnostic_checkpoints`, `VK_EXT_device_fault`, live BDA/sparse ring, OOM reports, native Aftermath capture & `.nv-gpudmp` `decode`). |
| `occam vk` | [`occam-vk-*`](crates/occam-vk-store/README.md) | No | SQL/JSON | Vulkan SQLite/BLAKE3 capture/inspect/address/replay/verify, plus zero-bloat single-frame `frame-dump` (per-pass stats, NaN/Inf, pixel history, PNGs) and `frame-summary`. |
| `occam spv` | [`occam-spv`](crates/occam-spv/README.md) | No | Yes | SPIR-V static `census`, live GPU `stats` (registers/LMEM/stack/SMEM/SASS + compile ms), `vram-scan`, and the SM120 `sass-audit` (29 SASS patterns). |
| `occam bin` | [`occam-bin`](crates/occam-bin/README.md), [`occam-decomp`](crates/occam-decomp/README.md) | No | Yes | Agent-native reverse engineering over a persistent SHA-256-keyed SQLite index (functions/thunks, xrefs, strings, constants, imports/exports, PDB, MSVC RTTI/vtables; memory dumps and rebased images): `index`, `xrefs`, `strings`, `rtti`, `const`, `graph`, `path`, `struct-access`, `struct-layout` (one field map merged across a global's readers, an RTTI class's methods or a function), `data`, `disasm` (typed constants, switch cases), `trace` (a value's sources or destinations across calls, with conditions), `icall`/`vcalls` (indirect-call evidence from RTTI and stripped vtables), `deps`, `impact` (what cutting functions leaves unset, and the indirect edges it cannot see past), `flow` (a global's value through getters, globals and job callbacks), `call-args` (each call's Win64 arguments in program order: registration and builder tables), `split-imports` (callees pure or tainted by given imports, with the one call to cut), `analyze`/`clusters`/`couplings`/`seams` (a stored whole-binary pass: labeled subsystems, lock and atomic objects, callback registrations, cross-subsystem couplings, and cut points towards given imports), `reachable` (direct, vtable, global or callback), `field-scan` (displacement and field-pattern search), `vcall-sources` (vtable calls on objects from a return, global or TLS slot), `sql`, a persistent `annotate`/`rename`/`struct` overlay, `decompile` through Ghidra's native `decompile.exe` (no JVM/project), and `ir` (a function as typed bit-vector and IEEE-754 float SSA over its CFG, with bounded callee inlining and backward slicing). Plus PDB `sym`, `pe` and AOB `scan`. Versioned JSON schemas: [docs/json-schemas.md](docs/json-schemas.md). |
| `occam dump`<br>`occam crash` | [`occam-dump`](crates/occam-dump/README.md) | No | Yes | `.dmp` `inspect`, out-of-process `snapshot` (`0x21004`), live `stacks`, and second-chance exception `catch`. |
| `occam profile` | [`occam-profile`](crates/occam-profile/README.md) | No | Yes | Non-admin Windows CPU sampling (`QueryThreadCycleTime` + `StackWalkEx` + PDB), folded stacks, `--module`, `--raw-rva`. |
| `occam mem` | [`occam-mem`](crates/occam-mem/README.md) | `map`/`peek`/`inspect`: No<br>ETW `trace`/`flight`: Yes | Yes | Zero-suspend `map`/`peek`/`inspect` (`--at-s`, `--follow-child`), D3DKMT + DxgKrnl ETW `trace`/`etl`/`diff`/`timeline`/`flight`/`etw-caps`. |
| `occam d3d` | [`occam-d3d-*`](crates/occam-d3d-cli/README.md) | No | Yes | D3D11/12 capture inspector, exporter, pixel diff, shader reflection & `--wgsl` lifting (`iridia`), `trace` dataflow, PSS dump, HW/WARP replay. |
| `occam nsys` | [`occam-nsys`](crates/occam-nsys/README.md) | No | Yes | `nsys export --type sqlite` summary: GPU/DRAM/PCIe %, VRAM histogram, top kernels/dispatches/Vulkan/NVTX. |

---

## Backend & Privilege Notes

- **GPU PMU (`occam pmu`)**: `--backend auto` tries **NvPerf** (`nvperf_target.dll` + `nvperf_grfx_host.dll`, zero CUDA context) → **CUPTI** (`cupti64_*.dll`) → **NVML**. DLLs are auto-discovered from `OCCAM_NVPERF_DIR`, `OCCAM_CUPTI_DIR`, `CUDA_PATH`, Nsight installs, `%ProgramFiles%`, and `PATH`. Hardware counters need elevation or `RmProfilingAdminOnly=0`; otherwise `auto` falls back cleanly to zero-admin NVML + DXGI + OS telemetry.
- **Aftermath (`occam fault-watch` / `occam fault decode`)**: Dynamically loads `GFSDK_Aftermath_Lib.x64.dll` (SDK 2026.3 / API v2.27; zero overhead when off, `--no-aftermath` disables). Also auto-strips `VkDeviceFault` vendor binary blobs to decode embedded `.nv-gpudmp` dumps.
- **Vulkan fault-guard**: Per-draw breadcrumbs use `VK_NV_device_diagnostic_checkpoints` (NVIDIA). Non-NVIDIA GPUs still get `VK_EXT_device_fault`, live BDA/sparse VA reverse-lookup, OOM reports, and the 262k-op host ring. Set `OCCAM_FAULT_CHECKPOINTS=submits` on ultra-high-draw workloads.
- **Child process following**: `pmu`, `record`, `gpu watch`, and `mem` follow the GPU-active/heaviest descendant by default for `-- <cmd>` (`--follow-child` / `--no-follow-child`, `--pid-of-child`, `--exe-name`).

---

## Environment Variables

| Area | Variables |
|---|---|
| **GPU PMU** | `OCCAM_NVPERF_DIR`, `OCCAM_CUPTI_DIR` |
| **Timeline** | `OCCAM_TIMELINE_CTL`, `OCCAM_TIMELINE_EVENTS`, `OCCAM_TIMELINE_START_QPC` |
| **Vulkan Fault-Guard & Aftermath** | `OCCAM_LAYER_DIR`, `OCCAM_FAULT_GUARD`, `OCCAM_FAULT_OUT`, `OCCAM_FAULT_SQLITE`, `OCCAM_FAULT_SPIRV_MEM_MB`, `OCCAM_FAULT_SPIRV_CACHE_DIR`, `OCCAM_FAULT_CHECKPOINTS`, `OCCAM_FAULT_AFTERMATH`, `OCCAM_FAULT_AFTERMATH_DLL`, `OCCAM_FAULT_AFTERMATH_TIMEOUT_MS`, `OCCAM_FAULT_AFTERMATH_AUTO_CHECKPOINTS` |
| **Vulkan Frame-Dump & Capture** | `OCCAM_FRAME_DUMP*`, `OCCAM_DB`, `OCCAM_CAPTURE_ID`, `OCCAM_COMPUTE_MANIFEST`, `OCCAM_DESCRIPTOR_MANIFEST`, `OCCAM_GRAPHICS`, `OCCAM_PRESENT_START`, `OCCAM_PRESENT_COUNT`, `OCCAM_VALIDATE` |
| **Direct3D Hook & CLI** | `OCCAM_DIR` (default `%LOCALAPPDATA%\occam`), `OCCAM_BLOBS`, `OCCAM_INDEX`, `OCCAM_DXCOMPILER`, `OCCAM_DX`, `OCCAM_IRIDIA` |

---

## Building & Development

```powershell
cargo test --workspace    # run full test suite
./tools/build.ps1         # build release bundle (CLI + Vulkan layer + D3D hook & shims)
cargo xtask gen           # regenerate D3D COM vtables after updating `windows`
```

---

## Workspace Crates

| Category | Crates |
|---|---|
| **CLI & Timeline** | [`occam`](crates/occam/README.md), [`occam-timeline`](crates/occam-timeline/README.md) |
| **GPU PMU & Telemetry** | [`occam-pmu`](crates/occam-pmu/README.md), [`occam-gpu`](crates/occam-gpu/README.md), [`occam-nsys`](crates/occam-nsys/README.md) |
| **Vulkan Fault & Shaders** | [`occam-fault`](crates/occam-fault/README.md), [`occam-spv`](crates/occam-spv/README.md), [`occam-vk-layer`](crates/occam-vk-layer/README.md) |
| **Vulkan Capture & Replay** | [`occam-vk-store`](crates/occam-vk-store/README.md), [`occam-vk-probe`](crates/occam-vk-probe/README.md), [`occam-vk-replay`](crates/occam-vk-replay/README.md), [`occam-vk-descriptors`](crates/occam-vk-descriptors/README.md), [`occam-vk-graphics`](crates/occam-vk-graphics/README.md), [`occam-vk-present`](crates/occam-vk-present/README.md), [`occam-vk-frame`](crates/occam-vk-frame/README.md) |
| **Windows Systems & Crashes** | [`occam-bin`](crates/occam-bin/README.md), [`occam-decomp`](crates/occam-decomp/README.md), [`occam-dump`](crates/occam-dump/README.md), [`occam-profile`](crates/occam-profile/README.md), [`occam-mem`](crates/occam-mem/README.md) |
| **Direct3D 11/12** | [`occam-d3d-cli`](crates/occam-d3d-cli/README.md), [`occam-d3d-capture`](crates/occam-d3d-capture/README.md), [`occam-d3d-hook`](crates/occam-d3d-hook/README.md), [`occam-d3d11`](crates/occam-d3d11/README.md) |
| **Internal Shims & Codegen** (`publish = false`) | [`d3d11`](crates/occam-d3d-shims/d3d11/README.md), [`d3d12`](crates/occam-d3d-shims/d3d12/README.md), [`dxgi`](crates/occam-d3d-shims/dxgi/README.md), [`nvapi64`](crates/occam-d3d-shims/nvapi64/README.md), [`xtask`](xtask/README.md) |

## License

MIT — see [LICENSE](LICENSE).
