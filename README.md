# occam

A unified, zero-bloat GPU, shader, and memory debugging toolkit for Windows (Vulkan 1.4, Direct3D 11/12, SPIR-V, and VidMm/ETW).

`occam` consolidates:
- **Zero-bloat Vulkan GPU Fault Guard (`occam fault-watch` / `occam fault`)**: native Aftermath replacement using `VK_NV_device_diagnostic_checkpoints` + `VK_EXT_device_fault` + live BDA/sparse-unbind VA reverse-lookup + atomic `fault_report.json` with strictly bounded `< 40 MiB` host RAM overhead.
- **SPIR-V Profiler & VRAM-Jump Scanner (`occam spv`)**: pure-CPU SPIR-V opcode census (`census`), live `VK_KHR_pipeline_executable_properties` Register / Stack / LMEM / SMEM / SASS + NVIDIA compile-time profiler (`stats`), and `VK_EXT_memory_budget` per-shader VRAM/host-heap jump scanner (`vram-scan`).
- **Out-of-process Windows Memory & ETW Diagnostics (`occam mem`)**: zero-suspend Win32 + D3DKMT + `DxgKrnl` ETW reconciliation, QPC wait/paging timelines, and 10-second in-memory crash/stall flight recorder.
- **Native Vulkan Capture, Replay & Verification (`occam vk`)**: SQLite + BLAKE3 Vulkan layer recording, BDA/sparse address-at-sequence queries, compute/descriptor/graphics/present offline replay.
- **Direct3D 11/12 Capture Hook & Inspector (`occam d3d`, `occam-d3d-hook`)**: in-process D3D11/D3D12/DXGI capture DLLs, shims, LZ4 blob store, and capture database inspection.

## Quick Start

```powershell
./tools/build.ps1
$occam = './target/occam/occam.exe'

# 1. Zero-bloat Vulkan GPU fault guard (no app env vars required)
& $occam fault-watch --out ./fault-out -- C:/path/to/app.exe <args...>
& $occam fault ./fault-out

# 2. SPIR-V opcode census, NVIDIA Register/LMEM/SMEM/SASS stats, and VRAM-jump scan
& $occam spv census ./shaders/
& $occam spv stats ./shaders/foo.spv --sass
& $occam spv vram-scan ./shaders/ --top 20

# 3. Out-of-process Windows memory, D3DKMT & DxgKrnl ETW diagnostics
& $occam mem etw-caps
& $occam mem inspect --pid <pid>
& $occam mem timeline --pid <pid> --duration 5
& $occam mem flight --pid <pid>

# 4. Native Vulkan capture, inspection, and replay
& $occam vk capture run.sqlite -- C:/path/to/app.exe <args...>
& $occam vk inspect run.sqlite
& $occam vk verify run.sqlite --dispatch 1
```

## Workspace Crates

| Crate | Purpose |
|---|---|
| `occam` | Unified CLI (`occam.exe`) and top-level library facade |
| `occam-fault` | Zero-bloat GPU fault-guard engine, BDA/sparse VA reverse-lookup, `fault_report.json` |
| `occam-spv` | SPIR-V opcode census, `VK_KHR_pipeline_executable_properties` profiler, `VK_EXT_memory_budget` VRAM-jump scanner |
| `occam-mem` | Out-of-process Windows virtual memory, D3DKMT, and `DxgKrnl` ETW diagnostics |
| `occam-vk-layer` | Native Vulkan capture & fault-guard layer DLL (`occam_vk_layer.dll` + `VkLayer_occam.json`) |
| `occam-vk-store` | SQLite & BLAKE3 blob store for Vulkan captures |
| `occam-vk-replay` | Offline Vulkan compute dispatch replay & readback verification |
| `occam-vk-descriptors` | Vulkan descriptor-buffer capture & replay |
| `occam-vk-graphics` | Vulkan dynamic-rendering & shader-object graphics replay |
| `occam-vk-present` | Vulkan presentation interval capture & replay |
| `occam-vk-frame` | Vulkan mixed-frame replay & image export |
| `occam-vk-probe` | Opt-in native Vulkan compute dispatch probe |
| `occam-d3d-capture` | Direct3D 11/12 capture format, LZ4 blob store, DXGI layouts, and shader reflection |
| `occam-d3d11` | Direct3D 11 GPU readback utilities |
| `occam-d3d-hook` | In-process Direct3D 11/12/DXGI capture DLL (`occam_d3d_hook.dll`) |
| `occam-d3d-shims/*` | Export forwarder shims (`d3d11.dll`, `dxgi.dll`, `d3d12.dll`, `nvapi64.dll`) |

## License

MIT — see [LICENSE](LICENSE).
