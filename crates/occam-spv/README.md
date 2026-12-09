# occam-spv

SPIR-V shader analysis and live GPU compilation profiler.

## Commands & Modules

- `census` (`occam spv census`) — Pure-CPU SPIR-V opcode census, capabilities, descriptor bindings, and register/LMEM/SMEM risk indicators.
- `gpu` (`occam spv stats`) — Compiles SPIR-V via `VK_KHR_pipeline_executable_properties` to report registers, stack, LMEM, SMEM, compile latency (ms), and optional SASS text (`--sass`, `--out-sass`).
- `gpu` (`occam spv vram-scan`) — Measures per-shader VRAM and host-heap deltas via `VK_EXT_memory_budget` (`--shader-object`, `--keep-live`).

## Quickstart

```powershell
occam spv census .\shaders\
occam spv stats .\shader.spv --sass --json
occam spv vram-scan .\shaders\ --top 25
```

Part of the [occam](../../README.md) workspace. MIT licensed.
