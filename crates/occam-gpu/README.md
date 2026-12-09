# occam-gpu

Read-only NVML + DXGI (`IDXGIFactory4` / `IDXGIAdapter3`) GPU telemetry snapshot crate. Zero admin, zero external SDK, no `nvidia-smi` subprocesses.

## Usage

```powershell
occam gpu
occam gpu --json
```

```rust
let report = occam_gpu::query_gpus()?;
println!("{}", occam_gpu::format_summary(&report));
```

Reports device/driver metadata, VRAM used/budget/total, shared system memory, clocks, SM/memory utilization, power/temperature, and per-PID GPU memory usage. For continuous time-series watching, use `occam gpu watch` (backed by `occam-pmu`).

Part of the [occam](../../README.md) workspace. MIT licensed.
