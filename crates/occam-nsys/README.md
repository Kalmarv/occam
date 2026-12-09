# occam-nsys

Pure-Rust `rusqlite` summary tool for Nsight Systems SQLite exports (`nsys export --type sqlite`).

## Usage

```powershell
occam nsys trace.sqlite
occam nsys trace.sqlite --top 25 --json
```

Extracts GPU/DRAM/PCIe utilization percentiles, VRAM allocation histograms, and top CUDA/Vulkan kernels, dispatches, API calls, and NVTX ranges without launching the Nsight GUI.

Part of the [occam](../../README.md) workspace. MIT licensed.
