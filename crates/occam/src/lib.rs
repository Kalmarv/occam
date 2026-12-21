//! `occam` — unified GPU, shader, binary, crash, CPU profiler, and memory debugging toolkit.
//!
//! Combines:
//! - [`fault`] (`occam-fault`): zero-bloat Vulkan GPU fault-guard engine (`VK_NV_device_diagnostic_checkpoints` + `VK_EXT_device_fault` + BDA/sparse VA reverse-lookup)
//! - [`spv`] (`occam-spv`): SPIR-V static opcode census, `VK_KHR_pipeline_executable_properties` (Register/Stack/LMEM/SMEM/SASS + compile ms), `VK_EXT_memory_budget` VRAM-jump scanner, and SM120 SASS pattern audit
//! - [`bin`] (`occam-bin`): pure-Rust PE/PDB symbolization, `.pdata`-bounded x64 disassembly with string/import annotations, PE inspection, and AOB pattern scanning
//! - [`dump`] (`occam-dump`): minidump `.dmp` inspection, out-of-process hung-PID diagnostic minidump/live-stack snapshots, and second-chance exception catcher
//! - [`profile`] (`occam-profile`): non-admin Windows CPU sampling profiler with folded stacks, self/inclusive top-N, `--module` charging, and `--raw-rva` mode
//! - [`mem`] (`occam-mem`): out-of-process, zero-suspend Windows virtual memory (`map`/`peek`/working-set), D3DKMT, and `DxgKrnl` ETW diagnostics
//! - [`nsys`] (`occam-nsys`): Nsight Systems exported SQLite summary (GPU/DRAM/PCIe %, VRAM histogram, top dispatches/API calls)
//! - [`gpu`] (`occam-gpu`): read-only NVML + DXGI GPU telemetry (device/driver, VRAM used/budget/total, clocks, util, per-PID GPU memory)
//! - [`vk_store`] (`occam-vk-store`): native Vulkan SQLite/BLAKE3 capture store
//! - [`d3d_capture`] (`occam-d3d-capture`): Direct3D 11/12 capture format, LZ4 blob store, and reflection

pub use occam_bin as bin;
pub use occam_d3d_capture as d3d_capture;
pub use occam_d3d_cli as d3d_cli;
pub use occam_dump as dump;
pub use occam_fault as fault;
pub use occam_gpu as gpu;
pub use occam_mem as mem;
pub use occam_nsys as nsys;
pub use occam_profile as profile;
pub use occam_spv as spv;
pub use occam_vk_store as vk_store;
