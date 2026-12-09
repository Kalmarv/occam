//! `occam` — unified GPU, shader, and memory debugging toolkit.
//!
//! Combines:
//! - [`fault`] (`occam-fault`): zero-bloat Vulkan GPU fault-guard engine (`VK_NV_device_diagnostic_checkpoints` + `VK_EXT_device_fault` + BDA/sparse VA reverse-lookup)
//! - [`spv`] (`occam-spv`): SPIR-V static opcode census, `VK_KHR_pipeline_executable_properties` (Register/Stack/LMEM/SMEM/SASS + compile ms), and `VK_EXT_memory_budget` VRAM-jump scanner
//! - [`mem`] (`occam-mem`): out-of-process, zero-suspend Windows virtual memory, D3DKMT, and `DxgKrnl` ETW diagnostics
//! - [`vk_store`] (`occam-vk-store`): native Vulkan SQLite/BLAKE3 capture store
//! - [`d3d_capture`] (`occam-d3d-capture`): Direct3D 11/12 capture format, LZ4 blob store, and reflection

pub use occam_d3d_capture as d3d_capture;
pub use occam_fault as fault;
pub use occam_mem as mem;
pub use occam_spv as spv;
pub use occam_vk_store as vk_store;
