# occam-fault

Memory-bounded Vulkan flight-recorder and GPU fault triage engine (native Aftermath replacement).

## What It Captures

- Hardware breadcrumbs via `VK_NV_device_diagnostic_checkpoints` (NVIDIA) + vendor-neutral `VK_EXT_device_fault` addresses and descriptions.
- Live BDA / buffer / image / sparse-binding VA reverse-lookup plus a 4,096-entry recent unbind/destroy ring and 256-entry `vkQueueBindSparse` ring (bind/unbind counts, wait/signal timeline semaphores, sample VA/offset/size entries).
- Live per-`memoryTypeIndex` / per-heap `VkDeviceMemory` counters & size histogram with instant `oom_report.json` capture on `VK_ERROR_OUT_OF_DEVICE_MEMORY` / `VK_ERROR_OUT_OF_HOST_MEMORY` (`GetLastError()`, `RtlGetLastNtStatus()`, `VK_EXT_memory_budget` usage/budget, live histogram, and host caller stack).
- Fixed 262,144-entry host command ring and bounded deduplicated SPIR-V cache (16 MiB default via `OCCAM_FAULT_SPIRV_MEM_MB`).
- Atomic `fault_report.json` / `oom_report.json` + active faulting shader `.spv` dumps.

## Usage

```powershell
occam fault-watch --out .\fault-out -- myapp.exe
occam fault .\fault-out [--json]
```

Set `OCCAM_FAULT_CHECKPOINTS=submits` on ultra-high-draw-count workloads to skip per-draw NV checkpoints while keeping op tracking and VA reverse-lookup.

Part of the [occam](../../README.md) workspace. MIT licensed.
