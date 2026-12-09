# occam-vk-layer

Native Vulkan capture and zero-bloat GPU fault-guard layer (`occam_vk_layer.dll` / `VK_LAYER_OCCAM_capture`).

## Usage

Build and bundle `occam_vk_layer.dll` + `VkLayer_occam.json`:

```powershell
./tools/build.ps1
```

Or run directly via `occam fault-watch` (auto-discovers `VkLayer_occam.json` beside `occam.exe` or in sibling `target\occam`):

```powershell
occam fault-watch --out .\fault-out -- myapp.exe
```

## Environment Variables

- **Fault-guard**: `OCCAM_FAULT_GUARD=1`, `OCCAM_FAULT_OUT=<dir>`, `OCCAM_FAULT_SQLITE=1`, `OCCAM_FAULT_SPIRV_MEM_MB=<mb>` (default 16), `OCCAM_FAULT_CHECKPOINTS=all|submits`
- **Capture**: `OCCAM_DB=<capture.sqlite>`, `OCCAM_CAPTURE_ID=<id>`, `OCCAM_COMPUTE_MANIFEST=<path>`, `OCCAM_DESCRIPTOR_MANIFEST=<path>`, `OCCAM_GRAPHICS=1`, `OCCAM_PRESENT_START=<n>`, `OCCAM_PRESENT_COUNT=<n>`

Part of the [occam](../../README.md) workspace. MIT licensed.
