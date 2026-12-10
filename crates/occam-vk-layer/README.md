# occam-vk-layer

Native Vulkan capture and zero-bloat GPU fault-guard layer (`occam_vk_layer.dll` / `VK_LAYER_OCCAM_capture`).

## Usage

Build and bundle `occam_vk_layer.dll` + `VkLayer_occam.json`:

```powershell
./tools/build.ps1
```

Or run directly via `occam fault-watch` or `occam vk frame-dump` (auto-discovers `VkLayer_occam.json` beside `occam.exe` or in sibling `target\occam`):

```powershell
occam fault-watch --out .\fault-out -- myapp.exe
occam vk frame-dump --frame 1800 --pixel 1200,400 --dump-pngs --auto-exit --out .\frame1800 -- myapp.exe
occam vk frame-summary .\frame1800 --only-nan
```

## Environment Variables

- **Fault-guard**: `OCCAM_FAULT_GUARD=1`, `OCCAM_FAULT_OUT=<dir>`, `OCCAM_FAULT_SQLITE=1`, `OCCAM_FAULT_SPIRV_MEM_MB=<mb>` (default 16), `OCCAM_FAULT_CHECKPOINTS=all|submits`
- **Frame-dump**: `OCCAM_FRAME_DUMP=1`, `OCCAM_FRAME_DUMP_OUT=<dir>`, `OCCAM_FRAME_DUMP_FRAMES=1800|1201,1326|1500-1502`, `OCCAM_FRAME_DUMP_PIXELS=X,Y;...`, `OCCAM_FRAME_DUMP_PNGS=0|1`, `OCCAM_FRAME_DUMP_NAN_OVERLAY=1`, `OCCAM_FRAME_DUMP_MIN_EXTENT=256`, `OCCAM_FRAME_DUMP_MODE=passes|all-writes`, `OCCAM_FRAME_DUMP_MAX_CAPTURES=512`, `OCCAM_FRAME_DUMP_DEPTH=1`, `OCCAM_FRAME_DUMP_AUTO_EXIT=0|1`, `OCCAM_FRAME_DUMP_HIDE_UNIFIED_LAYOUTS=1`
- **Capture**: `OCCAM_DB=<capture.sqlite>`, `OCCAM_CAPTURE_ID=<id>`, `OCCAM_COMPUTE_MANIFEST=<path>`, `OCCAM_DESCRIPTOR_MANIFEST=<path>`, `OCCAM_GRAPHICS=1`, `OCCAM_PRESENT_START=<n>`, `OCCAM_PRESENT_COUNT=<n>`

Part of the [occam](../../README.md) workspace. MIT licensed.
