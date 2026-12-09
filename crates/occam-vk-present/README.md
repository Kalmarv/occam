# occam-vk-present

Native offscreen replay and byte-exact verification of captured Vulkan swapchain presentation blits.

## Entry Points

- `occam_vk_present::verify(path, event_id)` — Verifies a captured complete **blit-only** presentation frame on a fresh offscreen Vulkan device (uploads only source bytes, executes the recorded blit, reads back the target, and compares byte-for-byte).
- `verify_blit` — Validates only the blit operation.
- `record_blit` — Lowers a recorded blit into an existing replay device/command buffer for mixed-frame replay (`occam-vk-frame`).

## Capture Environment

Enable `VK_LAYER_OCCAM_capture` with `OCCAM_DB=<capture.sqlite>` and set both `OCCAM_PRESENT_START` (1-based acquisition ordinal) and `OCCAM_PRESENT_COUNT` (positive finite count). Mixed graphics frames belong to `occam-vk-frame`.

## Usage

```powershell
cargo test -p occam-vk-present
cargo run -p occam-vk-present --example verify_capture -- capture.sqlite
```

Part of the [occam](../../README.md) workspace. MIT licensed.
