# occam-vk-graphics

Native Vulkan dynamic-rendering (`VK_KHR_dynamic_rendering`) and shader-object (`VK_EXT_shader_object`) graphics replay and GPU readback crate.

## Modules

- `replay` — `occam_vk_graphics::replay` reconstructs recorded graphics state on a fresh Vulkan 1.3+ device without the original process or external capture runtime.
- `readback` — Offscreen color/depth attachment readback for byte-exact verification.

## Tests

```powershell
cargo test -p occam-vk-graphics
```

Part of the [occam](../../README.md) workspace. MIT licensed.
