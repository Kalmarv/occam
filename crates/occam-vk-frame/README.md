# occam-vk-frame

Persistent native Vulkan mixed-frame replay planner, executor, image exporter, and single-frame visual debugger (`dump` module: native Vulkan pixel format decoders, NaN/Inf/min/max/mean stats, proportional `--pixel` history, Reinhard-tonemapped PNG writer, and `frame-summary` formatter).

Combines compute, graphics, descriptor-buffer, and presentation-blit operations across shared resources on a fresh Vulkan 1.3+ device. Expected output pixels are only read after GPU execution for verification.

## Entry Point

```rust
occam_vk_frame::verify(Path::new("capture.sqlite"), event_id)?;
```

## Tests

```powershell
cargo test -p occam-vk-frame
```

Part of the [occam](../../README.md) workspace. MIT licensed.
