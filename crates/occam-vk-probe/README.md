# occam-vk-probe

Opt-in native Vulkan compute dispatch capture probe.

Callers explicitly supply live allocation/bind metadata, complete reachable address ranges, and a GPU transfer readback callback (never expected output bytes). Writes verified dispatch contracts into an `occam-vk-store` SQLite database for offline replay by `occam-vk-replay`.

## Entry Point

```rust
occam_vk_probe::capture(/* store, dispatch metadata, readback callback */)?;
```

This is an explicit contract-driven capture boundary, not automatic discovery of arbitrary shader BDA accesses.

Part of the [occam](../../README.md) workspace. MIT licensed.
