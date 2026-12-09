# occam-vk-descriptors

Vulkan descriptor-buffer capture snapshots and offline replay verification.

Records descriptor-buffer consumer layouts, bindings, and resource contents into `occam-vk-store` while treating opaque descriptor bits strictly as evidence rather than live replay pointers.

## Modules

- `manifest` — Descriptor contract manifest parsing and validation (`OCCAM_DESCRIPTOR_MANIFEST`).
- `Buffer`, `Image` — Captured descriptor-bound resource snapshots for deterministic offline replay.

## Tests

```powershell
cargo test -p occam-vk-descriptors
```

Part of the [occam](../../README.md) workspace. MIT licensed.
