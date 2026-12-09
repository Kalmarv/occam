# occam-d3d11

Direct3D 11 readback, predication, multisample resolve, and tiled-resource utilities shared by `occam-d3d-hook` (live capture) and `occam-d3d-cli` (offline replay).

## Modules

- `readback` — Staging-buffer/texture GPU-to-CPU readback helpers.
- `predication` — Predicate state handling for replay accuracy.
- `samples` — Multisampled texture resolve and sample extraction.
- `tiles` — Tiled resource layout and tile mapping helpers.

Part of the [occam](../../README.md) workspace. MIT licensed.
