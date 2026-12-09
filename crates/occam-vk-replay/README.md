# occam-vk-replay

Offline native Vulkan compute dispatch replay and GPU readback verification.

## Entry Points

- `occam_vk_replay::replay(path, dispatch_id)` — Opens a read-only `occam-vk-store` SQLite capture, validates BLAKE3 blob hashes and the reviewed shader contract, reconstructs sparse/device buffers and patched push-constant BDA relocations on a fresh Vulkan 1.3 device, and returns `Vec<ReplayOutput>`.
- `occam_vk_replay::verify(path, dispatch_id)` — Replays and compares fresh GPU readback byte-for-byte against captured output checkpoints.
- `occam_vk_replay::compare(&dispatch, &outputs)` — Compares exported bytes offline without running Vulkan.

## Scope & Contract

Supports the reviewed `occam.copy_xor_u32.v1` contract (`crates/occam-vk-layer/copy-xor.json`). Fails closed on capture gaps, missing/overlapping relocations, sparse holes, unknown shaders, or unrecorded address ranges.

## Usage

```powershell
cargo test -p occam-vk-replay
cargo run -p occam-vk-replay --example verify -- capture.sqlite 1 2 3
```

Part of the [occam](../../README.md) workspace. MIT licensed.
