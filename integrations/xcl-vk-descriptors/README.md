# xcl-vk descriptor writer + consumer capture

This documents the original test-hook integration. For the implemented normal
loader-layer path on an unmodified xcl binary, use
[`../xcl-vk-layer/DESCRIPTORS.md`](../xcl-vk-layer/DESCRIPTORS.md).

Base: `016ce285e440540adc9b34b9190cc3853e28d50a`. Apply `apply.ps1 -Checkout <isolated-xcl-checkout>`.
The patch adds test-only Signum dependencies and transfer-source usage needed for real GPU readback.
It does not change the existing checkout or require an external capture application.

Build with a dedicated `CARGO_TARGET_DIR`, then set `SIGNUM_DB` to a new filename and run exactly
`tests::descriptor_buffer_gpu_written_4b_image_16b_bda_sampling` through `gpu-queue.py`.
No capture is written when `SIGNUM_DB` is unset. An existing database is never overwritten.

The test executes its original descriptor writer and consumer in one submission. Between them,
transfer copies preserve the consumed resource/sampler descriptor bytes, the writer input buffer,
the actual image's tightly packed mip0/layer0 texels, and storage-buffer initial contents.
After the consumer another transfer captures its entire 256-byte storage buffer.
All reads follow queue completion and mapped-memory invalidation. These are GPU snapshots,
not the host texture generator or expected test output.

The writer metadata is collected where the runtime actually records its shader, push constants
and dispatch dimensions. Its `GpuDescriptorWrite` ABI registers two descriptor-data fields and
their destination-offset fields. This is explicit runtime provenance, not an inferred driver
descriptor layout. The image/sampler tokens are opaque. Descriptor provenance is accepted only
when the consumed bytes equal `vkGetDescriptorEXT` output for the registered live resource.

Replay uses only native Vulkan and the private Signum store:

```text
cargo build -p signum-descriptors --examples
# Run each executable below through gpu-queue.py:
target/debug/examples/verify.exe capture.sqlite 1
target/debug/examples/audit.exe capture.sqlite 1
```

The CLI entrypoint is `signum_descriptors::verify(path: &Path, id: i64) -> anyhow::Result<()>`.
`id` is an **event id** with kind `descriptor-consumer-v1`, not a store dispatch id.
`load(&Store,id)` returns the typed inspection record.
`descriptor_consumers` exposes each consumed slot; `descriptor_resources` joins it to source
allocation, subresource, content/checkpoint blobs, and GPU-write provenance.

Replay creates a new device, images, views, sampler, storage buffer, layouts and pipelines.
It queries fresh layout offsets and calls `vkGetDescriptorEXT` for each descriptor. GPU-written
slots begin poisoned. The captured writer input bytes receive the registered new descriptor
bytes and layout offsets; its two BDA push slots receive fresh addresses. Replay dispatches
the captured writer SPIR-V, adds a descriptor-read barrier, then dispatches the captured consumer
SPIR-V and compares every captured checkpoint byte. Raw capture-device descriptor tokens and
addresses never initialize replay descriptors.

Verified locally on RTX 5070 Ti, 2026-12-03:

* Actual runtime workload: 1 passed, 0 failed, 62 filtered.
* Writer + consumer replay: all 256 checkpoint bytes match (128 output + 128 untouched bytes).
* SQL joins return all three consumed descriptors and their resource identities.
* Unknown oracle provenance and overflowing writer relocation rejected before GPU work.
* Changing checkpoint byte 0 causes `GPU checkpoint mismatch ... expected 0b got 0a`.

Artifacts in the working checkout: `.local/descriptors-final.sqlite` (event 1),
`.local/capture-final.log`, `.local/replay-final.log`, `.local/audit-final.log`.
The audit creates a separate `.negative.sqlite`; it never changes the source capture.

Not covered by this test-hook path: automatic layer-to-snapshot injection, arbitrary graphics descriptor use, descriptor
arrays, push constants in the consumer, combined image samplers, compressed/depth images,
multiple mips/layers, arbitrary sampler flags, cross-device changes to the writer descriptor-size
ABI, or arbitrary producer shaders without explicit relocation metadata. This is a native replay
of the real instrumented runtime workload, not a claim of generic journal/frame completeness.
