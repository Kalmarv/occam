# Real xcl-vk aperture dispatch capture

`capture.ps1` copies the committed xcl-vk revision
`016ce285e440540adc9b34b9190cc3853e28d50a` into a new isolated checkout, applies
`capture.patch`, builds with its own target directory, then runs the existing
`tests::aperture_256gib_tiers_and_gpu_rw` through `gpu-queue.py --kind other`.
It never modifies the source checkout or copies its uncommitted changes.

```powershell
./integrations/xcl-vk/capture.ps1
```

Override `-XclSource`, `-OccamRoot`, `-WorkRoot`, and `-GpuQueue` if needed.
`WorkRoot` must not exist. The script prints the database path and retains the
patched checkout, isolated build, and test log there. Capture writes native Rust
`occam-vk-store` records; no Python capture program or generated expected bytes is
involved. The Python invocation is only the machine's mandatory GPU queue.

The patch is test instrumentation, not a new runtime setting. `OCCAM_DB` enables
capture only at this test's five existing `copy_xor` boundaries. The helper's
actual SPIR-V, 24-byte push block and group counts are passed through
`occam_vk_probe::capture` into the original `run_compute_bda` call unchanged.
The copy kernel declares exactly `count * 4` source-read and destination-write
bytes, with 64-bit push relocations at offsets 0 and 8. Other tests use the
unchanged dispatch path.

The probe requires the reviewed shader-hash-bound `copy-xor.json` contract and
atomically stores it with each dispatch. It rejects a different shader, entry,
push shape, group count, access role/range or relocation slot. Its submission
numbers are **probe ordinals**, explicitly labeled in `capture_environment`;
use the native-layer route for actual Vulkan command/submission identities.
The environment event also records actual device/driver names and UUIDs.

Before and after each actual dispatch, Vulkan copies both declared aperture
ranges into HostWB staging on the same compute queue, with transfer/host
barriers, completion waits and mapped-memory invalidation. The destination's
before bytes are actual uninitialized/prior contents, never computed output.
The original test's source initialization and output assertions remain intact;
the capture code does not use those assertions to construct snapshots.

`BlackwellMemory::occam_metadata` reads the locked live page table. Original
allocation size and memory type are retained at allocation registration; the
capture records those plus property flags, actual memory identities, aperture
BDA/size, and every tile's resource offset, size and physical memory offset.
Pending sparse binds fail capture. The target test performs no concurrent
allocation or queue work, so metadata and resources remain stable across the
synchronous capture boundary.

Validation performed on the desktop RTX 5070 Ti:

- Native `cargo check -p occam-vk-probe` and isolated runtime test build passed.
- Exact original GPU test: 1 passed, 62 filtered out; five actual dispatches.
- Every record: 256 GiB sparse buffer, four allocations, six binds, two complete
  accesses, two relocations. Dispatches 1–3 capture 2 MiB per range and issue
  `[2048,1,1]`; 4–5 capture 64 KiB per range and issue `[64,1,1]`.
- SQLite integrity and snapshot lengths passed; every source before/after blob
  is identical. GPU replay is owned by `occam-vk-replay` and is a separate check.

Final reference evidence: `.local/aperture-reference-final.sqlite`, `.local/reference-final.log`.
Database SHA-256:
`971b9c3338f73ca5a7b946d99e2f564b086b0e239cc00b9b3cd0dcf421a639b3`.

Not covered: arbitrary BDA discovery, descriptors, graphics, multithreaded
capture, asynchronous queue dependency reconstruction, or allocation changes
during an operation. This explicit synchronous capture is intentionally scoped
to the real aperture test. The original runtime's foreign-memory-type sparse
bind behavior is preserved; this patch does not make that behavior spec-strict.
