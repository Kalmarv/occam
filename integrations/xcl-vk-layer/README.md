# Unmodified xcl-vk through the native Vulkan layer

This route does not apply the sibling `xcl-vk/capture.patch`. Build xcl-vk revision
`016ce285e440540adc9b34b9190cc3853e28d50a` in an isolated checkout and target
directory, then pass the resulting runtime unit-test executable:

```powershell
./integrations/xcl-vk-layer/capture.ps1 -RuntimeTestBinary C:/path/to/xcl_vk_runtime-HASH.exe
```

The runner builds the native layer/CLI in a dedicated target, runs the existing
aperture test with an explicit loader manifest, checks five dispatches exist,
then verifies each on a fresh Vulkan device. Every GPU invocation uses the
machine's GPU queue. `WorkRoot` must be new; artifacts and logs stay there.
The application binary and original xcl checkout are never edited.

`copy-xor.json` is a reviewed declaration for one exact SPIR-V BLAKE3 hash. It
binds `main`, a 24-byte push block, local size `[256,1,1]`, the count at byte 16,
and complete source/destination ranges addressed through push slots 0 and 8.
Only an exact match is accepted. `SIGNUM_COMPUTE_MANIFEST` explicitly opts into
that contract; unknown shaders remain journaled but cannot acquire this proof.

The layer obtains shader/pipeline/push/groups from native calls. It injects
paired `vkCmdCopyBuffer` operations around the actual `vkCmdDispatch`, retaining
staging with both the recorded command and deferred completion callback. The
completion scheduler inserts a private fence after the real submit and publishes
only after it signals. It does not wait for queue idle in submit. Overlapping
reuse of one recording is rejected by the scheduler. Sparse bindings and physical
allocations are snapshotted from intercepted Vulkan calls **at submit**, including
memory offsets and allocation identity; no private xcl allocator access is used.

Each typed dispatch and its manifest blob are stored atomically. The dispatch's
command/submission fields are actual journal sequence IDs. `compute_capture`
events retain raw queue, command-buffer and recording-generation identities.
`compute_capture_environment` records the actual device/driver names, IDs,
versions and UUIDs. Readback is bounded to 64 MiB per declared range and requires
the application's buffer to have `TRANSFER_SRC` usage.

Final proof (unmodified pinned binary, RTX 5070 Ti, frozen `release-f15f530`):

- Exact aperture test passed, five native captures, no compute capture gaps.
- Native command/submit sequences: `28/31`, `40/43`, `52/55`, `64/67`, `76/79`.
- Each dispatch retained four physical allocations, six sparse bindings, two
  BDA relocations, two access ranges and both actual GPU snapshots.
- Offline Vulkan replay verified all five byte for byte.
- 112 journal events; zero `gap`, `unsupported_host`, `compute_capture_gap`,
  or degraded-journal rows. Five atomic reviewed contracts, actual device UUIDs.
- Local evidence: `.local/native-final.sqlite`, `.local/native-final-capture.log`,
  `.local/native-final-replay.log`.
- Pristine executable SHA-256:
  `b73373f7141262d96bc4ffb48b4a51bf41eb400ec16d28ab412b6c8befcec170`.
- Frozen layer DLL SHA-256:
  `c10d4ad7b9b6644908e8c9d2647677933780c4ddd42f2e0feeafd894ff2fa2ae`.
- Final database SHA-256:
  `be708f331a859131fb83b9ccf6e96d361536f9505d316e32f9df07f48e5b4032`.

The initial CLI launch failed to load the layer because its Windows canonical
path used a verbatim prefix. Ordinary drive-qualified loader paths worked;
the parent agent fixed the CLI path handling. The runner uses ordinary paths.

Publication fails closed if a relevant shader/pipeline/layout/buffer/allocation,
sparse-binding queue or submit queue has an unresolved extension-chain gap before
the submission. It also rejects publication after any journal write failure.
A focused CPU test verifies that unrelated or later gaps are distinguished from
relevant prior gaps. The final run models all extension chains it encounters.

Not covered: arbitrary shader access inference, shader-embedded pointer graphs,
descriptor compute, graphics capture, and buffers lacking transfer-source usage.
Those paths cannot be verified under this contract. The runner is an aperture
proof, not a full xcl title capture or a performance measurement.
