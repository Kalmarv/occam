# Normal-layer descriptor capture

`descriptors.json` is an explicit access declaration for the pristine
`descriptor_buffer_gpu_written_4b_image_16b_bda_sampling` runtime test at xcl-vk
`016ce285e440540adc9b34b9190cc3853e28d50a`. No xcl source patch or test-only
Occam dependency is used by this path.

It pins the BLAKE3 hashes of both original SPIR-V modules, entrypoints, consumer
descriptor slots and access directions. The writer declaration follows the source
`GpuDescriptorWrite` ABI: two 24-byte entries, descriptor data at byte 8 of each,
destination offsets at byte 0, and input/output BDA push fields at bytes 0/8.
This is reviewed source semantics, not inference from opaque driver bits.
The manifest contains no captured handles, addresses, resource contents, pixels,
or expected checkpoint output.

Build `occam` and `occam-vk-layer` with default features. Set
`OCCAM_DESCRIPTOR_MANIFEST` to this JSON, then use the normal launcher:

```powershell
$env:OCCAM_DESCRIPTOR_MANIFEST = (Resolve-Path integrations/xcl-vk-layer/descriptors.json).Path
# Run through gpu-queue.py:
target/debug/occam.exe vk capture capture.sqlite --layer crates/occam-vk-layer/VkLayer_occam.json -- <pristine-runtime-test.exe> --exact tests::descriptor_buffer_gpu_written_4b_image_16b_bda_sampling --nocapture --test-threads=1
target/debug/occam.exe vk verify-descriptors capture.sqlite <descriptor-event-id>
```

The launcher creates `OCCAM_CAPTURE_ID`; direct invocation without that identity
is rejected by descriptor manifest loading. `descriptor-capture-identity` relates
the descriptor event to the launcher, manifest blob, executable and exact observed
queue-submit sequence. Verification applies `Store::require_observed_calls` through
that sequence before starting GPU replay. A degraded journal cannot publish a
typed descriptor checkpoint.

The layer records `vkGetDescriptorEXT` output and active-union provenance. It
tracks actual buffer addresses/bindings, image/view/sampler creation, pipeline
layouts, descriptor buffer bindings and set offsets. It adds `TRANSFER_SRC` to
buffers and eligible images only while the descriptor manifest is enabled;
the journal preserves original and effective usage.

At the writer dispatch it copies the declared input range to staging. Immediately
before the consumer it copies consumed descriptor slots and all live candidate
source resources. After completion, each raw descriptor must match exactly one
driver oracle. Unknown and ambiguous values produce a gap, never a guessed
resource. The original image and storage buffer contents are GPU readbacks.
After dispatch, another transfer copies the output checkpoint.

All transfer staging is retained by command recording and completion callbacks.
The shared completion scheduler performs nonblocking deferred reads after its
private fence. Overlapping resubmissions are rejected; sequential completed
resubmissions may publish fresh checkpoints. No queue-idle wait is added to the
application's submit call. Device teardown releases recording-owned staging before
destroying the downstream device.

The same native replay regenerates driver descriptors, reruns both captured
shaders, and compares all 256 output-buffer bytes. `descriptor_consumers` and
`descriptor_resources` remain queryable on normal-layer captures.

Final proof with the immutable `release-f15f530` recorder:

* Recording DLL SHA256: `C10D4AD7B9B6644908E8C9D2647677933780C4DDD42F2E0FEEAFD894FF2FA2AE`.
* Pristine runtime test executable SHA256: `D9DB3059FC54BF5577FF36C21C88DC11E35B4995DC76C5D4C791533C8180CEDE`.
* Source checkout remained clean at the revision above. One original test passed;
  62 unrelated tests were filtered.
* `.local/descriptors-release.sqlite`, descriptor event **79**, observed submission
  sequence **76**, capture ID `f85546997952882e30f6bf65941a1a49`.
* 108 recorded events, zero `unsupported_host` or `unsupported_queue` rows.
* Bundled `occam.exe vk verify-descriptors ... 79` passed the final observed-call
  gate and matched all 256 GPU checkpoint bytes.
* Native `audit.exe` verified all three SQL resource joins and provenance rejection.
  A separate database with expected byte 0 changed failed GPU verification:
  `expected 0b got 0a`. The original capture was unchanged.

Logs: `.local/release-capture.log`, `.local/release-replay.log`,
`.local/release-audit.log`. All GPU work ran through the shared GPU queue.
The earlier `.local/descriptors-native2.sqlite` event 110 was a preliminary run
before the final observed-call gate and is superseded by event 79 above.

Not covered: descriptor arrays, descriptor sets, arbitrary writer ABIs, indirect
dispatch, secondary command buffer state inheritance, consumer push constants,
combined/depth/compressed/multimip images, complex sampler features, or aliases
between independently recreated resources. Candidate resources are bounded to
16 candidates per slot and 16 MiB per image/buffer. Unsupported cases fail closed.
