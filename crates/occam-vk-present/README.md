# Present capture and native replay

`occam_vk_present::verify(path, event_id)` verifies a captured complete **blit-only**
presentation frame from the xcl runtime. `verify_blit` checks only the blit operation.
`record_blit` lowers the recorded operation into an existing replay device/command
buffer for mixed-frame replay; it never uploads expected output or source snapshots.

Enable the Occam Vulkan layer (`VK_LAYER_OCCAM_capture`) and set `OCCAM_DB` to a new database path.
Set **both** `OCCAM_PRESENT_START` (one-based successful acquisition ordinal) and
`OCCAM_PRESENT_COUNT` (positive finite count). The capture preserves original
ordinals and records `present.skipped` for acquisitions outside that interval.
For `swapchain_present_and_resize`, start 2/count 18 captures frames 2–19 and spans
its 320×240 to 480×360 resize; frame 1 includes separate initialization and is not
claimed as a complete blit-only frame.

The layer adds `TRANSFER_SRC` swapchain usage only when surface capabilities permit
it. The separate optional xcl swapchain.rs patch makes the same capability available
without requiring usage modification by the layer. No application test or source
image allocation is changed.

Source bytes come from a GPU image-to-staging copy immediately before the actual
blit. Target bytes come from the actual acquired image immediately before its
PRESENT transition, after any overlay. The completion scheduler observes GPU
completion before reading staging; capture does not wait inside original submits.
Staging survives until command reset/free. Present metadata and deferred readback
join by original target and acquisition ordinal.

A `present.capture` event references content-addressed source/target blobs and
records actual formats, extents, filter, regions, layouts, command, queue, swapchain,
image index and journal presentation boundaries. Acquire, submission waits/signals
(including timeline values), and presentation are retained in the original journal.

Verification requires one successful acquisition, one covered submitted command
generation, one whole-image color blit, binary acquire/present synchronization and
one completion timeline signal. Every referenced command must be the blit or a
serialized barrier. Additional submissions, secondaries, draws, overlays, explicit
gaps, unsupported queue operations, partial/multiple/layered blits and extended
presentation fail closed. Blob lengths/hashes and exact operation metadata are
validated before fresh-device replay. Replay allocates offscreen native images,
uploads only source bytes, performs the native blit, GPU-reads the result and compares
it byte-for-byte with the acquired target checkpoint.

Run against a real layer-produced capture:

```
cargo run -p occam-vk-present --example verify_capture -- CAPTURE.sqlite
```

GPU executions on the shared Windows machine must use `tools/gpu-queue.py`.
The verifier is deliberately narrower than arbitrary Vulkan frames; mixed graphics
frames belong to the shared-resource frame replayer. No fabricated frame recipes,
expected-byte upload path, or blanket completeness flag is provided here.

The original runtime test uses a uniform source. Its captured RGBA-to-BGRA output
and negative checkpoint comparison discriminate channel conversion, but those
pixels do not independently discriminate LINEAR from NEAREST or validate
interpolation across a gradient. The exact filter/region/extent are still recorded
and checked against submitted commands. This proof does not claim nonuniform
filtering/scaling coverage; that requires a real nonuniform original workload.
