# Final real GPU proof (2026-12-03)

Native RTX 5070 Ti runs through `tools/gpu-queue.py`. Recorder is the immutable
`signum/.local/release-f15f530/VkLayer_signum.json` and bundled capture launcher,
including Vulkan 1.4.369 invocation wrappers and the completion scheduler.

The original unchanged `tests::swapchain_present_and_resize` executable was built
from xcl-vk `016ce285e440540adc9b34b9190cc3853e28d50a` and supplied at
`scratch/signum-baseline/.signum-target/debug/deps/xcl_vk_runtime-5c4b99c4f7ebf712.exe`.
No application-test modifications, extra test images, fabricated replay recipes,
or expected-output uploads were used.

## Results

- `SIGNUM_PRESENT_START=2 SIGNUM_PRESENT_COUNT=18`: original acquisitions 2-19
  captured, 18 selection-ledger rows, 18 checkpoints, explicit skips for 1 and 20.
- Nine 320x240 and nine 480x360 actual acquired B8G8R8A8_UNORM target snapshots.
  Original source R8G8B8A8_UNORM; recorded filter LINEAR.
- 294 journal events; no `unsupported_host` rows and no per-capture gaps.
- Queue task `signum-present-final-original`: exit 0, original test passed,
  resize generation 2 to 3, final ten presentations 10/10.
- Queue task `signum-present-final-native-replay`: exit 0; all 18 passed canonical
  observed-call coverage, contiguous journal and submitted-generation checks,
  acquire/wait/signal/present checks, and fresh-device Vulkan byte comparison.
- Queue task `signum-present-final-negatives`: four copies of the real database
  were deliberately corrupted. An uncovered operation, incorrect target checkpoint,
  altered filter metadata, and a deleted journal event were all rejected. The
  checkpoint mismatch differed by 153,600 bytes. Original database unchanged.

Verified event IDs: 57, 69, 81, 93, 105, 117, 129, 141, 153, 176, 188, 200, 212, 224, 236, 248, 260, 272.

Artifacts are under `C:/Users/kalmarv/modding/sg-present/proof/`:
`present-final.sqlite`, `capture-final.log`, `replay-final.log`,
`negative-final.log`, `manifest-final.json`, and the corresponding PowerShell scripts.
Earlier `present-fixed.sqlite` evidence is superseded: it lacked wrappers for
newer command pointers and fails the final observed-call gate. The very first
attempt exposed internal extension-query recursion and ended with watchdog code89;
it is excluded. Commit600be98 fixed that recursion before the final recorder.

## Scope limits

This proves complete original **blit-only** frames. Mixed draw/compute replay is
owned by the shared-resource frame replayer. Initialization frame1, overlay replay,
partial/layered blits, external/protected/multiple-swapchain presentation are not
covered and fail closed or carry explicit gaps.

The original source is uniform. The RGBA-to-BGRA native result and negative
checkpoint distinguish channel conversion. The pixels do not independently
exercise nonuniform interpolation or distinguish LINEAR from NEAREST. Exact filter,
region and extents are recorded and matched to submitted events; the filter
metadata negative proves that mismatch is rejected. No filtering/scaling pixel
coverage beyond this original uniform workload is claimed.

## Separate xcl patch

Optional runtime swapchain-only change: commit `5b2188e8` in the isolated
`sg-present-xcl` worktree, exported to
`integrations/xcl-vk-present/swapchain-transfer-src.patch`. It enables transfer-source
usage only when surface capabilities support it. The proof's original executable
was unmodified; the layer enabled the same supported usage itself. Nothing pushed.

## SHA-256 evidence

- `proof/present-final.sqlite`: `2013ee9c774b7ad9f6ec41ec1ba982b92942d4a5685fbce138545745803cf77b`
- `proof/capture-final.log`: `3955499af674222f6de19ed5c50e565a48ddaa987a179e704173b2522bd19d1f`
- `proof/replay-final.log`: `820e505782bbad0ecc161632a91682359d309333114bb2903efab051ea083f4c`
- `proof/negative-final.log`: `032b10404ffc3dbf99f00c2478cd0ef1e1a6a564f1f2512ca9506ba476e00409`
- `target/debug/examples/verify_capture.exe`: `295b9844a2b744c6399c1a5b13ac4ea8daa37232d24f3cf5d8039239c6d2946d`
- `C:/Users/kalmarv/modding/signum/.local/release-f15f530/signum_layer.dll`: `c10d4ad7b9b6644908e8c9d2647677933780c4ddd42f2e0feeafd894ff2fa2ae`
- `C:/Users/kalmarv/modding/scratch/signum-baseline/.signum-target/debug/deps/xcl_vk_runtime-5c4b99c4f7ebf712.exe`: `b73373f7141262d96bc4ffb48b4a51bf41eb400ec16d28ab412b6c8befcec170`
