# Native mixed-frame replay

`occam-vk-frame-replay::verify(path, id)` reconstructs the entire supported interval
between two real presentation calls. `id` identifies `present.capture`, not an
isolated draw. `export(path,id,output)` executes the same frame without reading expected
checkpoints and writes freshly replayed tightly packed target bytes. Existing
output files are refused. The executable is `occam-vk-frame DB ID
[OUTPUT.raw]`.

One Vulkan device owns every replay image, pipeline, command buffer and staging
allocation for a frame. Original submission references select exact command
buffer generations, including generations recorded before the frame boundary.
Each original command buffer becomes a distinct native command buffer, so state
cannot leak across command buffers. Single-queue order and in-frame semaphore
signals/waits are validated before native execution. The replay executes all
commands, including dynamic state set outside rendering scopes.

Original CLEAR initializes attachments directly. Original LOAD uses the GPU
`graphicsInput` snapshot tagged with that exact submit only on an image's first
use. Later reads consume replay-produced contents. Draws and presentation blits
operate on the same native image map. `graphicsCheckpoint` and presentation
`after` blobs are compared only after completion. The blit's `before` blob is
never used. Shared graphics lowering, shared upload/readback, and shared present
blit lowering implement the native operations.

The bounded supported subset is direct vertexless graphics pipelines/shader
objects, supported dynamic rendering and dynamic state, whole-image color blits,
single-sampled one-mip/one-layer 2D color/depth attachments, and a single original
queue. Full-area CLEAR/LOAD plus STORE is required. Unknown callable mutations,
missing sequence coverage, ambiguous execution snapshots, unknown dependencies,
cross-queue ownership, descriptor/BDA closure, vertex buffers, secondary command
buffers, partial blits, resolves, multiview, stencil and unsupported commands
return errors. There is no fallback to isolated checkpoint verdicts.

## Reproduce

Build the integrated layer first. Then run:

```powershell
./integrations/xcl-vk/capture-frame.ps1 -LayerRoot C:/path/to/integrated/occam
```

An immutable layer snapshot may be selected with `-LayerManifest`. The runner
clones pinned xcl revision `016ce285e440540adc9b34b9190cc3853e28d50a` into a fresh
work folder, installs `frame-sample.rs` as a standalone native executable, builds
it with its own target directory, and records it through the real layer. It uses
production `DynamicGraphicsPipeline`, `SpvBuilder` and `Swapchain` APIs. There
are three real frames with pre-recorded distinct graphics command buffers and
two GPU submissions per frame. The first initializes color/depth with CLEAR;
later frames LOAD preserved regions and draw two partially occluded triangles
with smoothly interpolated colors and varying depth. Actual swapchain blits
linearly scale 160x120 to 320x240. No application-computed expected output is
inserted into the database.

Only frames 2/3 are selected. The original process exits before the runner invokes
the public native verifier for both presentation captures. GPU work uses the
machine's GPU queue. Artifacts remain under the printed work folder.

Adversarial validation against an existing real capture:

```powershell
target/debug/occam-vk-frame-check capture.sqlite EVENT target/debug/occam-vk-frame.exe NEW-DIRECTORY
```

This checks that an absent blit-source checkpoint is harmless; suppressed draws
with intermediate expectations repointed to genuine original LOAD bytes still
fail at the final present image; omitted command references fail; and snapshots
from the wrong submit fail. It also checks export without expected checkpoints
and refusal to overwrite existing output. All database inspection and mutation
use Rust; Python is used only to invoke the machine GPU queue. It runs the ordinary public verifier, never a test
implementation.

Not covered: arbitrary Vulkan frame replay, cross-queue or external work,
resource aliasing, application overlays/buffer uploads, and unsupported shader
resource closures. The narrow native sample does not establish those paths.

## Recorded validation

The final discriminating native process exited successfully using immutable
recorder `release-f15f530` (DLL SHA-256
`c10d4ad7b9b6644908e8c9d2647677933780c4ddd42f2e0feeafd894ff2fa2ae`).
Local evidence: `.local/mixed-final.sqlite`, presentation events **149** and
**167**. Both complete mixed-frame replays matched each color/depth scope and
final acquired BGRA target exactly; logs `.local/final-replay149.log` and
`.local/final-replay167.log`. The Rust adversarial runner's seven expected
outcomes all passed under `.local/final-failures/`.

Byte-exact verification requires matching original vendor, device, driver and
reported API version; the original journal's device metadata is checked against
the selected replay GPU before execution.

The feature guard supersedes that capture: current verification uses
`.local/mixed-features.sqlite` events **149/167**, recorded by
`release-device-features`. Both frames and all seven Rust adversarial checks
passed with `OCCAM_VALIDATE=1` (Khronos validation enabled). Logs are
`.local/features-replay149.log`, `.local/features-replay167.log` and
`.local/features-failures/`. `Gpu::validate_capture_device` enforces the captured
required feature subset, and `Gpu::check_validation` rejects native validation
errors after GPU completion. Earlier databases without feature evidence fail
closed under this guard.
