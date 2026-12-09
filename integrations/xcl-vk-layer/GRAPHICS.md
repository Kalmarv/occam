# Native graphics capture and replay

The explicit Signum layer captures pointer-free image/view creation, graphics
pipeline state, shader objects, dynamic rendering scopes, push constants and draws.
`SIGNUM_GRAPHICS=1` opts into native staging copies. LOAD inputs are copied before
rendering; color/depth checkpoints are copied after rendering, with layouts
restored. The common fence scheduler reads retained staging only on completion.
Repeated overlapping submissions are rejected by that scheduler, not silently
treated as independent snapshots. Journal reset/free/device teardown releases
recording-owned staging while its device is still alive.

`signum_graphics::replay(path, event_id)` rebuilds a captured scope. The ID is the
SQLite `events.id` of `graphicsCheckpoint`, not its journal sequence or a dispatch
ID. It recreates image storage, shaders, pipeline/layout state and recorded draws;
LOAD uses the original input snapshot matched by command, scope and submission.
Expected output bytes never initialize a replay image. The result requires an exact
byte match and a second replay with draws omitted to differ. This is a scope proof,
not a whole-frame verdict. The frame backend reuses `replay::Gpu` and
`replay::replay_command` for persistent draw-to-present resources.

## Reproduction

Build with `cargo build -p signum-graphics --example verify_graphics`. Capture the unchanged
xcl-vk-runtime test `tests::pipelines_dynamic_rendering_shader_object_and_cache`
from pinned xcl-vk commit `016ce285e440540adc9b34b9190cc3853e28d50a`, using the normal
Signum capture launcher and `SIGNUM_GRAPHICS=1`. The test executes both a graphics
pipeline and a shader object, with different push colors.

Enable `SIGNUM_VALIDATE=1` for replay. This explicitly loads
`VK_LAYER_KHRONOS_validation`, installs a debug callback and fails on validation
errors. On this desktop its manifest is in
`C:/Users/kalmarv/VulkanSDK/1.4.363.0/Bin`; set `VK_LAYER_PATH` there for replay.
Replay prints `validation=on|off` alongside the number of bytes distinguished by
the no-draw control. It does not load Signum's capture layer for replay.

```powershell
target/debug/examples/verify_graphics.exe CAPTURE.sqlite CHECKPOINT_EVENT_ID
```

Run GPU commands through the shared `gpu-queue.py` runner. The temporary mutation
harness is retained locally in `sg-graphics/.local/check-graphics-failures.py`; it
queues every invocation and copies the database before making changes. It is not
part of the native product or tracked repository.

## Verified evidence (2026-12-03 desktop RTX 5070 Ti)

The original pristine runtime test passed under the native explicit layer.
Capture: `sg-graphics/.local/features.sqlite`, SHA256
`205F9285560DBD4178B9AFF27C18C0D69644DA4ED503500D9CCD52472AF7C093`.
Recorder: `signum/.local/release-device-features/signum_layer.dll`, SHA256
`A2106F29407AF5FDA3E66087B540A032466F0F412D0A2687724476F113339C87`.

| Checkpoint | Workload | Result with validation | Bytes differing from no-draw control |
|---|---|---|---:|
| features.sqlite event 53 | Real xcl graphics pipeline, RGBA8 64×48 | Exact 12,288-byte match | 9,216 |
| features.sqlite event 92 | Real xcl shader-object draw, RGBA8 64×48 | Exact 12,288-byte match | 9,216 |
| mixed-features.sqlite event 111 | Native frame sample, D32 CLEAR | Exact match | 22,763 |
| mixed-features.sqlite event 137 | Native frame sample, D32 LOAD | Exact match with captured input upload | 27,406 |

The mixed capture is `sg-frame-native/.local/mixed-features.sqlite`, SHA256
`7E3191991A790872F135800EED9717D62B1BD31B6BD5F7B4F2840E78FDD86942`.
The frame agent also verified color/depth draws feeding presentation from shared
native replay images; see `integrations/xcl-vk/FRAME-REPLAY.md`.
Local logs are `sg-graphics/.local/{validation-pipeline,validation-shader,depth,depth-load}.log`.
The original fullscreen test is uniform-color evidence, not geometry coverage;
the mixed sample provides partial triangle coverage and changing depth.

Six adversarial mutations passed in `.local/failures`: substituting another genuine
output blob, suppressing the draw, removing its viewport, clearing submit identity,
changing the submitted generation, and deleting required feature evidence all
failed. Parser tests reject physical-address pointer operations, descriptor/storage
variables, untyped pointers and malformed instructions.

## Deliberate supported subset and remaining work

- Single-sample, one-mip, one-layer 2D color or D16/D32 depth. D32 is GPU-verified;
  D16 and other supported color formats have not received a dedicated GPU proof.
- Direct vertex-ID draws, vertex/fragment SPIR-V, descriptor-free pipeline layouts,
  or shader objects. Indexed/indirect commands are journaled but not replayed here.
  Vertex buffers, descriptors, BDA relocation, mesh/tessellation/geometry shaders,
  shader binaries, specialization, legacy render passes, resolve and stencil are
  rejected rather than inferred.
- The device uses only the required shaderInt64/BDA/dynamicRendering/shaderObject
  subset. Optional core graphics features are gated; capture/replay device and
  driver identities must match. Unused physical-address capability declarations in
  xcl SPIR-V are allowed, but physical pointer types/conversions are rejected.
- Replay requires captured binding, required dynamic state and push byte coverage.
  It conservatively requires these again after a bind, even for compatible Vulkan
  layouts. State before rendering is replayed; an earlier rendering scope in the
  same command buffer is rejected by standalone scope replay (use frame replay).
- CLEAR must cover the entire image. LOAD requires an unambiguous captured input.
  DONT_CARE and checkpoints indistinguishable from initialization fail closed.
- Staging currently allocates one coherent allocation per attachment per snapshot;
  there is no allocation pool or large-workload memory budget. This slice is not a
  claim of arbitrary title/frame support.
