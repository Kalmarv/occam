# occam-d3d-cli

Direct3D 11/12 capture inspector, exporter, pixel diff, shader/binding reflection, PSS process dumper, and hardware/WARP frame replayer (`occam d3d`).

## Quickstart

```powershell
occam d3d info last                               # Inspect latest capture in OCCAM_DIR
occam d3d draws last                              # List recorded draws/dispatches
occam d3d draw last 42                            # Inspect bindings, constants, descriptors & shaders
occam d3d diff baseline candidate --out diff.png  # Pixel diff two captures or replays
occam d3d replay last --warp                      # Replay on WARP (or hardware GPU without --warp)
occam d3d dump --pid 12345 --out snapshot.dmp     # PSS process snapshot
```

## Notes

- Captures resolve by `capture.db`, folder path, name under `OCCAM_DIR` (default `%LOCALAPPDATA%\occam`), or `last`.
- Zero `git` dependencies; includes `--wgsl` shader lifting, three-way DXIL reflection cross-checking (`dxil-reader`, `dxcompiler`, `iridia`), and `trace` shader dataflow analysis via `iridia 0.6.1`.

Part of the [occam](../../README.md) workspace. MIT licensed.
