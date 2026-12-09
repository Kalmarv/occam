# occam-d3d-shim-nvapi64

Internal (`publish = false`) stub producing `nvapi64.dll` for Direct3D 12 capture sessions: exports nothing so the target uses standard D3D12 paths instead of vendor-private NVAPI extensions.

Built into `target\occam\d3d-shims\nvapi64.dll` via `./tools/build.ps1`.

Part of the [occam](../../../README.md) workspace. MIT licensed.
