# occam-d3d-shim-d3d12

Internal (`publish = false`) forwarding shim producing `d3d12.dll` for `occam`'s Direct3D capture bundle. Forwards D3D12 entry points to `occam_d3d_hook.dll`.

Built into `target\occam\d3d-shims\d3d12.dll` via `./tools/build.ps1`.

Part of the [occam](../../../README.md) workspace. MIT licensed.
