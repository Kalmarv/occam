# occam-d3d-shim-d3d11

Internal (`publish = false`) forwarding shim producing `d3d11.dll` for `occam`'s Direct3D capture bundle. Forwards D3D11 entry points to `occam_d3d_hook.dll`.

Built into `target\occam\d3d-shims\d3d11.dll` via `./tools/build.ps1`.

Part of the [occam](../../../README.md) workspace. MIT licensed.
