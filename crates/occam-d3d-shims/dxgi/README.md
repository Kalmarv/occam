# occam-d3d-shim-dxgi

Internal (`publish = false`) forwarding shim producing `dxgi.dll` for `occam`'s Direct3D capture bundle. Forwards DXGI entry points to `occam_d3d_hook.dll`.

Built into `target\occam\d3d-shims\dxgi.dll` via `./tools/build.ps1`.

Part of the [occam](../../../README.md) workspace. MIT licensed.
