# occam-d3d-hook

In-process Direct3D 11/12 and DXGI capture DLL (`occam_d3d_hook.dll`) for frame recording, resource readback, and runtime draw overrides.

## How It Loads

Do not put `occam_d3d_hook.dll` directly on `PATH`. Instead, place the forwarding shim DLLs (`d3d11.dll`, `d3d12.dll`, `dxgi.dll`, `nvapi64.dll` from `target\occam\d3d-shims\`) alongside the target application; they forward to `occam_d3d_hook.dll`, which wraps the real Windows Direct3D/DXGI runtimes.

## Build & Codegen

```powershell
./tools/build.ps1      # Builds occam_d3d_hook.dll and all forwarding shims
cargo xtask gen        # Regenerates COM forwarding vtables after updating `windows`
```

Captures write to `OCCAM_DIR` (default `%LOCALAPPDATA%\occam`).

Part of the [occam](../../README.md) workspace. MIT licensed.
