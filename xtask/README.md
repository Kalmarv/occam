# xtask

Internal (`publish = false`) workspace code generator for `occam`'s Direct3D 11/12 COM forwarding vtables and portable metadata.

## Usage

Run after updating the `windows` crate version or changing hooked COM interfaces:

```powershell
cargo xtask gen
```

Part of the [occam](../README.md) workspace. MIT licensed.
