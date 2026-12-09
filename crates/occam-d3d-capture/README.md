# occam-d3d-capture

Shared Direct3D 11/12 capture format, SQLite schema, LZ4 blob store, DXGI format/layout utilities, call stacks, shader reflection (`rdef`/`dxbc`), DDS/texel readback, and rule/value tables.

## Key Modules

- `db` / `blobs` / `writer` — SQLite capture schema, LZ4-compressed blob store, and background capture writer.
- `d3d12` / `format` / `layout` / `texels` / `dds` — DXGI formats, canonical subresource layouts, texel decoding, and DDS export.
- `rdef` / `dxbc` — DXBC shader reflection and atomic order-dependence helpers.
- `rules` / `values` / `stacks` / `environment` — Runtime override rules, game-value tables, call stacks, and host environment capture.

Part of the [occam](../../README.md) workspace. MIT licensed.
