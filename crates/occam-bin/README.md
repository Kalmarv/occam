# occam-bin

Pure-Rust Windows PE/PDB symbolizer, `.pdata`-bounded x64/x86 disassembler, PE inspector, and wildcard AOB pattern scanner.

## Modules

- `sym` — Resolves RVAs/VAs to `symbol+offset` and `file:line` using PDBs (`rustc-demangle` + PE export fallback) or searches symbols by substring (`--find`).
- `disasm` — `iced-x86` disassembly bounded by `.pdata` `RUNTIME_FUNCTION` ranges, annotated with symbols, IAT imports, and referenced string literals.
- `pe` — PE headers, sections, CodeView PDB GUID/path, `.pdata` count, exports, and imports.
- `scan` — Fast wildcard byte-pattern scanner (`"48 8B 05 ?? ?? ?? ?? 48 85 C0"`) with section and symbol attribution.

## Quickstart

```powershell
occam bin sym app.exe 0x14002a310 --pdb app.pdb
occam bin disasm app.exe HotFunction --max-insns 128
occam bin pe app.exe --exports --filter Create
occam bin scan app.exe "48 8B 05 ?? ?? ?? ??" --section .text
```

Part of the [occam](../../README.md) workspace. MIT licensed.
