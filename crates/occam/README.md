# occam

Unified CLI binary and library facade for the `occam` GPU, shader, binary, crash, CPU profiling, and memory debugging workspace.

## Quickstart

```powershell
# Build the standalone CLI
cargo build --release -p occam

# Or build the full Windows bundle (CLI + Vulkan layer + D3D shims)
./tools/build.ps1
```

## Subcommands

```powershell
occam record --out run.sqlite -- myapp.exe       # Unified raw-QPC SQLite timeline across all available producers
occam schema run.sqlite                          # Inspect tables, views, metadata & active/skipped producers
occam sql run.sqlite "SELECT * FROM timeline_events ORDER BY ts_qpc" --limit 50 --offset 0
occam pmu --metrics aperture -- myapp.exe        # Hardware PMU + L2 aperture split + OS telemetry
occam gpu watch --pid 12345                      # Zero-admin NVML + DXGI + OS watcher
occam fault-watch --out .\fault -- myapp.exe     # Bounded Vulkan GPU fault-guard
occam spv stats .\shader.spv --sass              # SPIR-V registers, LMEM, SASS & compile ms
occam bin disasm app.exe HotFunc                 # Index-annotated x64 disasm (names, strings, RTTI, comments)
occam bin decompile app.exe HotFunc --depth 1    # Ghidra native decompiler fed from the SQLite RE index
occam bin ir app.exe HotFunc --json              # Typed bit-vector/float SSA/CFG (docs/json-schemas.md)
occam dump stacks 12345 --lines                  # Live ~*k all-thread stacks (no debugger attach)
occam profile --pid 12345 --duration 5           # Non-admin Windows CPU sampling profiler
occam mem inspect --pid 12345                    # Zero-suspend Win32 VA + D3DKMT VRAM inspection
occam nsys trace.sqlite --json                   # Summarize nsys export --type sqlite
occam vk inspect capture.sqlite                  # Query native Vulkan SQLite/BLAKE3 captures
occam vk frame-dump --frame 1800 --pixel 1200,400 --dump-pngs -- myapp.exe  # Zero-bloat single-frame visual debugger
occam vk frame-summary .\frame1800 --only-nan    # Filter passes by NaN/Inf, shader name, or pixel transitions
occam d3d info last                              # Inspect/replay/diff Direct3D 11/12 captures
```

Run `occam <subcommand> --help` for flags; most commands accept `--json`.

Part of the [occam](../../README.md) workspace. MIT licensed.
