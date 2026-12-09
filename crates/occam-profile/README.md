# occam-profile

Non-admin Windows CPU sampling profiler using `QueryThreadCycleTime`, brief `SuspendThread` + `GetThreadContext`, `StackWalkEx`, and PDB/`rustc-demangle` symbolization via `occam-bin`.

## Quickstart

```powershell
# Sample an existing PID for 5 s at 200 Hz and export folded stacks
occam profile --pid 12345 --duration 5 --hz 200 --folded out.folded

# Launch a command and charge samples to frames inside a specific module
occam profile --module myapp.exe --duration 10 -- myapp.exe

# Wall-clock wait profiling across all threads (including blocked threads)
occam profile --pid 12345 --all-threads --json
```

Supports `--raw-rva` (skip PDB lookup for fast `module+0xRVA` output) and `--sym-path` for extra symbol directories.

Part of the [occam](../../README.md) workspace. MIT licensed.
