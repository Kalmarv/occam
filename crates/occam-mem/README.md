# occam-mem

Out-of-process, zero-suspend Windows virtual memory, working-set, `D3DKMT`, and `DxgKrnl` / `SystemMemory` ETW diagnostics.

Opens target processes strictly with `PROCESS_QUERY_INFORMATION | PROCESS_VM_READ` and **never calls `SuspendThread`**.

## Capabilities

- **Zero-admin**: `map` (`VirtualQueryEx` + `QueryWorkingSetEx`), `peek` (`ReadProcessMemory` hex dump), `inspect` (Win32 VA + `D3DKMTQueryVideoMemoryInfo` reconciliation), `etl` / `diff` / `timeline` (offline `.etl` analysis).
- **Elevated (ETW)**: `trace`, `flight`, and `etw-caps` for live `DxgKrnl` VidMm allocation/eviction/demotion and kernel memory traces.

## Quickstart

```powershell
occam mem map --pid 12345
occam mem peek --pid 12345 0x7ff600001000 --len 256
occam mem inspect --pid 12345 --top 25
occam mem trace --pid 12345 --duration 5 --allocs-only
```

Part of the [occam](../../README.md) workspace. MIT licensed.
