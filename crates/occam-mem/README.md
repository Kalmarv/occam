# occam-mem

Out-of-process, zero-suspend Windows virtual memory, working-set, `D3DKMT`, and `DxgKrnl` / `SystemMemory` ETW diagnostics.

Opens target processes strictly with `PROCESS_QUERY_INFORMATION | PROCESS_VM_READ` and **never calls `SuspendThread`**.

## Capabilities

- **Zero-admin**: `map` (`VirtualQueryEx` + `QueryWorkingSetEx`), `peek` (`ReadProcessMemory` hex dump), `inspect` (Win32 VA + `D3DKMTQueryVideoMemoryInfo` reconciliation, with `[-- <APPLICATION>...]` launch, `--delay-ms`, `--at-s T1,T2`, and automatic GPU-active child-process following), `etl` / `diff` / `timeline` (offline `.etl` analysis).
- **Elevated (ETW)**: `trace` (live DxgKrnl + HardFaults with `[-- <APPLICATION>...]` launch and `--at-s T1,T2` multi-snapshot support), `flight` (zero-layer, zero-disk-write 10s real-time ETW flight ring that launches `[-- <APPLICATION>...]`, auto-follows child processes, keeps running until child exit without killing on transient stalls unless `--stop-on-trigger` / `--max-dumps N` is set, and defaults `--on` to `tdr,device-removed,nvlddmkm,nonzero-exit` while flushing ring + final Win32/D3DKMT snapshot + Windows System Event Log `nvlddmkm`/`Display` entries on triggers), and `etw-caps`.

## Quickstart

```powershell
occam mem map --pid 12345
occam mem peek --pid 12345 0x7ff600001000 --len 256
occam mem inspect --at-s 64,130 --json -- myapp.exe run game
occam mem trace --at-s 64,130 --duration 5 --allocs-only -- myapp.exe run game
occam mem flight --out .\flight.json --json -- myapp.exe run game
```

Part of the [occam](../../README.md) workspace. MIT licensed.
