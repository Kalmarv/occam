# occam-dump

Windows minidump inspection, out-of-process hung-PID diagnostic snapshots, live all-thread stack capture, and second-chance exception catching.

## Commands

- `inspect` (`occam dump inspect`) — Parses `.dmp` files: exception code/address, registers, symbolized thread stacks (`--lines`), modules, and handles.
- `snapshot` (`occam dump snapshot`) — Writes a bounded out-of-process minidump (`MiniDumpWriteDump(0x21004)`, atomic `.part` rename + MDMP verification, zero debugger attach).
- `stacks` (`occam dump stacks`) — Captures live `~*k` symbolized stacks for all threads of a running or hung PID without attaching a debugger.
- `catch` (`occam dump catch`) — Second-chance AV/exception catcher that passes all first-chance exceptions back to the target.

## Quickstart

```powershell
occam dump inspect crash.dmp --lines
occam dump stacks 12345 --lines --json
occam dump snapshot 12345 --out hung.dmp
occam dump catch --dump crash.dmp -- myapp.exe
```

Part of the [occam](../../README.md) workspace. MIT licensed.
