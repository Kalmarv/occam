# occam-timeline

Universal raw-QPC SQLite timeline store (`slices`, `instants`, `counters`, `flows`) and bounded SQL/schema query engine for `occam`.

## Schema

- `meta`: `qpc_freq_hz`, `start_qpc`, `end_qpc`, `command`, `target_pid`, GPU/host metadata.
- `producers`: per-producer status (`active`, `skipped`, `partial`, `error`), reason, and event count.
- `slices`: time-bounded intervals (`producer`, `category`, `name`, `pid`, `tid`, `track`, `ts_qpc`, `dur_qpc`, `args`).
- `instants`: point-in-time events (`producer`, `category`, `name`, `pid`, `tid`, `ts_qpc`, `args`).
- `counters`: numeric time-series samples (`producer`, `name`, `pid`, `tid`, `ts_qpc`, `value`, `unit`, `args`).
- `flows`: cross-thread / CPU-to-GPU causal edges (`producer`, `category`, `name`, `flow_key`, `phase`, `pid`, `tid`, `ts_qpc`, `ref_table`, `ref_id`, `args`).
- Convenience views: `clock_info`, `slices_ms`, `instants_ms`, `counters_ms`, `flows_ms`, `timeline_events`.

Part of the [occam](../../README.md) workspace. MIT licensed.
