# occam-vk-store

Content-addressed SQLite + BLAKE3 blob store for native Vulkan captures, fault snapshots, and replay contracts.

## Key Types

- `Store::create(path)` / `Store::read(path)` — Create or open read-only capture databases.
- `Dispatch`, `Allocation`, `Bind`, `Buffer`, `Access`, `Relocation` — Typed capture records and verified blob lookups.
- `report_replay_device` — Records physical device identity for deterministic replay diagnostics.

## Usage

```powershell
occam vk inspect capture.sqlite
occam vk sql capture.sqlite "SELECT kind, count(*) FROM events GROUP BY kind"
```

Part of the [occam](../../README.md) workspace. MIT licensed.
