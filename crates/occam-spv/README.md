# occam-spv

SPIR-V shader analysis and live GPU compilation profiler.

## Commands & Modules

- `census` (`occam spv census`) — Pure-CPU SPIR-V opcode census, capabilities, descriptor bindings, and register/LMEM/SMEM risk indicators.
- `gpu` (`occam spv stats`) — Compiles SPIR-V via `VK_KHR_pipeline_executable_properties` to report registers, stack, LMEM, SMEM, compile latency (ms), and optional SASS text (`--sass`, `--out-sass`).
- `gpu` (`occam spv vram-scan`) — Measures per-shader VRAM and host-heap deltas via `VK_EXT_memory_budget` (`--shader-object`, `--keep-live`).
- `sass` (`occam spv sass-audit`, `occam spv stats --audit`) — SM120 / SM120a (consumer Blackwell) SASS pattern audit. Parses `cuobjdump -sass` and `nvdisasm` text (encodings or `&req=`/`?trans` annotations) and matches the 29 signatures of the [SASS King](https://github.com/florianmattana/sass-king) pattern library (see below).

## SASS pattern audit

`occam spv sass-audit <file|dir|->` audits SASS text: files as given, `*.sass` / `*.txt` in directories, or stdin. `--only 9,12,18` runs some patterns, `--cost-only` keeps findings that signal a static runtime cost, `--evidence N` sets the instructions cited per finding, and `--json` emits `occam.spv.sass-audit` v1 ([docs/json-schemas.md](../../docs/json-schemas.md)).

```powershell
cuobjdump -sass kernel.cubin | occam spv sass-audit -
nvdisasm kernel.cubin > k.sass; occam spv sass-audit k.sass --cost-only
occam spv stats .\shader.spv --audit          # audits SASS text the Vulkan driver returns
```

Each finding names a pattern (`P09 register-spill`), a signal (`structure` or `cost`), a summary with counts, metrics, and evidence instructions. The patterns:

| # | Slug | Detects |
|---|---|---|
| 1 | `warp-reduction` | `SHFL.BFLY` + combine stages, `REDUX` and its UR→R consumers |
| 2–4 | `hmma-chain`, `qmma-chain`, `omma-chain` | Tensor-core accumulator chains (D==C in place), shapes, B `.reuse` |
| 5 | `ldsm-fragments` | `LDSM` widths, loads that feed MMA A/B directly |
| 6 | `async-copy-pipeline` | `LDGSTS`, `LDGDEPBAR` commit groups, `DEPBAR.LE` wait depths |
| 7 | `stsm-epilogue` | `STSM` storeback with or without `BAR` before the `LDS` reload |
| 8 | `divergence` | `BSSY`/`BSYNC` regions, predicated forward branches, `WARPSYNC` (cost when BSSY) |
| 9 | `register-spill` | Local frame (`IADD3 R1, .., -0x40`), `STL`/`LDL`/`LDL.LU`, spill vs indexed local array (cost) |
| 10 | `sparse-mma-metadata` | `.SP` MMA and where its metadata register comes from |
| 11 | `vectorized-global` | `LDG`/`STG` widths; runs of 4 scalar accesses that could be 128-bit (cost) |
| 12 | `slowpath-mufu` | `MUFU.*`, subnormal guards, I2F.RP division, local slowpath `CALL`s, FP64 (cost) |
| 13 | `mma-segmentation` | Copy → wait → LDSM → MMA → epilogue → reduction → trap regions |
| 14 | `loop-back-edges` | Backward branches (loops), terminal self-branch excluded |
| 15 | `function-separation` | Several functions in one listing; template instantiations grouped |
| 16 | `bounds-early-exit` | Predicated `EXIT` behind a compare, masked tail stores |
| 17 | `shared-staging` | `STS` → `BAR` → `LDS`, shared base from `S2UR SR_CgaCtaId` |
| 18 | `scoreboard-groups` | Producers sharing a scoreboard retired by one wait, stall cycles |
| 19 | `uniform-dataflow` | Uniform datapath, `R2UR` (cost), `MOV R, UR`, mixed R/UR arithmetic |
| 20 | `addressing-spine` | `desc[UR][R.64]` accesses, `IMAD.WIDE` strides, argument loads |
| 21 | `narrow-fragments` | FP4/FP6 and block-scaled (`.SF`) MMA operand channels |
| 22 | `ffma-fusion` | `FFMA`/`FADD`/`FMUL`; single-use `FMUL`→`FADD` left unfused (cost) |
| 23 | `register-recycling` | Registers written, redefinitions |
| 24 | `constant-materialization` | `HFMA2 R, -RZ, RZ, hi, lo` / `MOV` constants, rematerialization (cost) |
| 25 | `warp-primitives` | `SHFL`, `VOTE`, `MATCH`, `WARPSYNC` |
| 26 | `local-call-abi` | `CALL.REL.NOINC` / `RET.REL.NODEC`, return-address setup, divergent calls (cost) |
| 27 | `constant-cache-loads` | `LDG.E.CONSTANT` read-only loads |
| 28 | `global-reduction` | `REDG` / `ATOMG` |
| 29 | `cold-trap` | `BPT.TRAP` cold paths |

Detectors are static and calibrated on SM120 SASS from CUDA 12.8 and the SASS King CUDA 13.2 dumps; other architectures are audited with a warning. Scoreboard grouping reads the control field linearly, ignoring branches. The NVIDIA Vulkan driver (610.x) returns statistics but no SASS text through `VK_KHR_pipeline_executable_properties`, so `stats --audit` on NVIDIA says so instead of auditing; feed SASS from `cuobjdump`/`nvdisasm` to `sass-audit`.

## Quickstart

```powershell
occam spv census .\shaders\
occam spv stats .\shader.spv --sass --json
occam spv vram-scan .\shaders\ --top 25
occam spv sass-audit .\kernel.sass --cost-only
```

Part of the [occam](../../README.md) workspace. MIT licensed.
