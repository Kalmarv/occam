# occam-decomp

Standalone driver for Ghidra's native decompiler (`decompile.exe`). It needs no JVM, no `analyzeHeadless` and no `.gpr` project.

- **Lifting.** A pure-Rust SLEIGH runtime loads the installed `x86-64.sla` and lifts instructions to the same raw p-code Ghidra's Java side would produce.
- **Protocol.** The decompiler's stdio protocol is implemented in Rust. One process stays warm and answers every callback query: bytes, p-code, symbols, comments, types, strings and registers.
- **Data source.** All answers come from an [`occam-bin`](../occam-bin/README.md) index.

## What the decompiler sees

| Query | Answered from |
|---|---|
| Functions | `.pdata`, leaf and thunk bounds, named by priority: user > PDB > RTTI > exports/imports. |
| Imports | IAT slots appear as external functions, so both `call [iat_slot]` and thunks print the import's name. Known noreturn functions (CRT exit/abort/fastfail, `_CxxThrowException`, Rust panic and unwrap-failure helpers, and thunks to them) end control flow. |
| Register arguments | For callees without a signature, reads before writes supply Win64 integer argument widths. Possible forwarding leaves the argument list open. Recognized stack probes preserve RAX and the argument registers. |
| Control flow | Direct tail jumps to other function entries become calls followed by returns. If native switch recovery fails, Occam retries with indexed destinations and warns when the length is estimated. |
| Evidence | Text and JSON include the inferred register widths, tail sites and switch destinations by default. `--no-evidence` omits these details and keeps warnings. |
| Signatures | A user `--sig` becomes a locked prototype (Win64 `__fastcall` storage). `noreturn` in the signature is honored. A signature without parentheses on a data address becomes the global's type. |
| Types | `user_structs` become decompiler structs, so field names appear as `p->field`. Unknown names used behind a pointer become opaque structs. |
| Comments | User comments inside the function. A comment at the entry point becomes the header comment. |
| Memory | Read-only sections are marked constant, so string and constant loads fold. |
| Strings | A constant or `DAT_` address where an indexed string starts is followed by the literal: `FUN_x(0x146780da7 /* "xg:/xbs_splash.png" */)`. |

## Use

```powershell
occam bin decompile game.exe Player::Tick                         # one function
occam bin decompile game.exe Player::Tick Enemy::Tick --json      # batch
occam bin decompile game.exe Player::Tick --depth 2 --max-tokens 6000   # callee subgraph, budgeted
```

### Budget

- `--depth N` decompiles callees breadth-first. Thunks are collapsed and imports are skipped.
- Output stops at the `--max-chars` or `--max-tokens` budget (4 characters per token).
  - The root is always included, and is truncated if it alone exceeds the budget.
  - Functions that do not fit are listed as skipped.

### Typed SSA for SMT tools

`occam bin ir game.exe Player::Tick --json` exports one function as typed SSA over its CFG, from the same p-code. It needs only `x86-64.sla` from the Ghidra install; no decompiler process is started.

- **Locations.** Registers become SSA locations; partial accesses are `extract`/`insert`. Memory is one array value threaded through loads, stores and calls.
- **Control flow.** Blocks carry explicit terminators, phis, back-edge tags and natural loops. `cmovcc` becomes `select`.
- **Calls.** Calls are resolved to direct, import or vtable-slot targets, and follow an explicit Win64 clobber model.
- **Floats.** SSE binary32/binary64 arithmetic, compares, conversions and casts are typed `f32`/`f64` ops with IEEE-754 semantics (round to nearest even, assumptions stated in `semantics.float`). FMA instructions are one fused `fma` op (one rounding); the SSE/AVX/AVX2/F16C and AES instructions SLEIGH leaves as userops are lowered lane by lane, checked against the CPU by a differential test.
- **Inlining.** `--inline-depth N` inlines direct callees (following `jmp` thunks) up to `N` deep within `--max-insns`; every call left as a call is listed with its reason (depth limit, recursive, indirect, import, ...).
- **Unrolling.** `--unroll-loops N` copies every natural loop to `N` iterations per entry, leaving an acyclic CFG; the back edge that would start one more iteration ends in an explicit `loop_bound_exceeded` exit, so a proof that it is unreachable shows the bound holds.
- **Slicing.** `--slice-ret` and `--slice-store ADDR[:BYTES]` remove what cannot affect the return registers or a memory range (or one store instruction), bypassing provably disjoint constant-address stores. Irrelevant branches become `choice` terminators; unsupported and opaque operations are always kept.
- **Unsupported.** x87 and other non-IEEE float formats, SLEIGH userops outside the SSE/AVX/AVX2/F16C/AES set (AVX-512, string compares, system instructions), p-code's ties-away `FLOAT_ROUND` outside the MXCSR converts, indirect calls and jumps, and undecodable bytes become explicit nodes listed with their address and instruction.

The schema is in [docs/json-schemas.md](../../docs/json-schemas.md).

### Checked against the CPU

`cargo test -p occam-decomp --test cpu_diff` runs every legacy and VEX instruction form iced-x86 can encode (about 18,000 encodings) natively and as lifted IR on the same inputs, and compares every register, flag and touched memory byte. It also type-checks each lifted function and runs short programs (loops, `rep` string instructions, branches, division). It needs AVX2 and a Ghidra install. The trampoline is assembled at run time, so the test needs no assembler and is not tied to one operating system (x86-64 only).

- **Known gaps.** Forms whose IR differs from the CPU today are listed in `tests/cpu_diff.rs` with the reason. A form that differs and is not listed fails the test; so does a listed form that now matches, so each entry is deleted with its fix.
- **Ghidra version.** Most entries are errors in Ghidra's x86 SLEIGH spec that the IR inherits. The lists were recorded with x86 language version 4.9; another Ghidra release can differ, and the failure message names the entries to change.
- **Options.** `OCCAM_DIFF_ITERS` sets the inputs per form (default 12). `OCCAM_DIFF_FILTER=vsqrt` runs only matching forms and prints each result. `--release` cuts the run from about a minute to under ten seconds (two cores).

### Finding Ghidra

The install is searched in this order:

1. `--ghidra-dir`
2. `GHIDRA_INSTALL_DIR`
3. `%USERPROFILE%\tools\ghidra` or `ghidra_*`
4. `PATH` (a `decompile.exe` or `ghidraRun`)

Without a Ghidra install, `decompile` fails with that search list. It never falls back to `analyzeHeadless`.

## Crate layout

- `sla`, `sleigh`: the `.sla` v4 loader and SLEIGH runtime (constructor matching, context, operand evaluation, p-code templates).
- `process`: the `decompile.exe` protocol and query answers.
- `packed`, `ids`: Ghidra's packed binary encoding and its element and attribute ids.
- `markup`: renders the decompiler's token markup to C text.
- `types`: C types, signature parsing, and Win64 parameter storage.
- `program`, `bin_program`: the `Program` trait and its `occam-bin` implementation, plus `decompile_set`.
- `ir`: the typed SSA/CFG exporter behind `occam bin ir`.

Part of the [occam](../../README.md) workspace. MIT licensed.
