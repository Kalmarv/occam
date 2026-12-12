# JSON schemas

These `--json` outputs are versioned for tools that pin them, such as fact extractors and SMT front ends. Each output is a single JSON object.

- `schema` names the report.
- `schema_version` increases whenever a field is removed, renamed or changes meaning. Adding a field does not change the version.
- `binary` identifies the input. Every `va` in an `occam bin` report uses `binary.image_base`.

| Command | `schema` | Version |
|---|---|---|
| `occam bin index --json` | `occam.bin.index` | 1 |
| `occam bin xrefs --json` | `occam.bin.xrefs` | 1 |
| `occam bin sql --json` | `occam.bin.sql` | 1 |
| `occam bin struct-access --json` | `occam.bin.struct-access` | 1 |
| `occam bin ir --json` | `occam.bin.ir` | 1 |
| `occam spv census --json` | `occam.spv.census` | 1 |

## The `binary` object (all `occam.bin.*` reports)

| Field | Type | Meaning |
|---|---|---|
| `path` | string | The binary as given. |
| `sha256` | string | SHA-256 of the file's bytes (lowercase hex). The index is keyed by it. |
| `size` | int | File size in bytes. |
| `image_base` | int | Base for every `va` (header base, or the detected or given runtime base). |
| `layout` | `"file"` \| `"virtual"` | On-disk PE, or a memory-dumped image. |

Addresses are JSON integers: `rva` is `u32` and `va` is `u64` (below 2^53 in practice). Constants that may need 64 bits or more are hex strings.

## `occam.bin.xrefs`

The output takes one of two shapes, chosen by `target_kind`.

### `target_kind: "address"`

This shape is used when the target resolves to an address or a symbol.

| Field | Type | Meaning |
|---|---|---|
| `target`, `rva`, `va` | string, int, int | The resolved target. |
| `direction` | `"to"` \| `"from"` | References to the target (default), or from it with `--from`. |
| `total` | int | Number of matching references. |
| `complete` | bool | `xrefs.len() == total`. If false, raise `--limit`. |
| `xrefs[]` | object | See below. |
| `functions[]` | `{name, rva, va}` | The distinct functions that contain the listed code references, sorted by name. Data references (`ptr`) have no function and are not included. |

Each `xrefs[]` entry has these fields:

- `from_rva`, `from_va`
- `kind`, one of:
  - `call`, `jmp` (tail or thunk jump)
  - `icall`, `ijmp` (through a RIP-relative slot)
  - `read`, `write`, `lea`
  - `imm` (absolute VA immediate)
  - `ptr` (aligned data pointer)
- `to_rva`
- `func_rva`, the enclosing function. It is absent for data references.
- `from`, the site as `function+0xoff` (for data, the nearest symbol).
- `to`, the target label.

References to the target also include references to thunks that jump to it.

### `target_kind: "string"`

This shape is used when the target is not an address or symbol. It is matched as a string literal and reports `string`, `total_strings` and `strings[]`. Each `strings[]` entry has these fields:

- `rva`, `va`
- `enc` (`ascii` or `utf16`)
- `len`, `text`
- `xrefs[]`, as above

## `occam.bin.sql`

This is the bounded page of a read-only query over the index tables, with these fields:

- `columns[]` (string)
- `rows[][]` (JSON scalars, in column order)
- `offset`, `limit`, `returned`
- `has_more`
- `next_offset` (present when `has_more` is true)

The result is complete only when `has_more` is false. Table definitions are in `occam bin sql <bin> "SELECT sql FROM sqlite_master"`. The tables used for facts are `functions`, `ranges`, `xrefs`, `symbols`, `exports`, `imports`, `vtables`, `vtable_slots`, `rtti_types`, `rtti_cols` and `rtti_bases`.

## `occam.bin.struct-access`

`occam bin struct-access --json --reg R --depth N --deref D <bin> <fn>` follows the pointer held in `R` at entry to `fn`. The walk is linear (it does not follow the CFG) and goes through:

- register copies and stack spills
- loaded pointer fields, up to `D` levels deep
- direct calls that receive the pointer in `rcx`, `rdx`, `r8` or `r9`, up to `N` levels deep

### Report fields

| Field | Meaning |
|---|---|
| `root`, `root_rva`, `reg`, `depth`, `deref` | The query. |
| `functions[]` | The functions walked. |
| `fields[]` | One summary per distinct field. It covers every access, so it is complete even when `accesses` is truncated. Fields:<ul><li>`field`, `offset`</li><li>`widths[]`</li><li>`access[]`</li><li>`ty[]`</li><li>`count`</li><li>`values[]` (stored or compared immediates)</li><li>`vcall_slots[]`</li><li>`first_rva`</li></ul> |
| `accesses[]` | The individual accesses, up to `--limit` (all of them only when `accesses.len() == total_accesses`). |
| `total_accesses` | Number of accesses found. |
| `escapes[]` | Places where the pointer leaves the walk (see below). |
| `complete` | True when `escapes` is empty. |

### Each access

| Field | Meaning |
|---|---|
| `rva`, `va` | The instruction. |
| `func` | The site as `name+0xoff`. |
| `func_name`, `func_rva` | The enclosing function. |
| `field` | `+0x10` on the root pointer. A field reached through a loaded pointer is written `[+0x40]+0x10`. |
| `offset` | Signed byte offset within the innermost struct. |
| `width` | Bytes accessed. |
| `access` | `load`, `store` or `rmw` (read-modify-write); `addr` (address taken with `lea`); `vcall` (a virtual call through slot `vcall_slot`, with `width` 8 and `offset` 0). |
| `ty` | `int`, `float` or `vec`. |
| `value` | Immediate operand, if any. |
| `insn` | Disassembly of the instruction. |

### When the report is complete

A complete report means that, within the walked functions, every access through the tracked pointer is listed. Each `escapes[]` entry (`rva`, `va`, `func`, `kind`, `reg`, `field`, `insn`, and `target`/`target_rva` when the call or jump names a function or import slot) marks a place where that does not hold. If an escape's target is itself one of your roots, the world stays closed. `kind` is one of:

- `call_not_followed`: a direct call receives the pointer beyond `--depth`, or the call target is not a known function (for example an import).
- `indirect_call`: an indirect or virtual call receives the pointer.
- `tail_jump`: a jump to another function while the pointer is in a parameter register.
- `stored`: the pointer is written to memory other than a stack spill slot, or pushed.
- `indexed_access`: an access through `[ptr+idx*s+d]`, whose offset is not a constant.
- `function_limit`: the walk stopped at 64 functions.

The walk does not detect pointers passed as stack arguments (the fifth argument and later).

## `occam.bin.ir`

`occam bin ir --json <bin> <fn>` exports one function as typed bit-vector SSA over its CFG. The output includes the `binary` object described above.

Instructions are lifted to Ghidra's raw p-code by occam's pure-Rust SLEIGH runtime, so every operation has SLEIGH's x86-64 semantics, flags included. Lifting needs Ghidra's `x86-64.sla` from an install, but no JVM. The IR keeps p-code's definitions:

- Shifts by the bit width or more give 0, or the sign for `ashr`.
- Division by zero is undefined.
- Comparisons and boolean ops produce `bv8` values in {0, 1}.

### Values

Every value has an integer `id` that is unique in the function and a `ty`: `bvN` (N bits), `mem` (the whole byte-addressed memory, little-endian) or `none`. A value is defined exactly once, by one of the following.

| Definer | Meaning |
|---|---|
| `inputs[]` `{id, loc, ty}` | Contents of a location at function entry. `loc` is a register location or `mem`. Only entry values that are used are listed. |
| `consts[]` `{id, ty, value}` | A constant. `value` is a hex string. |
| a phi in `blocks[].phis[]` `{id, loc, ty, incoming[]}` | `incoming[]` is `{block, value}`, one per predecessor in `preds` order. |
| an op in `blocks[].ops[]` | See the op list below. |

### Locations

A location is the outermost register that contains an accessed register. For example:

- `EAX`, `AX` and `AL` live in `RAX`.
- `XMM0` lives in `ZMM0` (`bv512`).
- Each flag (`CF`, `ZF`, `SF`, `OF`, `PF`, `AF`, ...) is its own `bv8`.

SLEIGH temporaries are named `tmp_<offset>_<bytes>`. Partial reads are `extract` and partial writes are `insert`. An op's optional `loc` names the location whose new contents it is.

### Ops

Every op has `{id, op, ty, args[], va}`, where `va` is the instruction it came from. Some ops also carry `loc`, `lo`, `bytes`, `target`, `class` or `detail`.

| Op | Args | Meaning |
|---|---|---|
| `add` `sub` `mul` `udiv` `sdiv` `urem` `srem` `and` `or` `xor` | a, b | Same width as `ty`. |
| `shl` `lshr` `ashr` | a, amount | `amount` is unsigned and may have a different width. |
| `neg` `not` | a | |
| `eq` `ne` `ult` `ule` `slt` `sle` | a, b | Result `bv8` in {0, 1}. |
| `carry` `scarry` `sborrow` | a, b | Unsigned add overflow, signed add overflow, signed subtract overflow. Result `bv8`. |
| `bool_not` `bool_and` `bool_or` `bool_xor` | `bv8` in {0, 1} | |
| `zext` `sext` | a | Widen to `ty`. |
| `extract` | a | Bits `[lo, lo + width(ty))` of `a`. |
| `insert` | base, part | `base` with bits `[lo, lo + width(part))` replaced by `part`. |
| `concat` | hi, lo | `hi:lo`. |
| `popcount` `lzcount` | a | |
| `select` | c, a, b | `c != 0 ? a : b`. A `cmovcc` becomes `select(skip, old, new)`, where `skip` is the inverted condition, rather than a branch. |
| `load` | mem, addr | Reads `bytes` bytes at `addr`, little-endian. |
| `store` | mem, addr, value | Writes `bytes` bytes. `ty` is `mem` (the new memory). |
| `call` | mem, RSP, RCX, RDX, R8, R9, ZMM0..ZMM3 | Direct call to `target`. `ty` is `mem`. |
| `call_indirect` | mem, target, RSP, RCX, ... | Indirect call (`target` is described below). This op is always listed in `unsupported`. |
| `call_def` | the call | The value a call leaves in location `loc` (unconstrained). |
| `opaque` | inputs | An operation that is not modeled (see `class` below). |
| `opaque_out` | the opaque | The output value of an opaque op that also changes memory. |
| `marker` | none | A `lock`-prefix marker (`detail`: `LOCK`, `UNLOCK`, `XACQUIRE`, `XRELEASE`). It has no semantics. |

The p-code `push` of the return address before a call, and the `load` of it at `ret`, are explicit ops.

### Call model

The call model is the Win64 ABI, and it is an explicit assumption: see `abi` below.

- **Arguments.** A call reads memory, `RSP` and the parameter registers.
- **Memory.** A call writes memory: the call op is the new `mem` value.
- **Clobbered registers.** Every register location except `abi.call_preserves` gets a fresh `call_def` value. XMM6–XMM15 are treated as clobbered: their upper bits are volatile, and treating the low halves the same way is a sound over-approximation.
- **Stack pointer.** After the call, `RSP` is the value at the call op plus `abi.call_extrapop` (8).

### `target` (on `call`, `call_indirect` and `tail_call`)

`target` is `{kind, va?, name?, slot?, object?, noreturn}`. `kind` is one of:

| `kind` | Meaning |
|---|---|
| `direct` | A direct call to the function at `va`. |
| `import` | A call through the IAT slot at `va` (`name` is the import). |
| `vtable` | A call through `[[object] + slot*8]`. `object` is the value id of the object pointer. |
| `unknown` | Any other indirect call. |

`noreturn` is set for known non-returning callees, from CRT and panic names or a user signature with `noreturn`.

### Opaque `class`

`detail` names the p-code op or userop.

| `class` | Defines | Can change memory |
|---|---|---|
| `float` (any `FLOAT_*` p-code op) | its output; a pure function of its inputs | no |
| `userop` (SLEIGH `CALLOTHER`: SIMD helpers, `cpuid`, `rdtsc`, ...) | new memory; its output via `opaque_out` | yes |
| `pcode` (other p-code ops) | new memory; its output via `opaque_out` | yes |
| `space` (access to a non-RAM address space) | | yes |

### Blocks

Each block is `{id, start_va, instructions[] {va, len, text}, preds[], phis[], ops[], term, succs[] {block, back_edge, irreducible?}}`.

- **Order and dominance.** Blocks are in reverse postorder, so block 0 is the entry. Every op argument is defined earlier in the same block or in a block that dominates it. Phi operands are available at the end of their predecessor.
- **Back edges.** `back_edge` marks an edge whose target dominates its source. `irreducible` marks a retreating edge whose target does not dominate its source.
- **Loops.** `loops[]` (`{header, latches[], blocks[]}`) lists the natural loops, one per header.

### Terminators (`term.kind`)

| `term.kind` | Fields | Meaning |
|---|---|---|
| `jump` | `target` | |
| `branch` | `va`, `cond`, `then`, `else` | Goes to `then` when `cond != 0`. |
| `return` | `va`, `state` | |
| `tail_call` | `va`, `target`, `state` | A jump to another function, including conditional ones through a stub block. |
| `indirect` | `va`, `target`, `text`, `state` | An unresolved `jmp reg/[mem]` (switch table or tail call). It is listed in `unsupported`. |
| `noreturn` | `va`, `call` | The block ends in a call that does not return. |
| `unsupported` | `va`, `text`, `reason` | The instruction could not be decoded or lifted. Nothing after it is modeled. |

`state` maps location names to the values they hold at the exit. It covers `mem`, `RAX`, `ZMM0` and every location in `call_preserves`.

### `unsupported[]`

Each entry is `{va, text, kind, detail, value?, block}`, where `kind` is one of:

- `float`
- `userop`
- `pcode`
- `space`
- `indirect_call`
- `indirect_jump`
- `undecodable`

Every operation the IR does not model exactly appears here, with the instruction and its value or terminator. Nothing is dropped or approximated silently.

### Function, ABI and run metadata

- `function`: `{name, entry_va, end_va, ranges[[start, end)]}`.
- `abi`: these fields:
  - `convention` (`win64`)
  - `params[]` and `float_params[]`, each `{reg, loc, lo, width}`
  - `stack_args_offset` (0x28 from entry `RSP`)
  - `returns[]`
  - `call_preserves[]`
  - `call_extrapop`
- `semantics`: `{lifter: "ghidra-sleigh", language, endian, dead_values_removed}`.
- `stats`: counts of instructions, p-code ops, blocks, values, phis, ops and unsupported entries.

### Simplification and dead values

Copies are folded into their sources, and trivial phis are removed. The following exact rewrites are applied:

- constant folding up to 64 bits
- `extract` of an `insert`, `zext` or `concat`
- `extract` of an `extract`

Pure values that nothing uses are dropped. This includes most flag computations. Pass `--keep-dead` to keep them. Loads, stores, calls, opaque ops and markers are always kept.

## `occam.spv.census`

`shaders[]` has one entry per module, with these fields:

- `path`
- `sha256`
- `size_bytes`, `word_count`, `instruction_count`
- `version_major`, `version_minor`, `generator`, `bound`
- `entry_points[]`: `{execution_model, stage, name}`
- `capabilities[]`, `extensions[]`
- `descriptor_bindings[]`: `{set, binding, storage_class, kind}`
- `indicators` (counts of calls, loops, branches, phis, atomics, image ops, barriers, BDA ops and variables by storage class)
- `opcodes[]`: `{opcode, name, count}`
