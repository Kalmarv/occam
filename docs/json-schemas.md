# JSON schemas

These `--json` outputs are versioned for tools that pin them, such as fact extractors and SMT front ends. Each output is a single JSON object.

- `schema` names the report.
- `schema_version` increases whenever a field is removed, renamed or changes meaning. Adding a field does not change the version.
- `binary` identifies the input. Every `va` in an `occam bin` report uses `binary.image_base`.

| Command | `schema` | Version |
|---|---|---|
| `occam bin index --json` | `occam.bin.index` | 1 |
| `occam bin xrefs --json` | `occam.bin.xrefs` | 2 |
| `occam bin sql --json` | `occam.bin.sql` | 1 |
| `occam bin struct-access --json` | `occam.bin.struct-access` | 1 |
| `occam bin struct-layout --json` | `occam.bin.struct-layout` | 1 |
| `occam bin ir --json` | `occam.bin.ir` | 3 |
| `occam bin trace --json` | `occam.bin.trace` | 1 |
| `occam bin icall --json` | `occam.bin.icall` | 1 |
| `occam bin vcalls --json` | `occam.bin.vcalls` | 2 |
| `occam bin deps --json` | `occam.bin.deps` | 2 |
| `occam bin deps --json` (several targets) | `occam.bin.deps-batch` | 2 |
| `occam bin impact --json` | `occam.bin.impact` | 3 |
| `occam bin reachable --json` | `occam.bin.reachable` | 1 |
| `occam bin field-scan --json` | `occam.bin.field-scan` | 1 |
| `occam bin vcall-sources --json` | `occam.bin.vcall-sources` | 1 |
| `occam bin rtti <addr> --json` | `occam.bin.rtti-at` | 1 |
| `occam bin ptrs --json` | `occam.bin.ptrs` | 1 |
| `occam bin reads --json` | `occam.bin.reads` | 2 |
| `occam bin flow --json` | `occam.bin.flow` | 2 |
| `occam bin call-args --json` | `occam.bin.call-args` | 2 |
| `occam bin hash --json` | `occam.bin.hash` | 1 |
| `occam bin split-imports --json` | `occam.bin.split-imports` | 2 |
| `occam bin analyze --json` | `occam.bin.analyze` | 1 |
| `occam bin clusters --json` | `occam.bin.clusters` | 1 |
| `occam bin couplings --json` | `occam.bin.couplings` | 1 |
| `occam bin seams --json` | `occam.bin.seams` | 1 |
| `occam spv census --json` | `occam.spv.census` | 1 |
| `occam spv sass-audit --json` | `occam.spv.sass-audit` | 1 |

## The `binary` object (all `occam.bin.*` reports)

| Field | Type | Meaning |
|---|---|---|
| `path` | string | The binary as given. |
| `sha256` | string | SHA-256 of the file's bytes (lowercase hex). The index is keyed by it. |
| `size` | int | File size in bytes. |
| `image_base` | int | Base for every `va` (header base, or the detected or given runtime base). |
| `layout` | `"file"` \| `"virtual"` | On-disk PE, or a memory-dumped image. |

Addresses are JSON integers: `rva` is `u32` and `va` is `u64` (below 2^53 in practice). Constants that may need 64 bits or more are hex strings. Text output prints every address as lowercase, unpadded `0x...` (`0x1ba7eb2`, as `printf('0x%x', rva)` in `bin sql` gives), with columns padded by spaces.

## Row limits (every `occam bin` command with `--limit`)

`--limit N` caps the rows a command lists; `--limit 0` and `--all` list every row (never none). When the cap leaves rows out, text output prints only rows on stdout and `TRUNCATED: showing N of M <rows> (pass --all or --limit 0 for all)` on stderr. `--json` reports the cap on its main list:

| Field | Meaning |
|---|---|
| `shown` | Rows in the main list. |
| `total` | Rows before `--limit`. |
| `truncated` | `--limit` left rows out: `shown < total`, or, where a report lists more than one capped list, any of them. |

The main list of each command, and where the fields differ:

| Command | Main list (`shown` of `total`) | Notes |
|---|---|---|
| `xrefs` | `xrefs[]` | String targets: `shown` strings of `total_strings`. |
| `const` | `functions[]` of `function_count` | `total` counts uses. |
| `sql` | rows | `truncated` and `returned`, no total. |
| `strings` | `strings[]` | `total` counts every match; `truncated` when rows past `--offset` were left out. |
| `rtti` (no address) | `classes[]` | |
| `struct-access` | `accesses[]` of `total_accesses` | `escapes[]` is never cut in JSON. |
| `icall` | `targets[]` of `total_targets` | `--vtables` and `--installs` cut each target separately (0 lists none). |
| `vcalls` | `sites[]` of `total` | `total` is `total_sites` without a filter, the sites it keeps with one. `truncated` also when `targets[]` is shorter than `total_targets`. |
| `deps` | (none) | JSON lists every finding; `--limit` cuts text output only. |
| `field-scan` | `matches[]` | |
| `hash` | `names[]` | `total` counts the names listable (every given name, only those found with `--found`, plus the strings found with `--strings`). `--limit` also cuts `table.unmatched[]` (`unmatched_total`). |
| `vcall-sources` | `calls[]` | |
| `impact` | `globals[]` | `--reads` cuts each global's reads (`total_reads`); `completeness` sites are cut at `--limit` too (each kind has its `count`). |
| `reads` | `reads[]` of `total_reads` | Getter `callers[]` are cut at `--limit` too (`total_callers`). |
| `flow` | sites over every node (`sites[]` of `total_sites`) | |
| `split-imports` | entries over every callee (`entries[]` of `total_entries`) | `truncated` also when `completeness` sites were cut. |
| `clusters` | `clusters[]` | |
| `couplings` | `couplings[]` | `truncated` also when `locks[]` is shorter than `total_locks`. |
| `seams` | `shown` = gates plus pure roots | No exact total (`total_gates` counts candidates); `truncated` when a gate or pure root that qualifies was left out, or may have been, as only the best `4 × --limit` candidates are measured. `--all` measures every candidate. |
| `sym --find` | `symbols[]` | Object `{query, symbols[], shown, total, truncated}` (unversioned). |
| `scan` | `hits[]` | Object `{pattern, hits[], shown, total, truncated}` (unversioned); every match is counted. |

## `occam.bin.xrefs`

The output takes one of two shapes, chosen by `target_kind`.

### `target_kind: "address"`

This shape is used when the target resolves to an address or a symbol.

| Field | Type | Meaning |
|---|---|---|
| `target`, `rva`, `va` | string, int, int | The resolved target. |
| `direction` | `"to"` \| `"from"` | References to the target (default), or from it with `--from`. |
| `total` | int | Number of matching references. |
| `shown` | int | `xrefs.len()`. |
| `truncated` | bool | `shown < total`: `--limit` (default 50) cut the list. `--limit 0` or `--all` lists every reference. |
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
  - `getter` (with `--through-getters`: a call or tail jump to a getter of the target, listed after the others)
- `to_rva`
- `func_rva`, the enclosing function. It is absent for data references.
- `from`, the site as `function+0xoff` (for data, the nearest symbol).
- `to`, the target label.
- `base`, on `getter` references: `GETTER() = PATH`, what the getter returns (see `occam.bin.reads`). With `--via-base` or `--base`, on references the index does not hold (listed after the others, also `read`, `write` or `read_write`): the address the register holding the pointer held, plus the displacement (`&DAT_x+0x8` after `lea rcx, [DAT_x]`, in the function or a callee it passed the address to; for an indexed access, the start of the array), or `[label]` for a wider direct access that starts below the target.
- `access`, with `--via-base` or `--base`: `field` for an access at a fixed offset from `base`, or `indexed` for an element of an array of records starting at `base` that covers the target for some index: `[rcx+rax*8+0x10]`, `[rdx+rcx+0xc]` with either register holding the address, or a pointer computed from those (`lea rdx, [r10+rdx+8]`, `add rdx, rax`, a pointer stepped through the array in a loop). An indexed access counts when the array starts within the `--via-base` reach below the target, at `--base`, or, without `--base`, at the nearest global below the target whose address code takes (however far) when its stride is known (more than 1) and no address between them is taken (`lea`, an absolute immediate, a data pointer: another object starts there): `[rcx+rax+0x40]` after `imul rax, rax, 0x11e50`, `[r9+rax*8+0x1a0]`.
- `stride`, on `indexed` references: the bytes between elements. It is the index's scale times what the index is known to be a multiple of (`imul rdx, rdx, 0x58`, `shl rax, 4`, `lea rax, [rcx+rcx*2]`, a loop step, kept through `movsxd`/`cdqe`/`mov r32, r32`), and 1 when nothing is known.
- `element`, on `indexed` references: which element, counted from 0 at `base`, covers the target.

References to the target also include references to thunks that jump to it.

### `target_kind: "string"`

This shape is used when the target is not an address or symbol. It is matched as a string literal and reports `string`, `total_strings`, `shown` (strings listed: up to 20, all with `--all`), `truncated` (fewer strings listed than `total_strings`, or fewer references than some string has) and `strings[]`. Each `strings[]` entry has these fields:

- `rva`, `va`
- `enc` (`ascii` or `utf16`)
- `len`, `text`
- `xrefs[]`, as above, up to `--limit` per string
- `xref_count`, every reference to the string

Version 2 replaced `complete` with `shown` and `truncated`, and added them and `xref_count` to the string shape.

## `occam.bin.sql`

This is the bounded page of a read-only query over the index tables, with these fields:

- `columns[]` (string)
- `rows[][]` (JSON scalars, in column order)
- `offset`, `limit` (0 with `--limit 0` or `--all`: no limit), `returned`
- `has_more`, and `truncated` (the same: more rows exist past this page; the total is not counted)
- `next_offset` (present when `has_more` is true)

The result is complete only when `has_more` is false. Text output (the table, `--jsonl`, and `--plain`: tab-separated rows without a header, every row unless `--limit` is given) says `TRUNCATED: ...` on stderr when rows were left out. Table definitions are in `occam bin sql <bin> "SELECT sql FROM sqlite_master"`. The tables used for facts are `functions`, `ranges`, `xrefs`, `symbols`, `exports`, `imports`, `vtables`, `vtable_slots`, `vtable_installs`, `icalls`, `jump_tables`, `rtti_types`, `rtti_cols` and `rtti_bases`.

Index schema 4 added these:

- `vtables.source` is `rtti` (found through an RTTI complete-object locator) or `stripped`. A stripped vtable is a read-only table of function entries whose address a function loads with `lea` and then stores into an object (`mov [base+disp], reg`) within 8 instructions. It ends at the next install target, RTTI vtable or code reference. Stripped vtables get `vftable_<va>` symbols.
- `vtable_installs(vtable_rva, rva, func_rva, base, disp)` lists each such store: the instruction, its function, and the object operand.
- `icalls(rva, func_rva, kind, form, base, idx, scale, disp)` lists each `call`/`jmp` through a register or memory operand. `kind` is `call` or `jmp`, and `form` is `mem` or `reg`. Windows x64 guard dispatch adds `dispatch_mem` for a traced slot load and `dispatch_reg` for an unresolved RAX target. The original transfer remains in `xrefs`.
- `jump_tables(jmp_rva, func_rva, table_rva, entries, entry_size, base, bounded, index_table_rva)` lists each decoded switch. `base` is `image` (entries are RVAs), `table` (entries are relative to the table) or `absolute`. `bounded` is 1 when a bounds check fixed `entries`. An unbounded table ends at the first entry that is not code in its function, at the next table, or after 512 entries, so it may miss cases. A bounded table whose entries run into another table or function is cut there and counts as unbounded. `index_table_rva` is MSVC's byte index table if there is one. Each case is also an `xrefs` row with kind `case` from the jump.
- `strings` skips 4-byte float constants that are read as floats, and text inside switch tables.

## `occam.bin.struct-access`

`occam bin struct-access --json --reg R --depth N --deref D <bin> <fn>` follows the pointer held in `R` at entry to `fn`. The walk follows the function's control flow over its decoded code: the state at each block start is the union of the states on the edges into it, so a register killed on one path stays tracked on another. It goes through:

- register copies and stack spills
- loaded pointer fields, up to `D` levels deep. A pointer loaded one level deeper is still tracked: any access through it is a `deref_limit` escape.
- direct calls that receive the pointer in `rcx`, `rdx`, `r8` or `r9`, up to `N` levels deep
- thunks: a function that is a single jump is followed to its target function without using a call level. A thunk into an import or a non-function is a `tail_jump` escape.

`fn` names a function entry, or an address inside a function: the walk then starts at that address with the pointer in `R` (`root_rva` is the address).

The walk decodes `[start, end)` of the start's code range. `ret` and unconditional jumps do not fall through. A switch jump (`jmp reg`, `jmp [table+idx*s]`) may reach any block of that code. A branch to code of the same function outside that window (before the start, or another chunk), taken while the pointer is live, is an escape. So is a switch jump that ends the decoded code. Code the walk does not see with the pointer therefore never goes unreported.

### Report fields

| Field | Meaning |
|---|---|
| `root`, `root_rva`, `reg`, `depth`, `deref` | The query. |
| `functions[]` | The functions walked. |
| `fields[]` | One summary per distinct field. It covers every access, so it is complete even when `accesses` is truncated. Fields:<ul><li>`field`, `offset`</li><li>`widths[]`</li><li>`access[]`</li><li>`ty[]`</li><li>`count`</li><li>`values[]` (stored or compared immediates)</li><li>`vcall_slots[]`</li><li>`first_rva`</li></ul> |
| `accesses[]` | The individual accesses, up to `--limit` (default 200; 0 or `--all`: every one). |
| `total_accesses` | Number of accesses found. |
| `shown`, `total`, `truncated` | `accesses.len()`, `total_accesses`, and whether `--limit` cut `accesses`. |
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
- `stack_argument`: a call can receive the pointer on the stack: a copy written to `[rsp+0x20]` or above (inside the frame) since the previous call, which is a fifth or later argument or a local whose address is passed. The walk does not follow it into the callee.
- `indirect_call`: an indirect or virtual call receives the pointer.
- `tail_jump`: control leaves the function while the pointer is in a parameter register: a jump to another function, a thunk into an import or a non-function, or `jmp [reg+disp]` / `jmp [rip+slot]` (a tail call through memory). `jmp reg` and `jmp [table+idx*s]` count as switch dispatch inside the function.
- `stored`: the pointer is written to memory other than a stack spill slot, or pushed.
- `indexed_access`: an access through `[ptr+idx*s+d]`, whose offset is not a constant.
- `function_limit`: the walk stopped at 64 functions.
- `deref_limit`: a pointer loaded from a field `--deref` levels deep is dereferenced; raise `--deref` to follow it.
- `mid_function_entry`: a branch, with the pointer live, to code before the walk's start (when the walk starts inside a function).
- `chunk_not_walked`: a branch, with the pointer live, into another code range (chunk) of the function.
- `indirect_jump`: a switch jump, with the pointer live, that ends the function's decoded code, so its cases are not walked.
- `alias_merge`: a register or stack slot may hold either of two different tracked pointers: after a 64-bit `cmov`, or where two paths join. The walk follows one and reports the other.
- `untracked_op`: an instruction computes with the pointer in a way the walk does not follow (anything but `mov`, `cmov`, `xchg`, `lea`, `add`/`sub` by a constant, `cmp`, `test`, `push`/`pop` and memory operands), for example `and`, `imul` or `movq` to an XMM register. Reads of the low 32 bits or less are not uses of the pointer.
- `string_op`: a string instruction (`stos`, `movs`, ...) addresses memory through the pointer, or stores it.
- `returned`: a followed callee returns the pointer (in `rax`) to its caller, which does not track it.
- `stack_unknown`: RSP changes by an amount the walk cannot compute (`and rsp, -16`, `sub rsp, rax`, or paths that disagree) while a copy of the pointer is spilled.

The pointer is followed through `mov`, `cmovcc` and `xchg`, from registers, fields and stack slots, and through `add`/`sub` by a constant, which move it within the object. A 64-bit `cmov` whose source is not tracked keeps the destination's pointer, since the move may not happen. Stack slots are keyed by their offset from RSP at the function's entry, so a spill to the home space before the prologue and its reload after `sub rsp` match; `[rbp+d]` is a slot only after `mov rbp, rsp` or `lea rbp, [rsp+d]`. A conditional jump to another function and `rex.w jmp reg` are tail jumps. In a function with a switch dispatch (`jmp reg`), any instruction may be a case. An instruction that overwrites only the low byte or word of a register holding the pointer drops it without an escape.

## `occam.bin.struct-layout`

`occam bin struct-layout --json <bin>` runs the struct-access walk from every place an object is reached and merges the results into one field map. Exactly one root is given:

| Root | Walks |
|---|---|
| `--global G` | `G` is a pointer variable (a singleton). Every function that reads `G` is walked from each `mov r64, [rip+G]`, in all of its chunks. |
| `--rtti CLASS` | Every method in the class's vtables, with `this` in `rcx`. A secondary vtable at offset `o` walks with `this` = object + `o`, so offsets are relative to the full object. `CLASS` is an exact demangled or mangled name, or a substring matching one class. |
| `--root-fn F[:reg]` | The pointer in `reg` (default `rcx`) on entry to `F`, or at `F` when it is an address inside a function. |

`--depth` (default 1), `--deref` (default 1) and `--max-functions` (default 256, per walk) bound each walk as in struct-access.

| Field | Meaning |
|---|---|
| `root_kind` | `global`, `rtti` or `root_fn`. |
| `root`, `root_rva`, `reg` | The global, class (`root_rva` is its type descriptor) or function, and the register for `rtti`/`root_fn`. |
| `depth`, `deref` | The query. |
| `walks[]` | One per start: `{func, func_rva, reg?, bias, origin, vtable_rva?, slot?, accesses, escapes}`. `origin` is `global_load`, `vtable_slot` or `root_fn`. `reg` is absent for `global_load`. |
| `functions[]` | Every function walked. |
| `fields[]` | One entry per `(path, offset, width)`, sorted. See below. |
| `total_accesses` | Distinct accesses (the same instruction reached by several walks counts once). |
| `escapes[]` | The struct-access escapes of every walk, deduplicated. |
| `unresolved[]` | Code that may reach the object without being walked: `{kind, rva, va, at, detail}`. `kind` is `virtual_dispatch` (every vtable of an `rtti` root, or a vtable holding the `root_fn`) or `address_taken` (a `lea`, data pointer or immediate referencing the global or the root function). |
| `references[]` | Hand-overs that are not readers: `{kind, rva, va, at}`. `kind` is `global_write` (the stored object comes from the writer) or `direct_call` (a caller of the root function). |
| `complete` | `escapes` and `unresolved` are both empty: every access to the object from the walked code is in `fields`. An `rtti` root is never complete, because virtual callers are unknown. |

Each `fields[]` entry:

| Field | Meaning |
|---|---|
| `field`, `path[]`, `offset` | `+0x10` on the object; `[+0x40]+0x10` through the pointer loaded from `+0x40` (`path` `[64]`, `offset` 16). |
| `width` | Bytes accessed; 0 for `addr`, 8 for `vcall`. |
| `ty[]` | `int`, `float`, `vec`. |
| `loads[]`, `stores[]`, `rmw[]`, `addr[]`, `vcalls[]` | The functions with each kind of access, by name. |
| `const_writes[]` | Immediates stored to the field. |
| `const_operands[]` | Immediates compared or combined with it (`cmp`, `test`, `add`, ...). |
| `vcall_slots[]` | Virtual call slots through a vtable pointer at this field. |
| `sites[]` | VAs of every access instruction. |

## `occam.bin.ir`

`occam bin ir --json [--inline-depth N] [--unroll-loops N] [--slice-ret | --slice-store ADDR[:BYTES]] <bin> <fn>` exports one function as typed SSA over its CFG: bit vectors, IEEE-754 floats and memory. The output includes the `binary` object described above.

Version 3 added the `switch` terminator. A `jmp reg` whose table is in the index's `jump_tables` with a known bound (`bounded`) now continues into its cases instead of ending in `indirect`, which remains for unresolved jumps.

Version 2 changed these meanings from version 1:

- Scalar and packed SSE arithmetic on binary32/binary64 lanes is typed `f32`/`f64` ops instead of opaque `float` nodes.
- `tail_call` and `indirect` exit states also hold the parameter registers.
- Blocks carry `ctx`, and the report has `inlining` (and `slice` when sliced).

Instructions are lifted to Ghidra's raw p-code by occam's pure-Rust SLEIGH runtime, so every operation has SLEIGH's x86-64 semantics, flags included. Lifting needs Ghidra's `x86-64.sla` from an install, but no JVM. The IR keeps p-code's definitions:

- Shifts by the bit width or more give 0, or the sign for `ashr`.
- Division by zero is undefined.
- Comparisons and boolean ops produce `bv8` values in {0, 1}.

### Values

Every value has an integer `id` that is unique in the function and a `ty`: `bvN` (N bits), `f16`/`f32`/`f64` (IEEE-754 binary16/binary32/binary64), `mem` (the whole byte-addressed memory, little-endian) or `none`. A value is defined exactly once, by one of the following.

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

Every op has `{id, op, ty, args[], va}`, where `va` is the instruction it came from. Some ops also carry `loc`, `lo`, `bytes`, `target`, `class`, `detail` or `pred`.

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

### Float ops

Registers hold bits, so float ops read through `bitcast` and write back through `bitcast`. A `bitcast` of a `bitcast` back to the original type is folded away, so chained float ops take each other's results directly.

| Op | Args | Meaning |
|---|---|---|
| `bitcast` | a | Reinterpret: `bv16` and `f16`, `bv32` and `f32`, or `bv64` and `f64`. |
| `fadd` `fsub` `fmul` `fdiv` | a, b | IEEE-754 with the rounding in `semantics.float`. |
| `fsqrt` `fneg` `fabs` | a | |
| `fma` | a, b, c | `a*b + c` rounded once. |
| `frsqrte` `frcpe` | a (`f32`) | Approximations of `1/sqrt(a)` and `1/a` with relative error at most 1.5*2^-12 (`rsqrtps`, `rcpps`). The exact bits are implementation-defined and differ between CPU vendors, so each is also an `fp_approx` entry in `unsupported`, one per lane, whose `value` is the op. |
| `fcmp` | a, b | Result `bv8` in {0, 1}. `pred` is `oeq`, `une`, `olt`, `ole` (ordered compares are false on NaN, `une` is true), or `uno` (either is NaN; `isnan(a)` is `fcmp uno a, a`). |
| `sitofp` | a (`bvN`) | Signed integer to `ty`, rounded. |
| `fptosi` | a | Truncate toward zero to `ty` (`bvN`). NaN or out of range gives the integer indefinite (only the sign bit set), as x86 does. |
| `fpext` `fptrunc` | a | Widen (exact) or narrow (rounded) between `f16`, `f32` and `f64`. A `fptrunc` may carry `pred`, its rounding mode: `rne`, `rtn` (toward -inf), `rtp` (toward +inf) or `rtz` (toward zero); without `pred` it rounds as `semantics.float` says. |
| `fceil` `ffloor` `ftrunc` `froundeven` | a | Round to an integral value in the same format: toward +inf, toward -inf, toward zero, to nearest with ties to even. |
| `fround` | a | Round to integral, ties away from zero (p-code's `FLOAT_ROUND`). No x86-64 SSE instruction is known to round this way, so every `fround` is also an `fp_rounding` entry in `unsupported`. |

Converts that round by MXCSR (`cvtss2si`, `cvtsd2si`, `cvtps2dq`, `cvtpd2dq` and their VEX forms) are `fptosi(froundeven(x))`. SLEIGH writes either `FLOAT_ROUND` (ties away from zero) or a bare truncation for these instructions. The `cvtt*` forms are `fptosi`.

`ucomiss`/`comiss` set `PF = uno`, `ZF = PF or oeq` and `CF = PF or olt`. `minss`/`maxss`/`minsd`/`maxsd` are `select(fcmp olt, ...)`, which is exactly x86's operand order: a NaN in either operand returns the second operand. There are no `fmin`/`fmax` ops, because IEEE `minNum` differs from x86.

The FMA instructions (`vfmadd*`, `vfmsub*`, `vfnmadd*`, `vfnmsub*`, scalar and packed) are one `fma` per lane, not `fmul` then `fadd`: the product is not rounded. The subtracting and negated forms negate an operand with `fneg` first, which is exact (`a*b - c` is `fma(a, b, fneg c)`, `-(a*b) + c` is `fma(fneg a, b, c)`).

### Vector userops

SLEIGH lifts many SSE/AVX/AVX2/F16C/AES instructions as userops (`CALLOTHER`). These are lowered lane by lane to the ops above:

- **Floats.** Float lanes go through `bitcast`.
- **Scalar forms** (`ss`/`sd`) compute lane 0 and keep the first source's upper lanes.
- **VEX forms** zero the register above the result.
- **GPR results.** A 32-bit GPR result is zero-extended.
- **256-bit forms** of the per-block instructions (shuffles, unpacks, packs, horizontal ops, byte shifts, `pshufb`, `palignr`) work on each 128-bit block.

| Instructions (with and without the `v` prefix) | Lowering |
|---|---|
| `add`, `sub`, `mul`, `div`, `sqrt` with `ps`, `pd`, `ss`, `sd` | `fadd`, `fsub`, `fmul`, `fdiv`, `fsqrt` per lane. |
| `min`, `max` with `ps`, `pd`, `ss`, `sd` | `select(fcmp olt, ...)`, as above. |
| `rsqrtps`, `rsqrtss`, `rcpps`, `rcpss` | `frsqrte`, `frcpe`. |
| `cmpps`, `cmppd`, `cmpss`, `cmpsd` | Each lane is all ones or zero, by a `select` on the imm8 predicate, built from `fcmp` and the `bool_*` ops. VEX reads imm8 bits 0-3 (bit 4 only picks a signalling or quiet compare, which nothing observes). The legacy encoding reads bits 0-2. |
| `roundps`, `roundpd`, `roundss`, `roundsd` | imm8 bits 0-1 pick `froundeven`, `ffloor`, `fceil` or `ftrunc`. With bit 2 set the mode is MXCSR's, which `semantics.float` fixes to `froundeven`. Bit 3 (suppress inexact) changes no result. |
| `haddps`, `haddpd`, `hsubps`, `hsubpd`, `phaddw`, `phaddd`, `phsubw`, `phsubd`, `addsubps`, `addsubpd` | Pairwise per block: the first source's pairs, then the second's. |
| `blendps`, `blendpd`, `pblendw`, `pblendd` (imm8); `blendvps`, `blendvpd`, `pblendvb` (the mask lane's sign) | `select` per lane. |
| `shufps`, `shufpd`, `pshufd`, `pshufhw`, `pshuflw`, `permilps`, `permilpd` (imm8 and vector control), `permq`, `permpd`, `permd`, `permps`, `perm2f128`, `perm2i128`, `movshdup`, `movsldup`, `movlhps`, `movhlps`, `unpck*`, `punpck*`, `insertps`, `extractps`, `pinsrb`, `pinsrw`, `movlps`, `movhps`, `movlpd`, `movhpd`, `movntps`, `movntpd`, `movntdq` | Lane moves with `extract`, `concat` and `zext`. An index taken from a vector is a `select` chain. |
| `pshufb` | Per byte: the 128-bit block `lshr` by `(index & 15) * 8`, or zero when bit 7 of the index is set. |
| `palignr`, `pslldq`, `psrldq` | Shifts of the 128-bit block (of the two blocks' concatenation for `palignr`). |
| `padd*`, `psub*` (wrapping and saturating), `pmin*`, `pmax*`, `pabs*`, `psign*`, `pcmpeq*`, `pcmpgt*`, `pand`, `por`, `pxor`, `pandn`, `pmulld`, `pmullw`, `pmulhw`, `pmulhuw`, `pmuludq`, `pmuldq`, `pmaddwd`, `psadbw`, `packsswb`, `packssdw`, `packuswb`, `packusdw`, `phminposuw`, `pmovsx*`, `pmovzx*` | Bit-vector ops per lane. |
| `psll*`, `psrl*`, `psra*` (count from imm8 or a vector's low qword), `psllv*`, `psrlv*`, `psrav*` | `shl`, `lshr`, `ashr` per lane. A count of at least the lane width gives 0, or the sign for `psra*`. |
| `movmskps`, `movmskpd` | The lanes' sign bits, packed into the GPR. |
| `dpps`, `dppd` | Per block: imm8 bits 4-7 (`dppd`: 4-5) pick the products (a skipped one is +0), summed as `(p0 + p1) + (p2 + p3)`; bits 0-3 pick the lanes that get the sum (the others are +0). |
| `pavgb`, `pavgw`, `pmulhrsw`, `pmaddubsw` | `(a + b + 1) >> 1` unsigned; `((a * b >> 14) + 1) >> 1` signed; unsigned bytes of the first source times signed bytes of the second, pairs added with signed saturation. |
| `maskmovps`, `maskmovpd`, `pmaskmovd`, `pmaskmovq` | Load form: masked-off lanes are zero. Store form: SLEIGH stores every lane, so a masked-off lane stores a `load` of its old bytes. The stored values are equal, but the IR reads bytes that the instruction does not touch, and it does not model the instruction's fault suppression. |
| `cvtdq2ps`, `cvtdq2pd` | `sitofp`. |
| `cvtps2pd`, `cvtpd2ps` | `fpext`, `fptrunc`. |
| `cvtps2dq`, `cvtpd2dq`, `cvttps2dq`, `cvttpd2dq` | `fptosi(froundeven(x))` (rounding by MXCSR), `fptosi`. |
| `cvtph2ps`, `cvtps2ph` | `fpext` from `f16`; `fptrunc` to `f16`, with `pred` from imm8 bits 0-1 unless bit 2 picks MXCSR. |
| `aesenc`, `aesenclast`, `aesdec`, `aesdeclast`, `aesimc`, `aeskeygenassist` | One op each, named after the instruction (see below). |

The AES ops are `bv128` and give exactly the instruction's result as Intel's SDM defines it:

| Op | Args | Meaning |
|---|---|---|
| `aesenc` | state, key | One encryption round: ShiftRows, SubBytes, MixColumns, then xor `key`. |
| `aesenclast` | state, key | The last round: ShiftRows, SubBytes, xor `key`. |
| `aesdec` | state, key | One decryption round: InvShiftRows, InvSubBytes, InvMixColumns, then xor `key`. |
| `aesdeclast` | state, key | The last decryption round: InvShiftRows, InvSubBytes, xor `key`. |
| `aesimc` | a | InvMixColumns. |
| `aeskeygenassist` | a, imm (`bv8`) | With `X1` and `X3` the dwords 1 and 3 of `a`: `[SubWord(X1), RotWord(SubWord(X1)) xor imm, SubWord(X3), RotWord(SubWord(X3)) xor imm]`. |

Other userops stay `opaque` with a `userop` entry in `unsupported`. These are system instructions such as `cpuid`, `int`, `xgetbv` and `clwb`, plus `ldmxcsr`/`stmxcsr`, which change or read the float environment that `semantics.float` fixes. `crates/occam-decomp/tests/simd.rs` runs each lowering on the CPU and on its IR with the same random inputs, and checks that the results match. `crates/occam-decomp/tests/cpu_diff.rs` does the same for every legacy and VEX form, lowered or lifted by SLEIGH as plain p-code, and lists the forms that differ from the CPU today.

### Corrections to SLEIGH's p-code

The differential test also runs instructions that SLEIGH lifts inline, and these do not match the CPU in Ghidra's x86-64 spec. The IR replaces their p-code with the instruction's semantics:

| Instructions | SLEIGH's p-code |
|---|---|
| `vpinsrd` | Writes the dword to every lane (imm8 = 0) or to none. |
| `vaddss`, `vsubss`, `vmulss`, `vaddsd`, `vsubsd`, `vmulsd` | Zeroes the destination above lane 0 instead of keeping the first source's upper lanes. |
| `vsqrtss`, `vsqrtsd` | As above, with the two sources swapped. |
| legacy `psrad xmm, xmm/m128` | Shifts by the count's low dword instead of its low qword. |
| `cvtss2si`, `cvtsd2si`, `cvtps2dq`, `cvtpd2dq` | Rounds ties away from zero, or truncates (see the float ops). |
| legacy `extractps m32, xmm, imm8` | Stores 8 bytes. |
| `vcvtps2ph m64, xmm, imm8` | Loads the destination and never stores the result. |
| `vpextrw`/`pextrw r32, xmm, imm8` (0F3A 15) | The VEX form writes the register named by ModRM.reg instead of ModRM.rm. |
| `lzcnt r, r` with one register | Sets CF from the count it just wrote instead of the source. |
| `shr`, `shrd` by imm8 or CL | Clears OF for count 1, where the CPU sets it, and changes OF for count 0, where the CPU leaves it. |

Three corrections apply to every instruction:

- A write to a 32-bit general register zero-extends into the 64-bit register. SLEIGH leaves the upper half for some instructions, such as `vcvttss2si r32`, `vcvtss2si r32` and `xchg r32, m32`.
- A VEX instruction with an XMM or YMM destination zeroes the ZMM register above it. SLEIGH stops at bit 255, or at bit 127 for `vinserti128` and the VEX AES instructions.
- With the 0x67 prefix, the 32-bit address is zero-extended to 64 bits. SLEIGH sign-extends it.

Every userop lowering must produce exactly SLEIGH's output width (after the zero-extensions above); one that does not stays an opaque userop. `validate` checks operand and result types of every documented op, and that each location has one type across inputs, phis, op results and exit states. AF is not modeled by SLEIGH: no instruction updates it, so its value at an exit is its value at entry. A flag the SDM leaves undefined (OF after a shift or rotate by more than 1, the flags after `div`) gets SLEIGH's value, which a given CPU may not produce: Intel and AMD differ there, so a proof must not depend on it.

The replacements take memory operands in every form, including a constant address (`[rip + d]`), which SLEIGH reads as a `ram` varnode rather than through a `LOAD`.

`semantics.float` states the environment every float op assumes:

| Field | Value | Meaning |
|---|---|---|
| `rounding` | `rne` | Round to nearest, ties to even (MXCSR.RC = 0). |
| `denormals` | `ieee` | Denormals are kept (MXCSR.FTZ = DAZ = 0). |
| `nan` | `unspecified_payload` | A NaN result is some quiet NaN; its sign and payload are not modeled. |
| `fptosi_invalid` | `integer_indefinite` | See `fptosi`. |
| `exception_flags` | false | MXCSR exception flags are not updated. |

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
| `float` (a `FLOAT_*` p-code op on a format other than binary32/binary64, such as x87's 80-bit) | its output; a pure function of its inputs | no |
| `userop` (SLEIGH `CALLOTHER` not lowered as a vector userop: `cpuid`, `rdtsc`, `int`, `ldmxcsr`, ...) | new memory; its output via `opaque_out` | yes |
| `pcode` (other p-code ops) | new memory; its output via `opaque_out` | yes |
| `space` (access to a non-RAM address space) | | yes |

### Blocks

Each block is `{id, ctx, start_va, instructions[] {va, len, text}, preds[], phis[], ops[], term, succs[] {block, back_edge, irreducible?}, iteration?}`. `ctx` is the inlining context (0 for the function itself). `iteration` is only present with `--unroll-loops`.

- **Order and dominance.** Blocks are in reverse postorder, so block 0 is the entry. Block 0 has no predecessors: when a branch targets the first instruction (a loop at the entry, or `rep stos`), block 0 is an empty block that jumps to it. Every op argument is defined earlier in the same block or in a block that dominates it. Phi operands are available at the end of their predecessor.
- **Back edges.** `back_edge` marks an edge whose target dominates its source. `irreducible` marks a retreating edge whose target does not dominate its source.
- **Loops.** `loops[]` (`{header, latches[], blocks[]}`) lists the natural loops, one per header.

### Terminators (`term.kind`)

| `term.kind` | Fields | Meaning |
|---|---|---|
| `jump` | `target` | |
| `branch` | `va`, `cond`, `then`, `else` | Goes to `then` when `cond != 0`. |
| `choice` | `va`, `then`, `else` | Only in slices: a branch whose condition cannot affect the criterion. Either successor. |
| `return` | `va`, `state` | |
| `tail_call` | `va`, `target`, `state` | A jump to another function, including conditional ones through a stub block. |
| `switch` | `va`, `target`, `text`, `cases[] {va, block}` | A `jmp reg` through a decoded switch table. Control goes to the case whose `va` equals `target`. There is one case per table entry, in table order, and several cases may share a block. The bounds check before it is an ordinary `branch`. |
| `indirect` | `va`, `target`, `text`, `state` | An unresolved `jmp reg/[mem]` (switch table or tail call). It is listed in `unsupported`. |
| `noreturn` | `va`, `call` | The block ends in a call that does not return. |
| `unsupported` | `va`, `text`, `reason` | The instruction could not be decoded or lifted. Nothing after it is modeled. |
| `loop_bound_exceeded` | `va`, `header_va`, `bound` | Only with `--unroll-loops`: the back edge at `va` would start iteration `bound + 1` of the loop at `header_va`. |

`state` maps location names to the values they hold at the exit. It covers `mem`, `RAX`, `ZMM0` and every location in `call_preserves`; `tail_call` and `indirect` also cover the parameter registers (`RCX`, `RDX`, `R8`, `R9`, `ZMM1`..`ZMM3`), which the next function reads. A slice keeps only the criterion's entries.

### `unsupported[]`

Each entry is `{va, text, kind, detail, value?, block}`, where `kind` is one of:

- `float`
- `fp_rounding` (an `fround`; see the float ops)
- `fp_approx` (an `frsqrte` or `frcpe`; `value` is the op, and a packed instruction has one entry per lane it uses)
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
- `semantics`: `{lifter: "ghidra-sleigh", sla_sha256, language, endian, dead_values_removed, float}`. `sla_sha256` identifies the `x86-64.sla` the p-code came from: the IR depends on that file's semantics, including the corrections below that work around its bugs.
- `stats`: counts of instructions, p-code ops, blocks, values, phis, ops and unsupported entries.

### Simplification and dead values

Copies are folded into their sources, and trivial phis are removed. The following exact rewrites are applied:

- constant folding up to 64 bits
- `extract` of an `insert`, `zext` or `concat`
- `extract` of an `extract`

Pure values that nothing uses are dropped. This includes most flag computations. Pass `--keep-dead` to keep them. Loads, stores, calls, opaque ops and markers are always kept.

### Inlining (`--inline-depth N`)

With `N > 0`, direct callees are inlined breadth first, up to `N` calls deep, while the total stays within `--max-insns`. A `jmp` thunk is followed to the function it jumps to. The inlined `call` becomes a jump into the callee's blocks, and the callee's `ret` a jump back after the call. The push of the return address and its load at `ret` stay explicit, so `RSP` and memory are exact. Inlining assumes the callee returns to its pushed return address.

A tail jump out of an inlined callee becomes a `call` (no push; it pops the return address the inlined call pushed) followed by a jump back to the caller. Indirect jumps in a callee stay `indirect` exits.

`inlining` is `{depth, contexts[], not_inlined[]}`:

- `contexts[]` is `{id, function, entry_va, parent?, call_va?, depth}`. Context 0 is the function. A callee inlined at two sites has two contexts.
- `not_inlined[]` lists every call that stays a call: `{ctx, va, value?, target, reason}`. `value` is the `call`/`call_indirect` op; it is absent for a `tail_call` terminator. `reason` is one of:
  - `depth_limit`: the call is `N` deep (with the default `N = 0`, every direct call).
  - `recursive`: the callee is already on the inlining stack.
  - `indirect`: an indirect or virtual call.
  - `import`: a call through an import slot, or to a thunk into one.
  - `noreturn`: the callee does not return.
  - `unknown_target`: the target is not a known function entry.
  - `insn_budget`: inlining it would exceed `--max-insns`.
  - `tail_call`: a tail jump (of the function, or out of an inlined callee).

### Loop unrolling (`--unroll-loops N`)

With `N > 0`, every natural loop is unrolled before SSA construction, so the CFG has no back edges. Each block is copied once for each combination of iteration counts of the loops around it, and `iteration` lists those counts, outermost loop first. Entering a loop at its header starts at iteration 0, and each back edge adds 1. The back edge that would start iteration `N` goes to a `loop_bound_exceeded` block instead. The header then runs at most `N` times per entry into its loop; for nested loops the bound applies again on each entry into the inner loop.

The unrolled function is exact for every execution in which no loop runs more than `N` times per entry. Any other execution reaches a `loop_bound_exceeded` exit, which has no state and is not a return. A proof about the returns therefore covers only the bounded executions, so it should also show that no `loop_bound_exceeded` block is reachable. That obligation fails exactly when some loop can run past `N`.

- Inlining runs first, so loops in inlined callees are unrolled too.
- Retreating edges into a block that does not dominate their source (`irreducible`) are not natural loops, so they stay as cycles.
- `--max-insns` bounds the unrolled function: the run fails when the copies exceed it.
- A slice (`--slice-ret`, `--slice-store`) keeps every `loop_bound_exceeded` block and the conditions that lead to it.

`unrolling` is `{bound, loops[] {ctx, header_va, depth}, exits}`. `loops[]` lists the natural loops of the CFG before unrolling, and `depth` counts the loops around each one. `exits` is the number of `loop_bound_exceeded` blocks.

### Slicing (`--slice-ret`, `--slice-store ADDR[:BYTES]`)

A slice keeps the whole CFG and removes the values, phis and memory operations that cannot affect the criterion:

- `--slice-ret`: the return registers (`abi.returns`) at every `return`, and the whole state at `tail_call` and `indirect` exits.
- `--slice-store ADDR`, when ADDR is a store instruction of the function: what its `store` ops write, and where.
- `--slice-store ADDR[:BYTES]` otherwise: the `BYTES` (default 8) bytes at ADDR in memory at every exit. ADDR is an RVA/VA or symbol.

The slice follows data dependences, memory through loads, stores, calls and phis, and control dependences (post-dominator based):

- A store to a constant address that cannot overlap the bytes still needed is bypassed: kept ops read the memory from before it. Stores through other addresses are kept whenever any byte is needed, because they may alias. Calls read and write all memory, so they are kept whenever any byte is needed.
- A memory phi whose incoming values all resolve to the same kept value is removed.
- Opaque ops, `call_indirect`, markers, `indirect` and `loop_bound_exceeded` exits and every value in `unsupported[]` are always kept, together with their dependences and control. Nothing that is not modeled exactly is sliced away.
- A `noreturn` call is kept with its register arguments and control. It never returns, so the memory it reads cannot reach an exit: its `mem` argument may point past stores it would have seen.
- A branch whose condition cannot affect the criterion becomes `choice`. Every path of the original is a path of the slice that computes the same criterion values, so a property proved for every path of the slice holds for the function.

Ids are not renumbered. `slice` is `{criterion, store_va?, range?, kept_ops, removed_ops, removed_phis, choices, control_dependence}`. `criterion` is `ret` or `store`; `range` is `[lo, hi)` for an address criterion. `control_dependence` is false when some block cannot reach an exit; every branch condition is then kept.

## `occam.bin.trace`

`occam bin trace [--forward] [--reg R | --ret [--float] | --global BYTES] [--depth N] <bin> <rva>` follows one value across function boundaries.

- **Start.** The value read or written by the instruction at `rva` (default), register `R` at `rva`, the return value of the function at `rva`, or `BYTES` bytes of the global at `rva`.
- **Backward.** The trace walks to every source the value can come from: phis, memory (stores, conditional overwrites, whole-record copies), callee returns, virtual calls (through `occam bin icall` evidence), parameters into callers, and writers of globals. Each choice carries the branch or switch case under which it wins.
- **Forward.** The trace walks to every place the value ends up: stores, readers of stored-to memory, call arguments into callees (and tail calls), returns into callers, branches and call targets.

Callers, callees and global writers are followed up to `--depth` calls (default 3). Where the walk crosses functions:

- **Calling context.** A function entered through a call returns to that call. A parameter of a callee comes from that call's argument, and a value a callee returns continues after that call, not in the callee's other callers. Only a function the trace starts in, or climbs out of, is followed into all of its callers.
- **Virtual callers.** A function that sits in vtables is also followed into the `call [vptr+slot*8]` sites through its slots. Each site's `icall` evidence decides what happens to it. A site whose `certain` or `traced` evidence names the method is followed as proven, and one whose `family` or `partial` evidence names it is followed as a candidate. A site traced to other methods is ruled out (a note says how many). The rest are listed in one `lost` node.
- **Globals.** A global's writers are the stores to its address, plus writes through pointers formed at or up to 4 KiB below it (`lea`). Those cover stores through the pointer, callees given the pointer, and indexed stores. A callee is followed when struct-access shows that it reaches the global's offset through the pointer. Copies of a pointer to the global itself (stored, returned, or passed to a tail call) are `lost`. For a pointer to an object below the global, such copies are a stated assumption. The forward trace finds readers the same way.
- **Objects from callees.** A field of an object some call returned, which the caller does not write after the call, is followed into that callee at each of its returns. If the object is fresh memory from an allocator import, the result is a `fresh` node.

| Field | Type | Meaning |
|---|---|---|
| `direction` | `"backward"` \| `"forward"` | |
| `start`, `start_rva`, `depth` | | The start as text, its RVA and the call depth. |
| `root` | node | The tree. Each node is `{id, kind, text, condition?, func?, func_rva?, va?, insn?, notes[]?, children[]?}`. `condition` says when this node, rather than its siblings, supplies (backward) or receives (forward) the parent's value. |
| `leaves[]` | `{node, kind, text, func?, va?, conditions[]}` | Backward: every source. Forward: every destination. Each has the conditions on its path from the root. |
| `lost[]` | same | Where the trace stopped without an answer, and why. |
| `assumptions[]` | string | Aliasing and other assumptions the trace made, such as two pointers from different roots not overlapping. |
| `functions[]` | string | Functions lifted. |
| `truncated` | bool | The node budget (`--max-nodes`, default 200, 0: unlimited) ran out. |
| `complete` | bool | `lost` is empty and `truncated` is false. |

Backward node kinds:

- `load`, `stored`, `copy`, `field`, `merge`, `compute`, `transform`: a step inside a function.
- `constant`, `image`, `initial`: a source. `image` is an address in the image, and `initial` is a global's value in the file.
- `global`, `param`, `return`, `callee`, `virtual`, `external`, `pointer`, `created`: a step across functions. `pointer` is a value read through a pointer. `created` is a field of an object returned by a call, followed into that callee.
- `fresh`: a field of memory returned by an allocator import that nothing writes before the read (uninitialized unless the allocator zeroes it).
- `lost`: the trace stopped here. `seen` repeats an earlier node, `loop` marks a value carried around a loop, and `unchanged` marks memory a callee does not write.

Forward node kinds: `flows`, `stored_to`, `read_by`, `arg`, `returned`, `branch`, `call_target`, `address`, `writers`, `overwritten`, `unused`.

## `occam.bin.icall`

`occam bin icall <bin> <rva>` reports the evidence for the targets of an indirect call.

| Field | Meaning |
|---|---|
| `rva`, `va`, `func`, `func_rva`, `insn` | The call site. |
| `shape` | `vtable` (`call [[obj+o]+slot*8]`), `pointer` (a code pointer from memory or a register) or `import`. |
| `slot`, `slot_offset`, `object` | The vtable slot and the object expression (`vtable` only). |
| `certainty` | `certain`: one target, proven by a trace of the vtable or pointer. `traced`: several targets, each proven on some path. `partial`: some paths proven and others lost. `family`: the object is `this` of the calling method, so the targets are the slot in every vtable holding that method (an inference). `any`: the slot in every indexed vtable. `unknown`: nothing names a target. |
| `targets[]` | `{func_rva, func, vtables[] {rva, name, source, installed_by[], total_installs}, total_vtables, conditions[]}`, cut at `--limit` (default 32). `installed_by` lists the stores of that vtable into objects (`{rva, va, func_rva, at, object, ...}`), usually constructors and destructors. `vtables` is cut at `--vtables` (default 2) and `installed_by` at `--installs` (default 1); the totals count them all. |
| `total_targets`, `shown`, `total`, `truncated` | Distinct targets, and the [row limit](#row-limits-every-occam-bin-command-with---limit) fields over them. |
| `reason` | Why `certainty` is what it is. |
| `trace` | The backward trace node of the vtable or code pointer (absent with `--no-trace`). |

## `occam.bin.vcalls`

`occam bin vcalls <bin> <offset> | --slot N` lists the call sites through one vtable slot (including `dispatch_mem` sites), and every function that sits in that slot of some vtable.

- `offset`, `slot`
- `total_sites`: the indirect calls with that displacement off a non-stack base.
- `filter`, with `--vtable` or `--func`: `vtables[] {rva, name}` (as given), `func?`, `exact`, `accepted[] {rva, name}` (the given vtables and, without `--exact`, the vtables of classes derived from theirs in the RTTI hierarchy at the same subobject; with `--func`, the vtables holding it in the slot), and the site counts `matched` (the receiver can have an accepted vtable), `other` (it is traced to other vtables only) and `untyped` (not traced).
- `sites[] {rva, va, func_rva, at, kind, form, base, idx?, disp?, receiver?, matched?}`: all sites, or the `matched` ones (then the `untyped` ones with `--untyped`). `matched` is set with a filter (absent: not traced).
- `receiver {how, object, via, vptr, vtables[] {rva, name}, total_vtables, partial?}`: the vtables the object whose vtable the call reads can have, when the calling function shows it. Without a filter it is traced for the listed sites only. `how`:
  - `installed`: the function stores the vtable into the object before the call (`via`: the store).
  - `constructed`: a callee given the object in `rcx` leaves the vtable in it, as a constructor does (`via`: the callee).
  - `returned`: a callee returns a new object holding it, as a factory does (`via`: the callee).
  - `global`: the object is a global that code installs the vtable into (`via`: an install).
  - `stored`: the object pointer is loaded from a global (`object` `[DAT_x]`); the vtables are those of the objects stores into that global put there (`via`: the global). `partial`: some stored object is not traced.
  - `this`: `this` of the calling function, which some vtable holds: every vtable holding it and their derived vtables (an inference, like `icall`'s `family`).
  `object` is `this` (with `how` `this`), `rcx` (the object the function was given in `rcx`), `&DAT_x` (a global object), `[DAT_x]` (an object loaded from a global) or `object` (another value: a callee's return, a field). `vptr` is the vtable pointer's offset in the object. `vtables` lists up to 8, the accepted ones first. Objects are followed through registers, copies, added offsets and field loads, and into callees 3 calls deep; not through stack slots or other memory but globals.
- `total`, `shown`, `truncated`: the [row limit](#row-limits-every-occam-bin-command-with---limit) over `sites`; `truncated` also when `--limit` (default 50, applied to `sites` and to `targets` each) left out a target.
- `total_vtables`, `total_targets`, `targets[] {func_rva, va, func, vtables[] {rva, name, source}}`: the functions in the slot, of the accepted vtables only with a filter.

Version 2 added `filter`, `receiver`, `matched`, `total` and `shown`.

## `occam.bin.deps`

`occam bin deps <bin> <rva>` reports the transitive footprint of a function over its direct calls, up to `--depth` (default 16) and `--max-functions` (default 4096, 0: unlimited).

| Field | Meaning |
|---|---|
| `root`, `root_rva`, `depth` | |
| `functions[] {rva, va, name, depth, caller?}` | The closure. `caller` is the function that first called it. |
| `tls[]` | `gs:`/`fs:` accesses (TEB, TLS array, PEB). |
| `imports[]` | Calls, jumps and pointer loads through import slots. |
| `indirect[]` | `call reg`, `call [reg+d]`, `jmp [reg+d]` and calls through writable globals. Switch jumps with a decoded table are left out. |
| `globals[] {rva, va, name, reads, writes, sites[]}` | Writable globals used by address. `sites` holds up to 8 entries. |
| `syscalls[]`, `allocators[]` | `syscall`/`int`/`sysenter` instructions, and calls to allocators (`--allocator`, or names such as `malloc`, `operator new` and `HeapAlloc`). |
| `stopped[]` | Calls not walked: `--stop` functions, or calls past `--depth` or `--max-functions`. |
| `strings[] {rva, va, text, uses, depth, sites[]}` | Indexed string literals referenced by address (RIP-relative), shallowest first. `text` is quoted as C and cut to 120 characters, `depth` is that of the shallowest function referencing it, and `sites` holds up to 8 entries. Not a dependency: `self_contained` ignores it. |
| `closure_truncated` | `--max-functions` stopped the walk. Version 2 renamed it from `truncated`. |
| `self_contained` | Every category except `globals` reads is empty. Computed before any filter. |
| `filters {only[], dll[], exclude_dll[]}` | Present when `--only`, `--dll` or `--exclude-dll` was given. Categories left out by `--only` (including `functions`) are absent from the report, and `--dll`/`--exclude-dll` drop import findings from `imports[]` and `allocators[]`. |

Each finding is `{rva, va, func_rva, at, insn, detail, path[], dll?, name?}`, where `path` is the call chain from the root and `dll`/`name` identify an import.

## `occam.bin.impact`

`occam bin impact <bin> <rva>...` reports what cutting functions leaves unset. The cut is the given functions plus every function only they call (`mode: "exclusive"`), only the given ones (`--exact`, `"exact"`), or everything they reach in N steps through calls, vtables they install and function addresses they take (`--reach N`, `"reach"`), shared or not. `--stop F` keeps a function out of the cut and unwalked in any mode. `--sort depth|paths|references` orders globals by those fields, lowest first, to put what only shared helpers write (timers, null-checked singletons) last.

Accesses are byte ranges, made directly (`[rip+g]`) or through a pointer to a global, followed per function over its blocks. The pointer may come from a `lea`, a `mov` of the address, a copy, an added constant, an argument passed on to a callee (summarised four calls deep), or a getter's return. Overlapping writes by the cut form one listed object, so a read of `[g+8]` matches a write through `&g`, and a 16-byte store over a field counts as writing it. An address that goes where it can't be followed (stored, pushed, passed to an import or an indirect call) counts as a write of unknown value at that address; so does an indexed write by the cut.

A global is listed when code outside the cut reads it and either nothing outside writes it or lets its address go (`exclusive`), or only the cut sets it nonzero (`non_zero_exclusive`), or the cut writes a constant that nothing outside writes and the file does not start with, and an outside read compares with it (`only_cut_values`), or an outside read dereferences unchecked a part of it that only the cut sets nonzero (`null_pointer`).

`non_zero_exclusive` holds when code outside writes the global, the cut writes it something other than constant 0 (a constant, a pointer, a computed value, or its address let go), and each outside write either stores constant 0 (`mov [g], 0`, `and [g], 0`, or a register or vector register zeroed before: a shutdown or reset) or has an unknown index from an address in the global (`[g+rax*8]`, `indexed_outside`), which may land elsewhere. With indexed outside writes the cut must write the global at a fixed address: a table both fill by index is shared. Any other outside write, or its address let go outside, makes the global shared.

| Field | Meaning |
|---|---|
| `cut[] {rva, va, name, given, depth, paths}`, `mode`, `cut_truncated` | The cut; `depth` is steps from the given functions and `paths` the number of shortest paths from them (saturating); `cut_truncated` when `--max-functions` (default 20000, 0: unlimited) stopped it growing. |
| `skipped[] {rva, va, name, references}` | `--stop` functions the cut reached and left out, most referenced first. |
| `globals[]` | Riskiest first: `{rva, va, name, size, initial, exclusive, non_zero_exclusive, zeroed_outside, indexed_outside, writes[], only_cut_values[], reads[], total_reads}`. `exclusive` (no outside writes) and `non_zero_exclusive` are never both true; `zeroed_outside` is true when there are outside writes and all store constant 0. `size` is the span of the cut's overlapping writes. `initial` is the first 8 bytes in the file, or absent for zero-initialized memory. `writes` holds up to 8 of the cut's writes (`write F+0x.. = 0x1`) and addresses it lets go (`address F+0x..`), with ` [+0x8]` for one past the start and ` (pointer from G+0x..)` for one through a pointer computed there. |
| `reads[]` | Up to `--reads` outside reads: `{rva, va, func_rva, at, field?, via?, stride?, insn, flags[], waits[], compared?}`. `field` is the offset from the global's start; `stride` marks an indexed read (never `needs_cut_value` or `null_pointer`), by how far apart its elements are; `via` is where the pointer a read goes through was computed. Flags: `loop`, or `wait_loop` when the innermost loop around the read also sleeps, waits or spins (`waits` names how); `pointer` (loaded and dereferenced) or `call` (called through); `null_checked` (tested against zero before it is used: `test`/`and`/`or r, r` or `cmp r, 0` on the loaded register or a 64-bit copy, along straight-line code and over calls in non-volatile registers; or just before the load, by `cmp [g], 0` or an earlier load of the same memory that is tested); `compare` (with `compared`); `needs_cut_value` (the compared value is one only the cut writes); `null_pointer` (dereferenced or called unchecked while, without the cut, it stays zero: the file starts it at zero and code outside writes it nothing but zero). |
| `depth`, `paths`, `references` | Per global, over the cut functions writing it: the shallowest `depth`, their `paths` summed, and the fewest `references` one has. A function's references are the functions calling it or taking its address, the data slots holding it (vtables, tables), and the functions reading or calling through those slots or through globals code stores it into (within 64 bytes of taking its address, or through a setter called there that writes at most 4 globals). |
| `shown`, `total`, `truncated` | Globals listed, globals found before `--limit` (default 30; 0 or `--all`: every one), and whether `--limit` left some out. |
| `shared`, `unread` | Globals the rest of the program also sets (not just to 0); globals only the cut sets that nothing outside reads. |
| `completeness` | The indirect edges leaving the cut, which no part of the analysis follows: see below. With `complete: false`, an empty `globals` is no proof that cutting changes nothing. |

`completeness` is `{complete, unresolved_indirect_calls, table_dispatches, tail_jumps, callback_escapes}`. Each kind is `{count, sites[] {rva, va, func_rva, at, detail}}`, with up to `--limit` sites in address order. `complete` is true when every count is 0.

Version 3 lists globals the rest only clears (`non_zero_exclusive`), which `shared` no longer counts, and no longer takes indexed reads for writes. Version 2 renamed `truncated` (the cut stopped growing) to `cut_truncated`, and replaced `total_globals` with `total`; `shown` and `truncated` now describe `--limit`.

- `unresolved_indirect_calls`: `call reg` (also guard-dispatched) and calls through a function pointer in a writable global (`detail`: `call rax`, `call through DAT_x`).
- `table_dispatches`: `call [reg+disp]` (a vtable slot or function-pointer member) and `call [reg+idx*scale+disp]` (a function table indexed at run time).
- `tail_jumps`: indirect jumps out of a function (switch jumps with a decoded table are left out) and jumps through a writable global.
- `callback_escapes`: `lea` or absolute-immediate references to a function outside the set (`detail`: `&FUN_x`): a callback registered, a job queued, a table filled.

Not followed: pointers passed in stack arguments or through memory (a heap field, a TLS slot), a callee past four calls deep, and checks for null made inside a callee. An outside clear through `memset` or a setter called with 0 counts as a write of unknown value.

## `occam.bin.reachable`

`occam bin reachable <bin> --from <rva> --to <rva>,...` reports how one function reaches each target.

| Field | Meaning |
|---|---|
| `from`, `from_rva`, `max_depth` | |
| `targets[] {to, thunk_to?, va, name, how, path[]?}` | `to` is the target as given; `thunk_to` the function it jumps to when it is a thunk (`va` and `name` are that function's). `how` is `direct` (calls and tail jumps only), `vtable` (needs a virtual call `[vptr+slot*8]` in reached code into that slot of a vtable reached code installs; constructing an object alone reaches none of its methods), `global` (needs a call through a function pointer in a global, to a function stored into it: by the file's initial value, by code that loads the function's address and stores it, or by a setter storing what its callers pass), `callback` (needs a function address taken on the way: a registration or function table) or `none`. `path` is the shortest path of that kind, as nodes `{rva, va, name, kind, depth, via?}` where `via` is the edge into the node (`call`, `jmp`, `vtable <vtable>+0x<slot> at <call site>, installed by <function>`, `global <global>`, `lea`, `imm`). |

## `occam.bin.field-scan`

`occam bin field-scan <bin> --disp D[:W] ... [--reads|--writes]` finds functions that access `[reg+D]` for every `--disp` through the same base register value (unwritten on every path between them, across branches), with an optional access width `W` in bytes. `--reads` counts only accesses reading the field (`read`, `read_write`), `--writes` only those writing it (`write`, `read_write`); every `--disp` must be accessed that way. Accesses through `rsp` are stack slots, not fields, and are left out.

| Field | Meaning |
|---|---|
| `disps[]`, `access?`, `functions_scanned`, `total`, `shown`, `truncated`, `accesses` | The displacements asked for, `reads` or `writes` when filtered, functions scanned (`--in` limits them), matches found, matches listed, whether `--limit` cut `matches` short of them, and the accesses listed over `matches`. |
| `matches[] {func_rva, func, base, accesses[]}` | Up to `--limit` (default 50; 0 or `--all`: every one), by function. `base` is the shared register. |
| `accesses[] {rva, va, disp, insn, width, access, mask?, deref, index?}` | `access` is `read`, `write`, `read_write` or `address` (`lea`, or a `prefetch`/`nop` that accesses nothing); `mask` the constant an `and` applies to a loaded value; `deref` when a loaded value is used as an address before it changes; `index` the other register of an indexed access (`rax` in `[rcx+rax+0xb0]`, `rax*4` when scaled), an array element in the object. An unscaled index can be the object too, so the access counts under both registers. |

## `occam.bin.vcall-sources`

`occam bin vcall-sources <bin> --returns F,... --globals G,... --tls [OFF,...]` finds calls through a vtable slot on objects from those sources.

| Field | Meaning |
|---|---|
| `functions_followed`, `total`, `shown`, `truncated` | Functions analysed (where the sources appear, and callers of functions returning them); calls found; calls listed; whether `--limit` cut `calls` short of them. |
| `calls[] {rva, va, func_rva, at, insn, object, vptr, slot, from?}` | Up to `--limit`. `object` is the object's path from its source: `FUN_x()` (a return value), `[DAT_x]` (the object stored in a global), `&DAT_x` (the global itself), `[tls+0x10]`, with field loads around it (`[[DAT_x]+0x40]`). `vptr` is the vtable pointer's offset in the object and `slot` the offset in the vtable. `from` is the function the source was followed from, when the call is in a callee. |

Objects are followed through registers, copies, added constants and field loads, into callees through register arguments (`--depth` calls) and back through their returns. Not followed: stack slots, values stored to memory and loaded elsewhere, stack-passed arguments.

## `occam.bin.rtti-at`

`occam bin rtti <bin> <addr>` says what an address in vtable or RTTI data is.

| Field | Meaning |
|---|---|
| `rva`, `va`, `kind` | `kind` is `vtable` (its start), `slot` (inside a vtable), `col_pointer` (the 8 bytes before a vtable), `col` (a complete object locator) or `type_descriptor`. |
| `slot?` | The slot the address is in. |
| `class?` | The RTTI class `{name, mangled, td_rva, bases[], vtables[]}`; absent for a stripped vtable. |
| `vtables[] {source, vtable, installs[]}` | The vtable holding the address (or every vtable of the class, for a locator or type descriptor): `source` `rtti` or `stripped`, `vtable {rva, va, name, offset, slot_count, slots[] {slot, rva, name}}`, and `installs[] {vtable_rva, rva, va, func_rva, at, base, disp, object}`, the stores of it into objects (its constructors). |

## `occam.bin.reads`

`occam bin reads <bin> <global> [--size N] [--base ADDR]` lists every access to `N` bytes (default 8) at a global, directly or through a pointer to it (a `lea` of it, of an address up to 0x400 below, or of `--base` however far below; a copy, an added offset, an argument passed to a callee, a getter's return). Elements of an array of records starting at such an address count when one covers the bytes for some index (`stride`, as in `occam.bin.xrefs`) and no address between the array's start and the target is taken (by a `lea`, an absolute immediate or a data pointer): another object starts there, so a neighbouring array's indexed reads are not reads of the global after it. `--base` is taken at its word and skips that check. Without `--base`, so do the elements of known stride (more than 1) of a table at the nearest global below whose address code takes, however far (`nearest_base`), when no address between it and the target is taken (by a `lea`, an absolute immediate or a data pointer, which would start another object): a ring of large records (`[rcx+rax+0x40]` after `imul rax, rax, 0x11e50`) or a table of slots (`[r9+rax*8+0x1a0]`).

| Field | Meaning |
|---|---|
| `rva`, `va`, `name`, `size`, `initial` | The global; `initial` is its first 8 bytes in the file (`null` for zero-initialized memory). |
| `writes[] {rva, va, func_rva, at, field?, width, value?, via?, stride?, element?}` | Its writers in address order: `field` is the offset into the global, `value` the constant written, `via` where the pointer written through was computed, `stride` (an indexed write) the bytes between the array's elements and `element` which of them (from 0) covers the global; then `field` is where that element's access starts past the global's start, if it does. |
| `escapes[]` | Sites (`function+0xoff`) where its address is let go so later accesses can't be followed. |
| `reads[]`, `total_reads`, `shown`, `total`, `truncated` | Reads, the riskiest first, cut at `--limit` (`total` is `total_reads`), as `impact`'s `reads[]`, plus `stride` and `element` as on `writes[]`. Flags: `loop`, `wait_loop`, `pointer`, `call`, `compare`, `null_checked`, and `null_pointer` (dereferenced or called unchecked where the file holds 0). |
| `getters[] {rva, va, name, returns, how, loads, callers[] {rva, va, func_rva, at, kind}, total_callers}` | Getters of it: functions of at most 64 bytes with no side effect but storing through an argument, straight-line to a `ret`, whose result is an access path starting on the global, or indexing an array that starts at most 0x40 below it. `returns` is the path (`&DAT_x+0x8`, `[DAT_x]`, `[[DAT_x+i*8]+0x1d50]`), `how` is `rax`, `xmm0` or the out pointer stored through (`[rcx]`; of several, the deepest value, ties to `rax` then the out pointer), `loads` the loads on the path. `callers` are the calls and tail jumps (`kind` `jmp`) to it, cut at `--limit`. |
| `nearest_base? {rva, va, name, distance, leas, followed}` | Without `--base`: the nearest global in the same section further than 0x400 below whose address code takes (`leas` instructions), `distance` bytes below, listed when `followed` (the accesses listed only as its elements, at sites) is not 0 or no write was found. It may be the start of a table holding this one; `--base` also takes its elements whose stride is not known. |

Version 2 follows `nearest_base` without `--base` and added `element` and `followed`.

## `occam.bin.flow`

`occam bin flow <bin> <global> [--hops N]` follows the global's value (`--size` bytes, default 8) out to `--hops` hops (default 4) as a tree of nodes, each with what is done with the value there.

| Field | Meaning |
|---|---|
| `rva`, `va`, `name`, `size`, `hops` | The global and the hops asked for. |
| `nodes_truncated` | `--max-nodes` (default 64, 0: unlimited) stopped it adding nodes. Version 2 renamed it from `truncated`. |
| `shown`, `total`, `truncated` | Sites listed over every node, sites found, and whether `--limit` cut a node's `sites`. |
| `nodes[]` | Node 0 is the global, the others in the order found: `{id, hop, kind, label, rva, va, width, parent?, how?, functions, sites[], total_sites}`. |

A node's `kind`:

- `global`: the value is held in the `width` bytes at `rva` (node 0, or a global it was stored into). Its readers are the functions loading it directly, as an indexed element of an array starting at most 0x40 below, or through a pointer from a `lea` of an address up to 0x400 below. A function that only passes such a pointer on, never touching the value, is left out.
- `returns`: the function at `rva` returns it: a getter of the parent global (`label` `FUN() = PATH`, as `reads` gives it), a caller tail-jumping to one, or a function returning the value it loaded. Its sites are in its callers.
- `field`: the function at `rva` is a callback stored as a function address at most 0x100 bytes below a global the value was stored into, by the same function (a job `{fn, ..., value}` handed to a queue), and reads the value at that offset from the object in its first argument (`label` `FUN [rcx+0x28]`).

`how` says how the value got there from `parent` and where (`stored at F+0x94`, `getter, returns it in rax at F`, `callback stored at DAT_x gets the object, field +0x28 at F+0x24`). `functions` counts the functions doing something with the value.

Each `sites[]` entry is `{rva, va, func_rva, at, insn, what, node?}`, those leading to another node (`node`) first, cut at `--limit` (default 12). `what` is one of `load`, `deref +0xD` (a load or other use through the value), `address of +0xD`, `write through it at +0xD`, `call through +0xD`, `call through it`, `store DAT_x` (a new `global` node), `store [reg+0xD]` (into memory not followed), `arg REG to F`, `arg REG to F (tail jump)`, `its address as arg REG to F`, `its address stored at DAT_x`, `getter call`, `returned`, `tail call, returns it`, `getter F() = PATH` and `callback F stored at DAT_x (F+0x..)` (no `insn` for the last two).

Each reader is swept once in address order, not as a dataflow over its blocks. Registers, copies, 16- and 32-byte vector copies (the value's offset in them kept), and stack spills and reloads carry the value. Registers are forgotten after a call (except a getter's result, or its out pointer's stack slot), a `ret` and a jump out of the function. Not followed: values passed into callees as arguments (listed as `arg` sites), stores into heap objects (`store [reg+0xD]`), callbacks registered elsewhere than the storing function or by static data, and stores through indexes.

## `occam.bin.call-args`

`occam bin call-args <bin> <func> [--callee A,B,...] [--depth N]` lists, in address order, every call the function makes to one of the callees (every call without `--callee`) with what each Win64 argument holds at the call: `rcx`, `rdx`, `r8`, `r9`, then the stack slots `[rsp+0x20]`, `[rsp+0x28]`... (for callees that may take more than four; the slots from `[rsp+0x20]` up that hold a value, at most 8). Register arguments are trimmed to the ones the callee reads when that is known (registers live on entry to the callee, and none it may pass on to a later call), and trailing ones that still hold what an earlier call left in them (a call overwrites `rcx`, `rdx`, `r8`, `r9`) are left out: they are no arguments.

| Field | Type | Meaning |
|---|---|---|
| `rva`, `va`, `function` | int, int, string | The function. |
| `instructions` | int | Instructions decoded in it. |
| `callees[]` | `{rva, va, name}` | The callees asked for (empty: every call). |
| `depth` | int | Levels of callers its own arguments were followed into (`--depth`, default 0). |
| `calls[]` | object | See below. |
| `args_total`, `args_resolved` | int | Arguments listed, and those not `unknown`. |
| `calls_resolved` | int | Calls with every argument resolved. |

Each `calls[]` entry: `index` (position in `calls`), `rva`, `va`, `kind` (`call`, or `jmp` for a tail call), `callee_rva`/`callee_va` (absent when the target is unknown: an indirect call through something not followed), `callee` (its name, `?` when unknown), `args[]`, `resolved` (arguments not `unknown`). Each `args[]` entry:

- `index` (0-3 in registers, 4.. on the stack), `loc` (`rcx`, `rdx`, `r8`, `r9`, `[rsp+0x20]`...), `text` (the value as text output prints it).
- `kind`, with its fields:
  - `imm`: `value` (hex string). Text `7`, `0x55`, `-0x1` for small negative 64-bit values. `width` when only that many low bytes of the register are known: an 8- or 16-bit write (`mov r8b, 1`) over a register whose other bytes are not known.
  - `addr`: `rva`, `va`, `target` (`function`, `string`: an indexed string starting there, with `string` its text, or `data`). Text `&FUN_x`, `"text"`, `&DAT_x`.
  - `load`: the value of `width` bytes (zero-extended) at the global `rva`/`va`. Text `[DAT_x]`, `dword[DAT_x]`.
  - `field`: the value of `width` bytes (zero-extended) `offset` bytes past a pointer: `base` says what the pointer is: `param` (the function's own register argument `param` on entry), `ret` (the result of the call at `call_rva`, `call` its index when listed) or `load` (the pointer stored in the global `rva`/`va`). Text `dword[arg0+0x10]`, `[call#1+0x48]`, `[[DAT_x]+0x8]`. The value is the one loaded, before any later store.
  - `ret`: the return value of the call at `call_rva`; `call` is that call's `index` when it is listed. Text `call#3`, or `ret@0x<rva>` for a call not listed.
  - `param`: the function's own register argument `param` (0-3) on entry plus `offset`; with `width`, only its low `width` bytes, zero-extended, or sign-extended when `signed`. Text `arg0+0x5c8`, `(u32)arg1`, `(i32)arg2`, `(u32)(arg1+0x1)`.
  - `stack`: the address of the stack slot `offset` bytes above `rsp` at the call, with `fields[]` the values known in the object there (each an `args[]`-shaped entry whose `loc` is `+0x8`..., `width` on immediates narrower than 8 bytes), from its start up to the first gap of more than 8 bytes, at most 16. Text `&[rsp+0x40]{+0x0=0x11, +0x8=&FUN_x}`.
  - `unknown`. Text `?`.
- With `--depth N` (N > 0), each `param` argument also has `callers[]`: what the function's callers pass as that argument, one `{rva, va, func_rva, func, arg}` per call site (direct calls and tail jumps to it or to a thunk of it), at most 64, with `arg` an `args[]` entry of the caller's call (followed `N - 1` further levels; `kind` `unknown` with text `-` when the caller passes fewer arguments), and `callers_total` the call sites found. The text adds the values, most frequent first: `(u32)arg1 <- {0x10 x2, 0x20}`. They are what `argN` is at each call site, before the `offset` and width of the argument.

The values come from a forward dataflow over the function's blocks: immediates (8- to 64-bit writes, `xor r, r`, `movzx`/`movsx`/`movsxd`/`cdqe`, and `or`/`and`/`shl`/`shr`/`inc`/`dec`/`not`/`neg` of known values), `lea` of RIP-relative and absolute addresses, loads from globals, fields loaded through a pointer, register copies, constant offsets, the stack pointer through `push`/`pop`, `sub rsp` and frame pointers, and stack slots written with a register or an immediate. Where paths meet, a value survives only when every path agrees. A call overwrites `rax`, `rcx`, `rdx`, `r8`-`r11` (a stack probe keeps all but `r10`/`r11`), leaves its return token in `rax`, forgets its outgoing argument area and every slot at or above a stack pointer it is passed. Stores through registers not known to point into the stack are assumed not to touch stack slots. `xmm` arguments are not followed.

Version 2 added `field`, `width`/`signed` on `param` and partial `imm`, `depth` and `callers`, and leaves out trailing registers an earlier call overwrote (version 1 listed them as `unknown`).

## `occam.bin.hash`

`occam bin hash <bin> [NAME...] [--names FILE] [--strings] [--algo A,...] [--fold lower|upper] [--seed N] [--table ADDR --stride N [--field OFF] [--count N]] [--unaligned] [--found]` hashes each name with each `--algo` (default `joaat`) and finds the values in the binary: immediates in code (the index's `consts`, as `const` finds them; a 32-bit value also sign-extended, as in `and rcx, imm32`; not 8- or 16-bit immediates), the little-endian bytes in every section that isn't code (at offsets aligned to the hash's width, or every offset with `--unaligned`), and the hash column of a table of records. `--strings` also hashes every indexed string and lists those found. Names are folded to ASCII lower or upper case first with `--fold`.

Hashes: `joaat` (Jenkins one-at-a-time, 32-bit), `fnv1-32`, `fnv1a-32`, `fnv1-64`, `fnv1a-64`, `murmur3-32` (MurmurHash3 x86, 32-bit), `crc32` (IEEE, as zlib). `--seed` replaces the starting state: one-at-a-time's and FNV's initial hash (FNV's offset basis), Murmur3's seed, CRC-32's initial register (default `0xffffffff`, inverted at the end).

| Field | Meaning |
|---|---|
| `algos[]`, `fold`, `seed?` | As given (`fold` is `none`, `lower` or `upper`; `seed` hex). |
| `hashed`, `found` | Names hashed (given ones plus every indexed string with `--strings`), and those with a hit. |
| `total`, `shown`, `truncated` | Names listable, listed, and whether `--limit` (default 50) cut `names`. Every given name is listable (only those found with `--found`); of the strings, those found. |
| `names[] {name, hashed?, string_rva?, hits, hashes[]}` | Given names in order, then strings found in address order. `hashed` is what was hashed when folding changed it, `string_rva` where a string is, `hits` the hits over every hash. |
| `hashes[] {algo, value, code[], data[], rows[]}` | `value` is hex. `code[] {rva, va, func_rva?, at, width}`: instructions with the value as an immediate (`width` its bytes). `data[] {rva, va, section, aligned, label}`: where its bytes are (`label` a symbol or `DAT_x`). `rows[] {index, rva, va}`: table records whose hash column holds it (`rva` the record's start). |
| `table? {rva, va, stride, field, rows, matched, unmatched[] {index, rva, value}, unmatched_total}` | With `--table`: `rows` records read (`--count`, or up to the end of the section's file bytes), `matched` those whose hash column (as wide as the hashes) holds a name's hash, and the others with their value, up to `--limit`. |

A 32-bit value matches by chance once per 2^32 offsets checked, so a lone data hit in a large binary, with `--strings` especially, may be chance; code and table hits are rarer by chance.

## `occam.bin.split-imports`

`occam bin split-imports <bin> <rva> [--by PATTERN,...] [--sink F,...] [--stop F,...]` classifies the direct callees of a function by whether their call closures use matching imports or reach internal sink functions. An import matches when its DLL or name contains a pattern, case-insensitively. A sink is a function (RVA/VA or symbol, thunks followed) that taints like a matching import: a pool allocator, a resource-creation wrapper, a COM-style dispatcher. Sinks are leaves: they are not walked into, so imports below a sink do not count. Give `--by`, `--sink` or both. Closures are those of `deps` (direct calls and tail jumps, `--depth` default 16, `--max-functions` default 4096, `--stop`), so a closure that is only reached through an indirect edge (a callback stored into an object, a vtable call) is counted in `indirect` but not walked. `--stop` functions are not walked into: taint does not cross them, and a stopped sink is no sink. `--sink` and `--stop` take comma-separated or repeated values, and `@file` reads more from a file: separated by commas or whitespace, `#` starting a comment.

| Field | Meaning |
|---|---|
| `root`, `root_rva`, `by[]`, `sinks[]`, `depth`, `functions`, `closure_truncated` | The function, the patterns, the sinks (`{rva, va, name}`, thunks followed), the size of its closure, and whether `--max-functions` (default 4096, 0: unlimited) stopped the walk (version 2 renamed it from `truncated`). |
| `shown`, `total`, `truncated` | Entries listed over every callee, entries found, and whether `--limit` cut a callee's `entries` or the `completeness` sites. |
| `pure`, `tainted` | Callees of each class. |
| `callees[]` | Direct callees in call order: `{rva, va, name, class, functions, indirect, imports[] {dll, name, sites}, sinks[] {rva, va, name}, entries[] {rva, va, name, sink, imports[]}, total_entries, cut?, cut_chain[]}`. |
| `cut?`, `cut_chain[]` | As for a callee, over the root's whole closure. |
| `completeness` | The indirect edges leaving the root's closure, as in `occam.bin.impact`, with up to `--limit` sites per kind. |

A callee's `class` is `pure` when nothing in its closure uses a matching import or is a sink, else `tainted`. `functions` is the closure's size, and `indirect` counts the indirect edges leaving it, which `pure` cannot vouch for. `imports` are the matching imports used in it, most used first, and `sinks` the sinks in it, shallowest first. `entries` are the functions that use matching imports themselves and the sinks, shallowest first, cut at `--limit` (default 8). Each has `sink` (it is a sink) and its imports as `dll!name` (empty for a sink that uses none). `cut_chain` is every function that all call paths from the callee to an entry pass through, from the callee down. `cut` is the last of them: removing the call to it removes every matching import from the callee's closure. It is the callee itself when the entries sit on separate branches.

## `occam.bin.analyze`

`occam bin analyze <bin> [--threads N] [--force]` runs the whole-binary structural pass once and stores it in the index database as `an_*` tables (`occam bin sql <bin> --schema` lists them with their columns). It is rebuilt by `--force` or when its version changes, and it disappears with the index when the index is rebuilt. `clusters`, `couplings` and `seams` run it first when it is missing.

The pass works like this:

- **Scan.** Every function is decoded on all cores and swept once, in address order. Registers keep their values until they are written or a call clobbers them; values are not merged where paths join. The sweep records four things:
  - **Accessors.** Getters as `reads` defines them, and setters: functions of at most 64 bytes that store one register argument into a writable global and then return.
  - **Callback registrations.** A function address taken with `lea`, and the first place it goes: a global, a field through a register, the stack, an argument to a call, or nowhere in the function (`taken`).
  - **Atomic operations on globals.** Any `lock`-prefixed instruction, `xchg` with memory and `cmpxchg`. The target is `[rip+g]` or memory through a register that holds `lea` of a global.
  - **Windows synchronization calls.** Their first argument is `&g`, or a handle loaded from `g`.

  An atomic operation on `[argument+disp]` makes its function a wrapper. A call that passes `&g` to a wrapper counts as the wrapper's operation on `g+disp`, through any number of calls that pass the argument on.
- **Lock objects.** The synchronized globals are grouped into lock objects: runs of words at most 8 bytes apart and at most 64 bytes long, such as a lock's words or a table of locks. Plain constant stores into an object are added to it as `clear` or `store` (see `couplings`).
- **Subsystems.** Louvain modularity runs over a graph of functions, plus one node for each of these: a writable global that 2 to 64 functions access, a vtable with 2 to 256 slot functions and installers, and a string that 2 to 32 functions reference. The edges are direct calls, tail jumps, and callback registrations.
  - Hubs join no subsystem and add no edges. A hub is a function with at least 100 distinct callers or 300 distinct callees.
- **DLL reach.** Each cluster's `taint[]` counts the members that call a DLL directly, and the members that reach it over direct calls. Reach does not pass through hubs. It does not pass into a shared function from another subsystem either: a non-hub function called from 8 or more subsystems other than its own (`an_members.caller_clusters`). A shared function, such as a pool allocator or a resource-creation wrapper, keeps the DLLs it uses or reaches, and so do the callers in its own subsystem; callers in other subsystems do not inherit them through it. On a 424k-function game this rule marks 2631 functions as shared, about 1% of the called non-hub functions. It cut `xg_xs` reach from 474 clusters to 81 and `xmem` from 568 to 152, with no change to the clusters reaching `d3d12_xs` (9), `xapu` (2) or `acphal` (4).
  - Communities of more than 1500 functions are split again on their own subgraph until they fit or stop splitting.
  - Clusters of one function are dropped.
- **Labels.** A string tag needs at least 4 characters of letters, digits and common punctuation, at least half of them letters, and a run of 4 letters with a vowel. Strings whose case alternates letter by letter, or whose brackets do not balance, are rejected, which drops data the index reads as text. Imports from the C and C++ runtimes (`api-ms-win-crt-*`, `vcruntime*`, `msvcp*`, `ucrtbase`) are never tags.
- **Couplings.** Objects touched by more than 32 clusters are counted as `broadcast_objects` and left out.

| Field | Meaning |
|---|---|
| `version`, `cached` | Version of the analysis. `cached` is true when the stored analysis was reused and nothing ran. |
| `threads` | Worker threads used. |
| `functions`, `call_edges`, `hubs`, `shared` | Non-thunk functions, distinct direct call edges, hubs, and shared functions (see DLL reach). |
| `getters`, `setters`, `callbacks` | Accessors and function-address sites found. |
| `sync_sites`, `locks`, `asymmetric_locks` | Synchronizing operations, the lock objects they touch, and how many of those objects are asymmetric (see `couplings`). |
| `clusters`, `clustered_functions`, `largest_cluster` | |
| `couplings`, `broadcast_objects` | Rows in `an_couplings`, and the objects left out as broadcast state. |
| `ms_load`, `ms_scan`, `ms_cluster`, `ms_write`, `ms_total` | Wall time per phase, in milliseconds. |

## `occam.bin.clusters`

`occam bin clusters <bin> [--taint DLLS] [--filter TEXT] [--limit N]` lists subsystems, largest first. `--taint` keeps the clusters that use a DLL whose name contains one of the patterns, directly or by reach, and orders them by how many of their functions call those DLLs directly, then by how many reach them. `--filter` keeps the clusters whose label or tags contain the text.

| Field | Meaning |
|---|---|
| `analysis` | The `occam.bin.analyze` body. |
| `total`, `shown`, `truncated` | Clusters that match the filters, before `--limit` (default 30; 0 or `--all`: every one); clusters listed; whether `--limit` left some out. |
| `clusters[]` | `{id, label, size, internal_calls, external_calls, cohesion, strings[], rtti[], imports[], taint[], entries[]}` |

A cluster's fields:

- `label` is chosen in this order: the most specific RTTI class, then the most specific string (quoted, cut to 48 characters), then the most specific import (`dll!name`), else `FUN_<va>` of its most-called member.
- `cohesion` is `internal_calls / (internal_calls + external_calls)`. The two counts are call edges inside the cluster and call edges that cross its boundary.
- `strings[]`, `rtti[]` and `imports[]` are tags `{rva, va, text, count}`, up to 5 each. `count` is the number of the cluster's functions that use the tag. Tags are ranked by `count × count / total users`, so a tag shared with other clusters ranks lower. For RTTI, `rva` is the vtable; for imports, it is the import slot.
- `taint[]` is `{dll, functions, sites, reach}`, one entry per DLL. `functions` and `sites` count the members that call the DLL directly, and their call sites. `reach` counts the members that reach it through direct calls that pass through no hub and enter no shared function from another subsystem (see `occam.bin.analyze`).
- `entries[]` is `{rva, va, name, ext_callers}`: up to 5 members, ranked by the number of distinct callers outside the cluster.

## `occam.bin.couplings`

`occam bin couplings <bin> [--cluster ID|TEXT] [--taint DLLS] [--locks-only] [--limit N]` lists the edges between clusters, highest signal first, and the notable locks.

The boundary is set by `--taint`. By default it is `d3d12`, `xg_xs`, `acphal`, `xapu`, `chad`, `xboxbvh` and `fidelityfx`. `xmem` is left out of the default because the allocator puts it within reach of most code. A cluster is on the far side of the boundary when one of its `taint[]` DLLs matches a pattern. With `--taint`, only couplings and locks that cross the boundary are listed. `--cluster` keeps the rows that touch the clusters it names: a cluster id, or the clusters whose label contains the text.

| Field | Meaning |
|---|---|
| `boundary[]`, `crossing_only` | The boundary patterns, and whether `--taint` was given. |
| `cluster?` | The cluster that `--cluster` named, when it named exactly one. |
| `total`, `couplings[]` | Rows after folding and before `--limit`, and the rows: `{kind, rva, va, name, from, to, writers, readers, clusters, objects, crosses, asymmetric?, detail?, score}`. |
| `total_locks`, `locks[]` | Locks before `--limit`, and the locks: `{rva, va, span, name, initial?, functions, roles, asymmetric, unpaired[], crosses, clusters[], sites[], total_sites}`. |
| `shown`, `truncated` | Couplings listed, and whether `--limit` (default 25, for each list; 0 or `--all`: every one) left out a coupling or a lock. |

`kind` is one of these:

| `kind` | Meaning |
|---|---|
| `global_rw` | Functions in `from` write the global at `rva`; functions in `to` read it. Writes include calls to its setters. |
| `getter_flow` | Functions in `from` write the global; functions in `to` read it only through calls to its getters. |
| `lock_sync` | Functions in `from` perform giving operations on the lock object (`inc`, `clear`, `release`, `wake`); functions in `to` perform taking operations (`dec`, `set`, `acquire`, `wait`). `rmw` counts on a side only when no operation names that side. `rva` is the start of the object. `detail` lists the roles seen. |
| `callback_reg` | Code in `from` takes the address of the function at `rva`, which is in `to`. `writers` counts the registration sites. `detail` says where the address went: `global 0x..`, `arg N to 0x..`, `field`, `stack` or `taken`. |

Other coupling fields:

- `from` and `to` are `{id, label}`.
- `clusters` is the number of clusters that touch the object.
- Rows of the same `kind` between the same `from` and `to` are folded into the best-scored one. `objects` counts them.
- `crosses` means exactly one of the two clusters is on the far side of the boundary.
- `score` is the kind's weight (3 for a lock, 2 for a callback, 1.5 for getter flow, 1 for a global), × 2 when the edge crosses the boundary, × 1.5 for an asymmetric lock, × 2 / `clusters`.

Each operation on a lock global has a role:

| Role | Operation |
|---|---|
| `inc`, `dec` | An atomic add of a known sign: `lock inc`/`dec`, `lock add`/`sub`/`xadd` of a constant, or `cmpxchg` of the loaded value plus a constant. |
| `set`, `clear` | `lock or`/`bts` or `xchg`/`cmpxchg` of a nonzero constant; or `lock and`/`btr`, `xchg`/`cmpxchg` of 0, `ResetEvent`, or a plain store of 0 to an object that something sets atomically (the release of a test-and-set lock). |
| `rmw` | Any other atomic read-modify-write. |
| `acquire`, `release`, `wait`, `wake`, `init` | Windows synchronization calls. |
| `store` | Any other plain constant store into the object: an initial value or a reset. |

Other lock fields:

- `span` is the size of the lock object in bytes.
- `roles` counts distinct functions per role.
- `unpaired` lists each pair (`inc`/`dec`, `set`/`clear`, `acquire`/`release`, `wait`/`wake`) that has only one side, such as `dec without inc`. The entry ends in ` (rmw may pair it)` when an `rmw` of unknown direction might be the missing side.
- A lock is `asymmetric` when a pair has only one side and the object has no `rmw` that could be the other side.
- `initial` is the global's first 8 bytes in the file, as hex. It is absent when the memory is zero-filled.
- `sites[]` holds up to 8 entries `{rva, va, func_rva, at, role, op, via?}`, with the first site of each role first. `via` is the wrapper function that performed the operation.
- Locks are listed when they have an unpaired side or are touched by at least 2 clusters, and are touched by at most 32. The ranking factor is 4 for an asymmetric lock, 2 for one with an `unpaired` side only an `rmw` might pair, and 1 otherwise. It is multiplied by 2 when the lock crosses the boundary and by 2 / clusters, so a lock shared by fewer clusters ranks higher.

## `occam.bin.seams`

`occam bin seams <bin> [--by DLLS] [--sink F,...] [--stop F,...] [--min-size N] [--limit N]` finds cut points between code that reaches matching imports or sinks and code that does not, over the whole binary. Give `--by`, `--sink` or both. It works over the direct calls and tail jumps stored in `an_calls`; indirect edges are not followed.

- An import matches as in `split-imports`. Entries are the functions that use a matching import themselves, and the `--sink` functions (as in `split-imports`; their own calls are dropped, so they are leaves). A function is tainted when it reaches an entry.
- `--stop` functions are treated as absent: they are not walked, not counted, and are not entries.
- `--sink` and `--stop` take comma-separated or repeated values, or `@file`, as in `split-imports`.
- Seams are found in the post-dominator tree of the tainted functions, rooted at a virtual node that follows every entry. A gate's subtree holds every function whose every call path to an entry passes through the gate.
- Candidates are ranked by HyperLogLog estimates of closure sizes, which have about 13% error. The best `4 × --limit` (at least 40; every one with `--limit 0` or `--all`) are then measured exactly.
- A gate nested with a gate already listed (one post-dominates the other) and at least 90% of its size is skipped as the same seam.

| Field | Meaning |
|---|---|
| `by[]`, `stop[]`, `min_size` | The arguments as given. |
| `sinks[]` | The sinks, `{rva, va, name}`, thunks followed (stopped ones left out). |
| `functions`, `tainted`, `entries` | All functions, the tainted ones, and the entries (functions using a matching import themselves, and sinks). |
| `gates[]`, `total_gates` | The gates listed, largest `size` first, and the number of candidate gates. |
| `pure_roots[]`, `total_pure_roots` | The pure roots listed, and the number of candidates. |
| `shown`, `truncated` | Gates plus pure roots listed, and whether `--limit` (default 15, for each list) left out one that qualifies, or may have (candidates past the measured ones). |

Each gate is `{rva, va, name, cluster?, entry, sink, gated, pure_above, size, closure, imports[], sinks[], roots[], total_roots, next?}`:

- `gated` counts the functions that reach the entries only through the gate.
- `pure_above` counts the match-free functions those reach without passing through the gate.
- `size` is `gated + pure_above`: the code that replacing the gate frees of the matches. Gates smaller than `--min-size` are left out.
- `entry` means the gate uses a matching import itself; `sink` means it is a sink.
- `closure` counts the functions the gate reaches.
- `imports` lists the matching imports in its closure, most used first, up to 6. `sinks` lists the sinks in it (`{rva, va, name}`, by address, up to 6).
- `roots` holds up to 3 gated functions that no other gated function calls, ranked by estimated closure: `{rva, va, name, closure_estimate, chain[]}`. `chain` is the post-dominator chain from the root down to the gate: the functions every path from the root to an entry passes through.
- `next` is the gate's immediate post-dominator, the next gate below it.

Each `pure_roots[]` entry is `{rva, va, name, cluster?, closure, tainted_callers, caller}`: a function that reaches no entry and is called by tainted functions. They are ranked by exact closure size; those smaller than `--min-size` are left out. `caller` is one of the tainted callers.

## `occam.bin.ptrs`

`occam bin ptrs <bin> <addr> --count N` reads pointer-sized values.

| Field | Meaning |
|---|---|
| `rva`, `va`, `width` | Where reading started; `width` is 8 (or 4 in a 32-bit image). |
| `pointers[] {index, rva, value, target_rva?, what?}` | `what` names the target: `fn NAME`, `import DLL!NAME`, `vtable NAME`, a string literal, `&LABEL (Class object)`, a label, or `null`. |
| `stopped?` | Why fewer than `--count` values were read (the end of mapped data). |

### `occam.bin.deps-batch`

`occam bin deps <bin> <rva> <rva>...` or `--targets-file FILE` (`-` for stdin, one target per line or comma-separated) walks each root in one process. The report holds `depth`, `roots[]` (one `occam.bin.deps` body per root, without `schema` and `binary`, and with the same `--only` categories left out) and `filters` as above.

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

## `occam.spv.sass-audit`

`occam spv sass-audit --json` audits SM120 SASS text against the 29 SASS King patterns.

- `patterns[]`: the catalog, `{id, slug, name, category}` for ids 1–29.
- `listings[]`: one per input.
  - `source`: the path, or `<stdin>`.
  - `warnings[]`: no instructions found, architectures other than `sm_120*`, functions without scheduling control.
  - `listing_findings[]`: findings across functions (pattern 15).
  - `functions[]`: `{name, arch?, instructions, control, max_register?, findings[]}`. `control` is true when every instruction has a stall/scoreboard field; `max_register` is the highest `R` index named.

A finding is `{pattern, slug, name, category, signal, summary, metrics, evidence[], evidence_total}`:

| Field | Meaning |
|---|---|
| `signal` | `structure` (signature recognised) or `cost` (static runtime-cost signal: local-memory traffic, slowpath calls, reconvergence regions, R2UR, rematerialized constants, unfused multiply-add, vectorizable scalar accesses). |
| `metrics` | Counts keyed by name (`stl`, `ldl_lu`, `frame_bytes`, `max_group`, `producer.LDG`, `mufu.RCP`, `op.<mnemonic>`, ...). |
| `evidence[]` | `{offset, text}` instructions, at most `--evidence`; `evidence_total` counts them all. |

`occam spv stats --audit --json` puts the same listing object (without `schema`) under `executables[].internal_representations[].sass_audit` for text representations the driver returns as SASS.
