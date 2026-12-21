# occam-bin

Pure-Rust binary reverse engineering for Windows PE images: a persistent SQLite index with budget-bounded queries, a user knowledge overlay, PDB symbolization, function-bounded x64/x86 disassembly, PE inspection, and wildcard AOB scanning. [`occam-decomp`](../occam-decomp/README.md) decompiles from the same index.

## The index

`occam bin <command> <binary>` indexes the binary on first use and reuses the result afterwards.

- **Where it lives.** The index is stored at `%LOCALAPPDATA%\occam\bin-db\<sha256>.sqlite`, keyed by the SHA-256 of the file's contents. To store it elsewhere, use `--db` or `OCCAM_BIN_DB`; either takes a `.sqlite` file or a directory.
- **Concurrency.** The database uses WAL mode, so any number of readers can query it while annotations are written.
- **Building.** A build runs on all cores into a temp file, which is then moved into place. If two processes index the same binary at once, one result is kept.
- **Rebuilding.** `--force` rebuilds the index and keeps the user overlay.

### Memory dumps and rebased images

- **Layout.** `--layout auto` (the default) detects memory-dumped images, whose raw offsets equal RVAs, from the section table and `.pdata` sanity.
- **Raw files.** `bin data` reads any file that is not a PE (or any file with `--layout raw`) as plain bytes at file offsets, so asset tables, archive TOCs and databases decode without scripts. Schema types beyond integers, floats and pointers: `cstr` (inline, NUL-terminated), `cstr[N]`, `off_cstr`/`off_cstr64` (file offset of a string, plus `--str-base`), `rel_cstr`/`rel_cstr64` (self-relative), `lenstr8/16/32`, `bytes[N]`, `skip[N]`/`pad[N]`, a `be` suffix for big-endian, `:hex`/`:bin` display and `:N` C-style bitfields. `--scan-magic <hex>` decodes a record at every match of a byte pattern (`--offset-delta`, `--limit`/`--all`).
- **Image base.** For dumps, the runtime image base is detected by voting over absolute pointers to `.pdata` function starts.
- **Rebased images.** For a rebased image in normal file layout, pass `--rebased` to run the same detection.
- **Explicit overrides.** `--image-base` and `--layout file|virtual` set these directly.

### What is indexed

| Table | Contents |
|---|---|
| `functions`, `ranges` | `.pdata` functions, with chained unwind chunks folded into their parent. Also leaf functions and `jmp` thunks found from calls, tail jumps, `lea` callbacks, data pointers, exports, the entry point and vtable slots. Thunks record their target, which is an IAT slot for import thunks. |
| `xrefs` | `call`, tail `jmp`, `icall`/`ijmp` through RIP slots, RIP-relative `read`/`write`/`lea`, absolute `imm`, and aligned `ptr` data pointers. Each is attributed to its enclosing function (`from_func`). |
| `strings` | ASCII and UTF-16LE strings, including Rust's unterminated literals (8 characters or more) and its `format_args!` length-prefixed template pieces, so they are linked to their references. A shorter run without a terminator counts only as such a piece or when UTF-8 text runs on to a NUL, so referenced binary data (GUIDs, float constants) is not text. Tail-merged literals referenced mid-string get their own entries. |
| `consts` | Instruction immediates, attributed to functions. Small values (−16..16) and stack adjustments are skipped. |
| `symbols`, `imports`, `exports` | PDB procedures and publics, exports, IAT imports, RTTI names (`Class::vftable`, `Class::vfN`, type descriptors, COLs), and thunk names. |
| `rtti_types`, `rtti_cols`, `rtti_bases`, `vtables`, `vtable_slots` | MSVC x64 RTTI: demangled `.?AV`/`.?AU` names, complete object locators, class hierarchies, and vtables with their slot functions. |
| `user_symbols`, `user_structs`, `user_struct_fields` | The overlay: names, C signatures, comments, provenance and confidence, plus struct layouts. |

### Name priority

Names resolve in this order: user overlay > PDB > RTTI/vtable > exports > imports > thunks.

Anywhere a target is expected, you can use any of these forms:

- a hex address, VA or RVA, with or without `0x` (`5543660` is `0x5543660`)
- `FUN_<va>`
- an exact name
- a `Class::method` suffix
- any of the above with `+off` (hex) appended

## Commands

```powershell
occam bin index game.exe                                   # build or report (counts, timings, DB path)
occam bin xrefs game.exe 0x140123450                       # refs to an address/symbol (incl. via thunks); --all for every one
occam bin xrefs game.exe Player::Tick --from               # what a function references
occam bin xrefs game.exe 0x7c21ad0 --via-base              # plus [rcx+8] after lea rcx,[0x7c21ac8] (base up to 0x100 below)
                                                           #   and table rows: [rdx+r10+0xc] / [r10+rdx*8+0xc] after lea r10,[base] (indexed, stride)
occam bin xrefs game.exe 0x76d63bc --base 0x76d5cd0        # the same through one table's start, however far below
occam bin reads game.exe 0x92db3b0                         # every reader of one global: loop/pointer/null_checked/null_pointer/compare
occam bin reads game.exe 0x76d63bc --size 4 --base 0x76d5cd0  # also row writes/reads through the table's start (hinted when no write is found)
occam bin reads game.exe 0x9a35ff0 --size 4                # ring[p].field far past its start ([base+0x11e50*p+0x40]): element p, no --base needed
occam bin xrefs game.exe 0x928e5e0 --through-getters       # also the calls to getters returning it or a value loaded from it
occam bin flow game.exe 0x928e5e0 --hops 4                # its value through getters, stores into globals and job callbacks
occam bin call-args game.exe 0x1ef8b50 --callee 0x1c86590,0x21c3a50  # each call's Win64 args in order: imm, &fn, "str", [global], call#k, arg0+off, &[rsp+x]{fields}
occam bin call-args game.exe Registry::Init                # every call the function makes, with its arguments
occam bin call-args game.exe 0x1ef8b50 --callee 0x1c86590 --depth 1   # arg1 <- {0x10 x3, ?}: its own args from each caller
occam bin hash game.exe player_ped weapon_pistol --fold lower         # joaat of each name: code immediates, data bytes
occam bin hash game.exe --names names.txt --algo joaat,fnv1a-32 --table 0x7a1c000 --stride 24 --field 4 --count 300   # + a descriptor table's hash column
occam bin hash game.exe --strings --fold lower --found    # indexed strings whose hash the binary holds
occam bin xrefs game.exe "failed to load"                  # string literal -> referencing code
occam bin strings game.exe "shader" --refs                 # case-insensitive substring search, with who references each
occam bin strings game.exe "^shader_\w+" --regex -i        # regex search; case-sensitive without -i
occam bin rtti game.exe --filter Weapon --vtables --slots  # classes, bases, vtables, slot methods
occam bin const game.exe 0x9E3779B9                        # immediates by function (32-bit sign/zero extensions too)
occam bin rtti game.exe 61ceed0                            # what a vtable/slot/RTTI address is: class, slots, constructors
occam bin ptrs game.exe 61ceea0 --count 34                 # qwords with what each points to (functions, vtables, strings)
occam bin graph game.exe Player::Tick --depth 2 --dir both --collapse-thunks
occam bin path game.exe WinMain Player::Tick               # shortest call path
occam bin path game.exe 0x5b88540 0x75eae98                # to a global: ends =[read at F+0x38]=> DAT_x
occam bin path game.exe 0x81b270 0x43ad8b0 --include-vtables --include-data-refs --stop 0x1662430 --max-depth 16
occam bin reachable game.exe --from 0x81b270 --to 0x5a75e50,0x1adcc20,0x55de048   # direct, vtable, global or callback
occam bin field-scan game.exe --disp 0xc:2 --disp 0x18:8   # one base register reading a word at +0xc and a qword at +0x18
occam bin field-scan game.exe --disp 0x1450                # every [reg+0x1450] access
occam bin field-scan game.exe --disp 0x1124 --writes       # only stores and read-modify-writes ([reg+0x1124]); --reads for loads/compares
occam bin vcall-sources game.exe --globals 0xabcc310 --slot 0x60   # vtable calls on the object in a global
occam bin vcall-sources game.exe --tls 0x12a8              # ... on objects reached from a TLS slot
occam bin struct-access game.exe Player::Tick --reg rcx --depth 2   # [base+off] layout recovery
occam bin struct-layout game.exe --global g_Player --json  # merged over every reader of a global pointer
occam bin struct-layout game.exe --rtti Player             # ... every vtable method of a class
occam bin struct-layout game.exe --root-fn Player::Tick:rcx  # ... one function argument
occam bin data game.exe 0x1402A0000 --schema "id:u32,name:ptr,fn:ptr" --count 16
occam bin data game.exe g_Player --schema @Player          # read with a user struct
occam bin data assets.toc 0x10 --schema "name:off_cstr,kind:u16,flags:u16:hex" --count 64 --str-base 0x800   # any non-PE file: file offsets
occam bin data assets.toc 0 --schema "id:u32be,name:lenstr16,path:cstr" --count 100 --plain   # variable records back to back, tab-separated
occam bin data shaders.db --scan-magic "44 58 42 43" --offset-delta -8 --schema "size:u32,hash:bytes[8],skip[4],ver:u8:4,kind:u8:4" --all --json
occam bin data game.exe 0 --layout raw --schema "mz:cstr[2],e_lfanew:u32@0x3c:hex"   # a PE read as plain bytes
occam bin disasm game.exe Player::Tick                     # the whole function, annotated with names, strings, vtables, comments
occam bin disasm game.exe 0x1662454 --count 12             # 12 instructions from an address, never past the function end
occam bin disasm game.exe 0x1662454 --count 40 --past-end  # ... continuing into what follows the function
occam bin disasm game.exe 0x1662454 --len 0x5a0            # every instruction in 0x5a0 bytes, ignoring function bounds
occam bin disasm game.exe --around-file sites.txt --insns 4  # context around thousands of sites (`-` = stdin)
occam bin deps game.exe 0x221edc0 --only imports,indirect --exclude-dll api-ms-win-crt,VCRUNTIME140
occam bin deps game.exe --targets-file callbacks.txt --depth 5 --only strings   # one summary line per root
occam bin impact game.exe 0x21b8f30 --reach 6             # what cutting a function leaves unset for the rest
occam bin split-imports game.exe 0x574d1a0 --by d3d12_xs,xg_xs   # which callees bring in the GPU imports, and the one call cutting them
occam bin split-imports game.exe 0x574d1a0 --by d3d12_xs --sink 0xad0ad0,@sinks.txt --stop 0x6dc20   # internal sinks count too; taint stops at --stop
occam bin analyze game.exe                                 # once per binary (seconds): accessors, callbacks, locks, subsystems, couplings
occam bin clusters game.exe --taint d3d12_xs,xg_xs         # subsystems using the GPU DLLs most, with labels, strings, RTTI and entries
occam bin couplings game.exe --locks-only                  # locks shared across subsystems or missing a side (dec without inc)
occam bin couplings game.exe --cluster water_draw          # globals, locks and callbacks one subsystem shares with others
occam bin seams game.exe --by d3d12_xs                     # the gates every call path to the imports passes, largest first
occam bin seams game.exe --sink 0xad0ad0                   # the same towards an internal function
occam bin ir game.exe Player::Tick --json                  # typed bit-vector/float SSA over the CFG (see occam-decomp)
occam bin ir game.exe Player::Tick --inline-depth 2 --slice-store g_Player:8 --json
occam bin annotate game.exe 0x140123450 --name Player::Tick --sig "void __fastcall Player::Tick(Player *this, float dt)" --comment "per-frame update" --provenance "xrefs+strings" --confidence 0.8
occam bin rename game.exe FUN_140123450 Player::Tick
occam bin annotate game.exe 0x4d9c140 --role allocator    # deps counts calls to it as allocations, every run
occam bin struct game.exe add Player --size 0x40 --field 0x10:float:health --field "0x18:Weapon *:weapon"
occam bin struct game.exe update Player --field 0x20:u32:flags --remove-field 0x18
occam bin struct game.exe show Player
occam bin sql game.exe "SELECT kind, count(*) FROM xrefs GROUP BY kind"   # read-only, bounded
occam bin sql game.exe --schema                            # tables, columns and what values mean
occam bin sql game.exe "SELECT printf('0x%x', rva) FROM functions WHERE size > 0x4000" --plain > big.txt   # bare rows, every one
```

### Command notes

- **Output.** Every query supports `--json` and has a `--limit`. Text output is compact, and results cut by `--limit` are reported on stderr.
- **Row limits.** Every command with `--limit` (`xrefs`, `const`, `sql`, `strings`, `rtti`, `struct-access`, `icall`, `vcalls`, `deps`, `field-scan`, `hash`, `vcall-sources`, `impact`, `reads`, `flow`, `split-imports`, `clusters`, `couplings`, `seams`, `sym --find`, `scan`) takes `--limit 0` or `--all` for every row. When `--limit` cuts their output, they print `TRUNCATED: showing N of M ... (pass --all or --limit 0 for all)` on stderr, so stdout stays rows only and can be piped (`--around-file -`); `--json` has `truncated`, `shown` and `total` for the main list (`sql`: `truncated`, `returned`, no total; `seams`: `truncated` and `shown`). See [docs/json-schemas.md](../../docs/json-schemas.md#row-limits-every-occam-bin-command-with---limit) for each command's list. `scan --json` and `sym --find --json` are objects (`{pattern|query, hits|symbols, shown, total, truncated}`), and `scan` counts every match. `struct-access --accesses` lists individual accesses (formerly `--all`). `sql --plain` prints tab-separated rows without a header or footer, every row unless `--limit` is given.
- **Walk caps.** `deps --max-functions` (default 4096), `split-imports --max-functions` (default 4096), `impact --max-functions` (default 20000), `flow --max-nodes` (default 64) and `graph --max-nodes` (default 200) bound their walks; 0 means unlimited. When a walk hits its cap, text output prints `TRUNCATED: closure reached --max-functions 4096 (pass --max-functions N or --max-functions 0 for unlimited)` (`cut`, `flow`, `graph` for the others) on stderr; `--json` has `closure_truncated` (`cut_truncated`, `nodes_truncated`, `truncated` for `graph`) instead.
- **`call-args`.** Reads registration and builder tables out of a function: for each call to `--callee` (every call without it), in address order, what `rcx`, `rdx`, `r8`, `r9` and the stack argument slots hold, from a forward dataflow over its blocks (immediates written 8 to 64 bits wide, sign and zero extension, constant `or`/`and`/`shl`/`inc`..., addresses of functions, strings and globals, a global's value, the function's own arguments plus an offset or their low bytes (`(u32)arg2`, `(i32)arg0`), fields loaded through an argument, a call's result or a global pointer (`dword[arg0+0x10]`, `[call#1+0x48]`), copies, stack spills). An 8- or 16-bit write (`mov r8b, 1`) leaves only those low bytes known (`width`). A call's result passed to a later call shows as `call#k`; a pointer to a stack object lists the fields written into it before the call; trailing argument registers that still hold what an earlier call left are no arguments and are not listed. `--depth N` follows the function's own arguments into its callers, N levels up: `arg1 <- {0x10 x3, 0x20, ?}` (at most 64 call sites each). Values that differ between paths, `xmm` arguments and anything computed show as `?`; the header line counts how many arguments resolved. Fields in [docs/json-schemas.md](../../docs/json-schemas.md).
- **`hash`.** Hashes names (arguments, `--names FILE`, or every indexed string with `--strings`) with `joaat` (Jenkins one-at-a-time), `fnv1-32`, `fnv1a-32`, `fnv1-64`, `fnv1a-64`, `murmur3-32` or `crc32` (`--algo`, several at once; `--fold lower|upper` first; `--seed`), and finds each value in one pass: code immediates (as `const`), bytes in every non-code section (aligned to the hash width, or anywhere with `--unaligned`), and the hash column of a `--table ADDR --stride N --field OFF [--count N]` of records, which also lists the rows no name matched. `--found` lists only names found.
- **Versioned JSON.** `index`, `xrefs`, `sql`, `call-args`, `struct-access`, `struct-layout` and `ir` reports start with `schema`, `schema_version` and `binary` (path, SHA-256, size, image base). The fields are pinned in [docs/json-schemas.md](../../docs/json-schemas.md).
- **`struct-access`.**
  - Follows the pointer along the function's control flow (each block starts with the union of its incoming states) through register copies, stack spills, and nested pointer loads (`--deref`).
  - With `--depth`, it also follows callees the pointer is passed to as an argument.
  - Reports width, int/float/vector, load/store/rmw/addr, compared or stored constants, and virtual-call slots.
  - Follows thunks to the function they jump to.
  - Starts at the exact address given, even inside a function.
  - Lists every place the pointer escapes the walk: calls beyond `--depth` or into imports, indirect calls, tail jumps (including thunks into imports and `jmp [reg+disp]`), pointer stores, indexed `[ptr+idx*s]` accesses, the 64-function limit, pointers dereferenced past `--deref`, and branches with the pointer live into code the walk does not cover (before a mid-function start, another chunk, or switch cases past the function's code). `complete` is true only when there are none.
- **`struct-layout`.**
  - Runs the struct-access walk from every place an object is reached: each `mov r64, [rip+G]` of a global pointer (`--global`), each vtable method of an RTTI class with `this` adjusted for secondary vtables (`--rtti`), or one function argument (`--root-fn fn:reg`).
  - Merges them into one field map keyed by offset and width, listing the functions that load, store, modify or take the address of each field, int/float hints, constants written and compared, and virtual-call slots.
  - Also lists merged escapes, code that may reach the object unwalked (virtual dispatch, address-taken globals or functions), and global writers and direct callers. `complete` is true only with no escapes and nothing unresolved.
- **`disasm` bounds.** A target inside a function is listed to the end of its code extent: the range holding it plus any chained chunks right behind it (other chunks are not followed). `--count N` stops at N instructions or the function end, whichever comes first; `--past-end` lets it run on. `--len` lists every instruction starting in the bytes asked for (the last one whole), ignoring the function. Outside any function, without `--count` or `--len`, the listing stops after 256 instructions. A listing that ends before what it covers (its function or `--len` bytes) or at that cap ends with a `TRUNCATED at ...` line. JSON gives `stop_reason` (`function_end`, `length`, `count`, `window` for a finished `--around` window, `cap`, `end_of_data`), `truncated`, and `function_end_rva` when the start is inside a function.
- **`data` schemas.** A schema is `name:type` fields separated by commas, where `@0x10` pins a field's offset. Supported types are `u8`–`u64`, `i8`–`i64`, `f32`, `f64`, `ptr`, `rva`, `char[N]`, `bytes[N]` and `T *`.
- **`data` pointers.** Pointers resolve to imports, functions, vtables, strings, objects whose first field is a vtable, or labels.
- **`data` and `.bss`.** An address without file bytes (a section's zero-initialized tail, or outside the image) is an error that says so; read a memory dump for runtime values. A read that runs into such memory stops and reports why.
- **`graph` and `path` edges.** Direct calls by default. `--include-vtables` in `graph` adds an edge from each function that installs a vtable to every method in its slots (`vtable_installs` + `vtable_slots`). `path` and `reachable` follow dispatch instead (rapid type analysis): a vtable is live once a reached function installs it, and a virtual call `call [vptr+slot*8]` (also guard-dispatched) in a reached function goes to that slot of every live vtable, so a constructor or a lazily initialized singleton's getter reaches none of the methods it installs, and a call through slot 0x50 never reaches the method at 0xe8. The hop names the slot, the call site and the installer: `=[vtable vftable_x+0x88 at F+0x1c, installed by Ctor]=>`. `--include-data-refs` adds an edge from each function that takes a function's address (`lea` or an absolute immediate), as callback registration does. `--include-globals` adds an edge from each call through a function pointer in a global (`call [g]`, or `mov reg, [g]` then `call reg`) to the functions stored into it: its initial value in the file, functions whose address code loads and stores there, and what callers pass to a setter that stores its argument there. `--stop` functions are reached but never expanded. Paths print non-call hops as `=[vtable ...]=>` and `=[lea]=>`; JSON nodes carry `via`. A `path` to data (a global) ends at the nearest function that reads, writes or takes its address, then `=[read at F+0x38]=>` the global (a `data` node), so it agrees with the globals `deps` lists.
- **`deps` filters.** `--only` picks categories (`tls`, `imports`, `indirect`, `globals`, `syscalls`, `allocators`, `stopped`, `strings`, and `functions` for the JSON closure list). `--dll` and `--exclude-dll` keep or drop import findings by DLL substring. `self_contained` still describes the whole closure.
- **`deps` strings.** The string literals the closure references, with the depth of the shallowest function using each. They often name an unlabeled subsystem.
- **`deps` batches.** Several targets, or `--targets-file` (`-` for stdin, one per line or comma-separated, `#` comments), are walked in one process with one index open. Text output is one summary line per root with its category counts; with `--only`, each shown category's findings follow on one line, deduplicated and cut at `--limit`.
- **`deps` allocators.** Calls to CRT and OS allocators by name, to `--allocator` functions, and to functions declared with `annotate --role allocator` (kept in the overlay, so every run counts them).
- **`field-scan`.** Functions accessing `[reg+disp]` for every `--disp` through the same base register value (followed across branches), each access with its width, kind, the mask an `and` applies to the loaded value and whether the loaded value is dereferenced. `--writes` keeps only stores and read-modify-writes, `--reads` only loads, compares and read-modify-writes (neither keeps `lea`); `--in F,...` limits the functions, `--base rcx` the register. A whole-binary scan over every function's code, on all cores.
- **`vcall-sources`.** Calls through a vtable slot on objects from a function's return, a global or a TLS slot, following the object through field loads, register arguments into callees and returns back out (not through memory other than the loads).
- **`reachable`.** For each target: `direct` when calls alone reach it, else `vtable` when following the vtables code on the way installs does, else `global` when following calls through function pointers stored in globals does, else `callback` when following taken function addresses (registrations, function tables) does, else `none`. A thunk target is shown with the function it jumps to. Each target gets the shortest path of its most direct kind, so a function called directly during init is not reported as reached only through a vtable.
- **`impact`.** Before cutting functions, lists the globals the rest of the program reads that only the cut sets: written only by the cut, set nonzero only by it (`non_zero_exclusive`: the rest stores constant 0, as a shutdown clearing a singleton pointer does, or writes at an unknown index that may land elsewhere), or set by it to a constant that an outside read compares with (`while (g != 1) Sleep(1)`). Reads are ranked: a null pointer dereferenced, a wait loop for a value only the cut writes, a wait loop, a pointer, a loop. The cut grows by the functions only it calls; `--exact` keeps just the given ones, and `--reach N` takes everything reached in N steps (calls, vtable installs, taken function addresses), which catches writers behind callbacks; `--stop F` keeps a shared helper (timer, logger) out of it. Each global carries how deep and by how many paths its writers were reached and how widely they are referenced elsewhere (indirect uses included); `--sort depth|paths|references` puts what only shared helpers write last. Writes and reads are byte ranges, made directly or through a pointer to the global (from a `lea`, a copy, an added offset, an argument passed on to a callee, a getter's return), so a field the cut sets through `&g` matches a read of `[g+8]`. A pointer that is tested against zero first (on the loaded register, a copy, or by `cmp [g], 0` before the load) isn't flagged as a null dereference.
- **`impact` completeness.** Every report lists the indirect edges leaving the cut (unresolved `call reg` and calls through writable globals, vtable and function-table dispatch, indirect tail jumps, function addresses taken), with their sites; with any of them, the text output says `INCOMPLETE` and that 0 globals found is no proof of no effect.
- **Getters.** A getter is a side-effect-free straight-line function of at most 64 bytes returning a global's address, value, or a value loaded from it (`return g[i]->field_1d50`), in `rax`, `xmm0` or through an out pointer. `reads` lists the getters of the global with their callers, `xrefs --through-getters` lists the calls to them as references of kind `getter`, and `flow` follows their results.
- **`flow`.** The value of a global a few hops out: its readers, its getters and their callers, the globals the value is stored into and their readers, and a callback stored beside such a global in the same function (a job struct handed to a queue) reading the field from its first argument. Each site says what happens to the value: loaded, dereferenced at an offset, called through, stored, passed as an argument, returned. Readers are swept in address order (registers, copies, stack spills); arguments into callees and heap objects are listed, not followed.
- **`analyze`.** A whole-binary pass run once per index (seconds on a 400k-function game) and stored in its `an_*` tables:
  - thin getters and setters;
  - callback registrations (function addresses stored into globals or objects, or passed to calls);
  - atomic and wait/wake operations on globals, also through wrapper functions given the global's address, grouped into lock objects with the functions on each side;
  - subsystem clusters (Louvain over calls, callbacks, shared globals, vtables and strings, with hubs left out and oversized communities split again);
  - the DLLs each cluster uses, directly and by reach. Reach follows direct calls, but not through a hub, and not into a shared function from another subsystem. A shared function is a non-hub function called from 8 or more subsystems other than its own (`an_members.caller_clusters`, about 1% of called functions on a large game). It keeps its own DLLs and passes them to callers in its own subsystem only, so a pool allocator using the GPU memory DLL does not mark every subsystem that allocates as a GPU user;
  - the couplings between clusters.

  `clusters`, `couplings` and `seams` read the stored pass and run it first if it is missing.
- **`seams`.** `split-imports` generalized to the whole binary. In the post-dominator tree of the functions that reach the imports matching `--by` or the `--sink` functions, each gate is a function that every call path from many others to those imports passes through. Replacing the gate frees those functions of the imports, along with the pure code they call. Gates are ranked by that mass and listed with the chains from their largest roots down to them. Also listed are the largest import-free call trees called from tainted code. Only direct calls and tail jumps are followed.
- **`split-imports`.** Each direct callee of a function is `pure` or `tainted` by the imports matching `--by` (DLL or name substrings) and the `--sink` functions (internal functions, not walked into) in its `deps` closure. `--stop` functions are not walked into, so taint does not cross them. Code reached only through a stored callback or a vtable is not walked: it shows up in the indirect-edge counts. A tainted one lists the functions calling those imports and its `cut`, the deepest function every call path to them passes through, and every callee counts the indirect edges its closure leaves by. The same cut chain is given for the whole closure.
- **`reads`.** For getters returning a global pointer value, the report keeps the original load and adds the direct call sites with the getter in `via`. Classification follows RAX and copies for up to 24 straight-line instructions. A file value of zero does not prove a null value at runtime.
- **`vcalls` receivers.** Each listed call site says which vtables the object it calls through can have, when the calling function shows it: it installs the vtable (`installed`), a callee given the object in `rcx` does (`constructed`: a constructor, whose last install wins over its base constructors'), a callee returns such a new object (`returned`), the object is a global with an installed vtable (`global`), its pointer is loaded from a global that stores put such objects into (`stored`), or it is `this` of a virtual method (every vtable holding the method, and their derived vtables). `--vtable V` keeps the sites whose receiver can have `V` or a vtable of a class derived from `V`'s (RTTI; `--exact` for `V` alone), `--func F` those that can reach `F` through the slot (the slot is `F`'s when no offset is given). Sites with no evidence are counted and listed with `--untyped`. Objects in stack slots, in other registers than `rcx` at entry, or stored in fields of other objects are not traced, so a filter can drop real callers: check `untyped`.
- **Ring buffers and slot tables.** `reads` and `xrefs --via-base` follow, without `--base`, the elements of a table at the nearest global below the target whose address code takes, however far below, when no address between them is taken (another object would start there) and their stride is known: `[rcx+rax+0x40]` after `imul rax, rax, 0x11e50` (also scaled in 32 bits then `movsxd`/`cdqe`, or in steps), `[r9+rax*8+0x1a0]`, a pointer stepped by the record size, or a record pointer passed to a callee. Each such access names the `element` that covers the target. Two indexes into one access (`[ring+p*0x11e50+i*8+off]`) keep only their common stride (8 there), so such an access may match other fields too.
- **Guard dispatch.** On Windows x64, `icall` traces RAX at calls through the PE guard dispatch pointer or its jump thunk. `vcalls` includes slot loads traced in straight-line code. A slot alone does not establish a unique runtime target.
- **`icall` size.** Each target lists up to `--vtables` (default 2) of the vtables holding it, each with up to `--installs` (default 1) of its constructors or destructors, and says how many more there are.

### Escape soundness test

`cargo test -p occam-bin --test struct_escapes` builds a small PE in memory (functions assembled with iced-x86, plus headers and `.pdata`) in which each function hands the tracked pointer on in one way: pointer arithmetic, a spill across a stack adjustment, `rep stos`, a returned `this`, a conditional tail jump and so on. A report is sound when the resulting access is listed or the report is not `complete`. Cases that are unsound today are marked with the reason; fixing one means deleting its mark, and the test fails if a new case becomes unsound.

### Index-free commands

These commands do not build or read the index:

```powershell
occam bin sym app.exe 0x14002a310 --pdb app.pdb            # PDB fn+off and file:line
occam bin pe app.exe --exports --filter Create
occam bin scan app.exe "48 8B 05 ?? ?? ?? ??" --section .text
occam bin sym game.exe 0x530db33 0x2495a12 0x2a6f34b       # stripped stack: FUN_<va>+0x<off> each
```

`sym` and `scan` name an address by its PDB symbol, then a PE export, and otherwise by the `.pdata` function containing it (chained unwind chunks count as their root function): `FUN_<va>` at its start, `FUN_<va>+0x<off>` inside. A symbol without a length (a PDB public or an export) only names the address when no unnamed `.pdata` function starts between them. Leaf functions have no `.pdata` entry, so addresses inside them stay `<unknown>` here (the index knows them; use `disasm`). `sym` prints the section of an unknown address. In `--json`, both report `symbol` (the label), `symbol_rva`, `offset` from it, and `function_rva`, the containing `.pdata` function.

Part of the [occam](../../README.md) workspace. MIT licensed.
