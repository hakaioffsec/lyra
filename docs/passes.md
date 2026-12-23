# Passes, Presets, and Contracts

All IR passes are **off by default** and run in the fixed order below. Unsupported constructs stay intact, and each pass enforces bounded per-function and per-module limits.

## Built-in presets (`--preset`)

| Preset | Focus | Key passes |
|---|---|---|
| `balanced` | Low-overhead default hardening (no VM or flattening) | `--array-encode-indexed`, `--string-enc` (`--string-lazy`), `--function-clone`, `--function-merge-heterogeneous`, `--arg-pack`, `--block-outline`, `--opaque-predicates-coupled`, `--shuffle-layout`, `--indirect-global-extended`, `--indirect-call`, `--gep-dynamic`, `--mba-advanced`, `--constant-blind` (`-fp`, `-icmp`), `--opaque-symbols` |
| `balanced-vm` | Loop-safe VM + balanced native hardening | Adds `--virtualize` (`--vm-superinstructions`, `--vm-handler-diversify`, `--vm-handler-nonlinear`, `--vm-keyed-bytecode`, `--vm-opaque-dispatch`, `--vm-skip-loops`) to `balanced`, keeping unbounded/nested CFG loops, >16-trip loops, and transitive in-hot-loop callees native while keeping loop-free and small constant-bounded (`<= 16` trips, depth `1`, `<= 32` total trips) functions eligible |
| `vm-hardened` | Focused opaque-dispatch VM hardening | `--array-encode-indexed`, `--string-enc` (`--string-lazy`), full `--virtualize` stack (including loop-containing eligible functions), `--constant-blind` (`-fp`, `-icmp`), `--opaque-symbols` |
| `max-advanced` | Full non-import stack with linear MBA | All 18 non-import passes with `--mba-advanced`, `--string-lazy`, and full VM/flattening stack |
| `max-nonlinear` | Full non-import stack with nonlinear polynomial MBA | All 18 non-import passes with `--mba-nonlinear`, `--string-lazy`, and full VM/flattening stack |

Built-in presets compose additively with `--include-function`, `--exclude-function`, `--profile`, and `--import-obfuscate`.

## Pipeline order

| Flag | What it does |
|---|---|
| `--import-obfuscate` + `--import-map SYMBOL=ANCHOR` | Resolve selected C imports at runtime through an explicitly named anchor provider. |
| `--array-encode` (`--array-encode-indexed`) | Keep eligible constant local integer tables encoded; decode scalar reads and fixed-size copies, or apply Klimov–Shamir quadratic power-of-two / coprime mod-`N` physical permutation, dual-identity opaque-zero & inline-MBA-unblinded quadratic rolling keys with per-array seeded shifts, rotated shift-quadratic 3-share keystreams, closed `select`-chosen groups, per-user share refreshing, and deferred-recombination 2-stage split-share fusion (`Xor`/`Add`/`Sub` including Kogge-Stone 2-share `A2B` across `rotl`/`shift` bridges into `Xor`, keeping hoisted keys compact on forced-VM functions). |
| `--string-enc` (`--string-lazy`, `--string-stack`, `--wide-string-global NAME`) | Encrypt eligible byte strings (including safe TU-local privatization of Windows MSVC `/GF` `linkonce_odr unnamed_addr` single-member `comdat any` byte-string literals while keeping addressable ODR variables intact) and explicitly selected UTF-16/UTF-32 globals; decrypt at startup, lazily with atomic caching (`--string-lazy`, including Itanium EH and Windows MSVC EH entry-color blocks), or ephemerally onto the stack from permuted `.rodata` with normal and C++ EH unwind zero-on-exit (`--string-stack`, including bounded non-escaping local readonly slice helpers, fixed integer vector loads, and same-base iterator bounds). |
| `--virtualize` | Turn selected bounded functions into private per-function bytecode interpreted inside the original ABI. |
| `--function-clone` | Split local calls between an original function and an MBA-diversified copy. |
| `--function-merge` (`--function-merge-heterogeneous`) | Merge compatible non-address-taken local functions behind a seeded dispatcher (including heterogeneous parameter lists and `void`/non-`void` peers via typed union slots). |
| `--arg-encode` (`--arg-pack`) | Bijectively encode scalar `i32`/`i64` parameters and returns across direct local calls using a lean rotated shift-quadratic bijection (`t1 = (x * M1) ^ K1 -> t2 = t1 ^ ((t1^2 * C1) << (W/2)) -> rotl(t2, R) ^ K2`) with cross-parameter and return-value context entanglement from a frozen encoded anchor parameter and shared per-site/per-entry runtime-entangled opaque-zero key blinding across both VM and non-VM callers/callees (respecting Windows MSVC EH funclet coloring on callers and supporting non-throwing callees with unused EH personalities; packing narrow integer parameter pairs into encoded `i64` registers for non-VM callees). |
| `--block-outline` | Outline eligible single-block or bounded acyclic multi-block regions into helper functions, including pure entry-color non-EH blocks inside Itanium and Windows MSVC EH-bearing functions while keeping EH pads/funclets intact. |
| `--block-duplicate` | Duplicate eligible multi-predecessor merge blocks across split incoming edges with bounded MBA diversification, including Itanium EH and Windows MSVC EH entry-color blocks while keeping EH pads/funclets intact. |
| `--opaque-predicates` (`--opaque-predicates-coupled`) | Guard branches with known-outcome arithmetic predicates (or live-parameter state-coupled guards through tied-register barriers), including Itanium EH and Windows MSVC EH entry-color branches. |
| `--control-flow-flatten` (`--flatten-keyed`, `--flatten-distributed`) | Route eligible functions and bounded switches through a state dispatcher (with rolling-key state encoding and 2–3 chained dispatchers), including unused EH personalities, bounded Itanium EH (`invoke`/`landingpad`/`resume` with normal-edge continuation trampolines), and Windows MSVC EH entry-color blocks (keeping `catchswitch`/`catchpad`/`cleanuppad` funclets and `[ "funclet"(token) ]` calls intact while spilling funclet-escaping values cleanly to entry static allocas). |
| `--shuffle-blocks` (`--shuffle-layout`) | Shuffle non-entry blocks (including EH-bearing functions while keeping the entry block first, plus module function order and pure SSA DAG instruction scheduling). |
| `--indirect-branch` | Route branches and bounded switches through block-address tables with encoded indices, including Itanium EH and Windows MSVC EH entry-color branches/switches while keeping EH pads and Windows funclets intact. |
| `--indirect-global` (`--indirect-global-extended`) | Route local data references (plus PHI-edge including Itanium `invoke`/`landingpad` and Windows MSVC `catchret` PHIs, and local-alias operands) through immutable pointer tables. |
| `--indirect-call` | Load eligible local call targets from an encoded pointer table, including local calls made from `lyra.vm` functions and Itanium / Windows MSVC EH entry-color blocks while keeping Lyra runtime helpers, `invoke`, and funclet-bundled calls direct. |
| `--gep-offset` (`--gep-dynamic`) | Encode nonzero constant structure/array offsets (plus 1–2 dynamic scalar indices with decoded strides outside transitive hot-loop callees) while retaining the base pointer. |
| `--mba` **or** `--mba-advanced` **or** `--mba-nonlinear` | Mutually exclusive penultimate MBA stage: fixed, seeded linear truth-table, or quadratic/cubic polynomial MBA (including Itanium and Windows MSVC EH-bearing functions). `--mba-advanced` and `--mba-nonlinear` skip low-entropy arithmetic and hot-loop cubic equality rewrites inside unbounded/nested hot loops and their transitive callees while keeping small constant-bounded (`<= 16`-trip) loops and user high-entropy constants protected. |
| `--constant-blind` (`--constant-blind-fp`, `--constant-blind-icmp`) | Reconstruct selected integer literals via register barriers with entropy-tiered prioritization (genuine tier-3 high-entropy user constants receive adaptive headroom up to 24 sites/function while structural bitmasks, powers of two, and synthetic pass coefficients stay capped at 8 sites/function, bounded by 128 sites/module), scalar IEEE-754 `float`/`double` literals bit-exactly (`-fp`), and loop-free non-trivial constant equality checks, dynamic equality checks (promoting nonlinear/PHI/`lyra.array_encode`-mixed sites to shared conjugated SPN + RSA-512 `@__lyra_pf_dyneq_spn` and hardening fast sites with 2-share quadratic permutation polynomials + 2-round Klimov–Shamir T-functions, up to 6/function and 16/module), byte-slice checks up to 128 bytes (chained across 1–3 balanced `<= 56`-byte RSA-512 checks for `memcmp`/`bcmp` including `freeze`/`sext`/`zext`-wrapped MSVC shapes, single-block local byte-equality helpers such as Rust `slice_const_eq`, and inline scalar/vector constant-byte trees, erasing dead secret globals), and switch cases via zero-libcall RSA-512 trapdoor point functions (`-icmp`), including Itanium EH and Windows MSVC EH entry-color blocks. Transitive callees of unbounded/nested hot loops (snapshotted before `--indirect-call` obscures the call graph) skip RSA-512 and heavy dynamic-equality expansion unless explicitly marked `#[lyra::vm]` / `LYRA_VM`, while small constant-bounded (`<= 16`-trip) loop callers retain full coverage. |
| `--opaque-symbols` | Rename eligible internal/private functions, globals, aliases, Lyra-synthesized runtime helpers (including in layered v2/annotated pipelines), and Lyra block labels to neutral seeded identifiers while preserving external/ABI exports and `lyra.no_obfuscate` exclusions. |

## Virtualization details and modifiers

`--virtualize` supports bounded integer/pointer code, switches up to 16 cases, and direct scalar intrinsics (`bswap`, `bitreverse`, `ctpop`, `ctlz`/`cttz`, `fshl`/`fshr`, `smin`/`smax`/`umin`/`umax`, `sadd.sat`/`ssub.sat`/`uadd.sat`/`usub.sat`, `abs`). Under `--vm-opaque-dispatch`, bit-exact IEEE-754 scalar `float`/`double` operations (arithmetic, `fneg`, `fcmp`, FP/int conversions, `bitcast`, scalar FP intrinsics, directly masked `i32`/`i64` register/nonce storage, pooled blinded `ConstantFP` initialization, masked FP `Copy`/`Select`, tag-folded FP returns, volatile FP pool exit wipes, and FP fields in flat aggregates), shared per-module fastcc VM runtime helpers (`@__lyra_vm_read_*`, `@__lyra_vm_read_f_*`, `@__lyra_vm_write_*`, `@__lyra_vm_a2b_*`, `@__lyra_vm_tag_*`, `@__lyra_vm_zinit_*`, `@__lyra_vm_cinit_*`, `@__lyra_vm_eq_*`, `@__lyra_pf_dyneq_spn`, using compact per-pool `PoolCtx` descriptors, outlining small constant-bounded `<= 16`-trip loops while keeping hot unbounded/nested loops inline, renamed by `--opaque-symbols`, with volatile exit wipes of per-invocation stack key and pool contexts), direct local-callee calls (kept non-escaped so downstream `--arg-encode`/`--arg-pack` and `--indirect-call` harden VM-to-local helper boundaries), flat 1–4-field scalar aggregates, checked-overflow intrinsics, AS0 `memcpy`/`memmove`/`memset`, closed SLP vectors (`2..=4`-lane `float`/`double`/integer/AS0-pointer and `2..=8`-lane `i8`/`i16`, including lane-wise FP/integer intrinsics, casts, `fneg`, and integer horizontal reductions), little-endian scalar `i128` graphs (including split-`i64` `mul`, hardware-`ctlz`-accelerated portable zero-libcall `udiv`/`sdiv`/`urem`/`srem` via internal `@__lyra_vm_divrem128`, and `i128` ABI parameters and returns), call sites to non-intrinsic variadic callees with scalar integer/pointer arguments, Itanium exception handling (`invoke`, `landingpad` with `cleanup`/`catch`/`filter`, `llvm.eh.typeid.for`, and `resume` with volatile pool wipe), and Windows MSVC SEH (`invoke` unwinding to single- or multi-block terminal or acyclic chained `cleanuppad`/`cleanupret` regions and single- or multi-block `catchswitch`/`catchpad`/`catchret` handlers, including typed catches, escaping catch defs, destination PHIs, and `cleanupret` / `catchswitch` unwinding across chained cleanups/handlers) are supported transparently. Variadic function definitions, variadic FP call arguments, `i128` external calls, extended/quad FP (`half`/`fp128`), wide/ABI/scalable SIMD vectors, nested MSVC funclets (`within %parent_pad`), non-alloca SSA capture into MSVC funclets, and unsafe frame/ABI contracts stay native. Virtualized functions skip later passes (except VM-boundary `--arg-encode` and `--indirect-call`).

Modifiers (require `--virtualize`):
- `--vm-superinstructions`: fuse adjacent integer ops, compare/select, compare/branch, memory/GEP chains, and pure-integer `SuperDag` expression graphs into shared handlers.
- `--vm-handler-diversify`: synthesize seeded linear-MBA binary handler bodies (up to 2 variants per shape) for proven-defined `i2`–`i64` ops.
- `--vm-handler-nonlinear` (requires `--vm-handler-diversify`): upgrade `i8`–`i64` diversified handlers to quadratic-encode/cubic-inverse nonlinear MBA.
- `--vm-keyed-bytecode`: per-PC/per-word bytecode encoding and barrier-blinded scalar VM constants.
- `--vm-opaque-dispatch` (requires `--vm-keyed-bytecode`): shuffled bytecode slots, keyed transition tables, affine PCs, `indirectbr` handler dispatch, rotated bijective nonlinear register storage with invocation-dynamic nonce addressing, shared blinded commit blocks, periodic `TagCell` integrity checks, complexity-guided 4-function selection, RSA-512 folding of non-trivial 32/64-bit constant `ICmp`/switch cases, and effect-safe return scrubbing.
- `--vm-skip-loops`: keep functions containing unbounded, nested, or large (`> 16` trips or `> 32` total bounded trips) natural CFG loops and their transitive direct in-hot-loop callees native while virtualizing loop-free and small constant-bounded-loop (`<= 16` trips, depth `1`) control/dispatch/auth functions (bundled into `--preset balanced-vm`).
- `--vm-max-functions <N>`: bound cumulative virtualized functions per module (`1..=16`, default `4`).

The VM is not a sandbox, and virtualization does not guarantee runtime secrecy or prevent white-box emulation.

## Supported subset notes

- **Wide strings (`--wide-string-global NAME`):** Requires `--string-enc`. Extends legacy byte-string handling to explicitly named constant private/internal `i16`/`i32` arrays; see [AGENTS.md](../AGENTS.md#wide-string-qualification). Strings needed by TLS or pre-initialization code remain plaintext.
- **Array encoding (`--array-encode`):** Closed local integer arrays on x86-64/AArch64; escaping pointers, volatile/atomic accesses, and startup dependencies leave the array unchanged.
- **Flattening (`--control-flow-flatten`):** Switches up to 16 cases, at most 8 switches per function, within whole-function limits.
- **GEP offsets (`--gep-offset`):** Fixed nonzero offsets on x86-64/AArch64 (8 sites/function, 128/module); `--gep-dynamic` adds 1–2 dynamic scalar indices.
- **Indirect globals (`--indirect-global`):** Local non-TLS data on x86-64/AArch64; startup/shutdown dependencies, imports, and aliases stay direct.

## Import obfuscation contract

Import obfuscation requires explicit `SYMBOL=ANCHOR` bindings:

```sh
lyra --project ./app --output ./app-obfuscated \
  --import-obfuscate --import-map selected_export=provider_anchor
```

The anchor must be a separate ordinary import from the intended provider; it stays visible and keeps that provider loaded.

- Ordinary C calls only: interposition, symbol versioning, weak/ordinal/delay-load imports, and cross-image forwarding are unsupported.
- With Rust 1.100.1, Windows GNU/GNU LLVM imports (including `raw-dylib`) stay unobfuscated.
- A missing export or wrong provider terminates the process with **exit code 127** on first call.
- Do not map calls in loader-locked, signal-handler, or sensitive startup/shutdown paths.
- POSIX requires PIC.

For C/C++, pass the same `--import-obfuscate` and `--import-map` options to both compiler and linker launchers (`CMAKE_C_LINKER_LAUNCHER` / `CMAKE_CXX_LINKER_LAUNCHER`). With MSVC direct linkers (`link.exe` / `lld-link.exe`), add `--linker` to the linker launcher only (`lyra;cc;--linker;--import-obfuscate;--import-map;SYMBOL=ANCHOR;--`). Manual links must supply `-ldl` on Linux or `kernel32.lib` (`-lkernel32` on GNU) on Windows. See [AGENTS.md](../AGENTS.md#invariants) for full rules.
