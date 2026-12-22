# Changelog

All notable changes to Lyra are documented here. Claims reflect measured
behavior on qualified native Linux x86-64 (including static `x86_64` musl smoke),
Linux ARM64 (including static `aarch64` musl smoke), macOS ARM64, Windows
x86-64 MSVC (plus CI-enforced Windows `gnullvm` UCRT Rust executable and `cdylib`
smoke and Windows GNU MSVCRT/UCRT Clang C/C++ suites), and Windows ARM64 MSVC;
see [AGENTS.md](AGENTS.md) and [ROADMAP.md](ROADMAP.md) for supported subsets
and evidence limits.

## Unreleased

## v0.8.0 (2026-12-22)

### VM Resistance-to-Cost Round 2 & Multi-Block Windows MSVC EH Parity
- **Shared cold-path VM write/tag helpers & `ConstantFP` pooling (`src/obfuscator/virtualization.cpp`):**
  Outlines non-loop bijective register writes (`@__lyra_vm_write_{8,16,32,64}`)
  and cold `TagCell` integrity folds (`@__lyra_vm_tag_{8,16,32,64}`) to shared
  per-module `internal fastcc` helpers (renamed by `--opaque-symbols`) while
  keeping hot-loop handlers inline, and collapses duplicate blinded
  `ConstantFP` entries into a single per-function constant pool. Also raises
  loop-resident `SuperDag` fusion to `<= 3` live outputs so multi-accumulator
  loops fuse cleanly without extra bytecode dispatches. Cuts VM `.text` size a
  further **`-2.7%` to `-6.3%`** (`-4.2%` to `-8.6%` instructions) across held-out
  suites (`multitu`, `cpp20_eh`, `coupled`, `protocol`) with flat runtime.
- **Full multi-block & chained Windows MSVC EH VM parity (`src/obfuscator/virtualization.cpp`):**
  Extends `EhMode::MsvcEH` under `--vm-opaque-dispatch` from single-block pads
  to arbitrary multi-block `catchpad`/`cleanuppad` regions with internal control
  flow and acyclic chained `cleanupret`/`catchswitch` unwind chains (still
  failing closed on nested `within %parent_pad` funclets and non-alloca SSA
  capture into funclets).

### Adversarial `--arg-encode` Hardening, Full EH-Aware Non-VM Passes & 128-Byte `@__lyra_pf_memeq`
- **Rotated shift-quadratic `--arg-encode` with shared opaque-zero key blinding (`src/obfuscator/arg_encode.cpp`):**
  Directly addresses a high-budget v0.7.0 adversarial stress-test recovery of a
  standalone non-VM table getter (`v9_tbl_at`). Upgrades `--arg-encode` and
  `--arg-pack` from 1-round linear affine to a lean 4-key / 3-multiply rotated
  shift-quadratic bijection (`t1 = (x * M1) ^ K1 -> t2 = t1 ^ ((t1^2 * C1) << (W/2)) -> rotl(t2, R) ^ K2`)
  with shared per-call-site / per-callee-entry opaque-zero key blinding
  (`(Enc + Zero) ^ XMask`, zero per-key extra barriers) across both VM and
  non-VM boundaries, respecting `colorEHFunclets` entry-color filtering on
  Windows MSVC EH callers.
- **EH-aware unlocking across remaining non-VM passes (`src/obfuscator/*`, `src/ir.rs`):**
  Unlocks Itanium (`landingpad`) and Windows MSVC (`catchswitch`/`catchpad`/`cleanuppad`
  entry-color) EH support for `--indirect-branch` (branches and bounded switches),
  `--block-duplicate` (including pure scalar barrier recognition), and
  `--string-lazy` (falling back to eager constructor decryption for funclet-only
  uses); unlocks unused personalities and bounded Itanium EH (`invoke`,
  PHI-free `landingpad`, `llvm.eh.typeid.for`, `resume`) for
  `--control-flow-flatten` (`--flatten-keyed`, `--flatten-distributed`) via
  normal-edge continuation trampolines while keeping Windows MSVC funclets
  fail-closed. Marks synthetic flattening (`!lyra.flatten`) and indirect-branch
  (`!lyra.ib.index`) constants as tier-1 synthetic so genuine tier-3 user
  secrets always keep priority in `--constant-blind` and MBA.
- **Chained `57..=128`-byte `@__lyra_pf_memeq` (`src/obfuscator/point_function.cpp`, `src/obfuscator/constant_blinding.rs`):**
  Broadens zero-plaintext RSA-512 constant byte-slice equality folding from
  `4..=56` bytes up to `128` bytes by chaining 2–3 balanced `28..=56`-byte
  RSA-512 checks with independent moduli/targets (branchlessly ANDed) across
  `memcmp`/`bcmp` (including MSVC `freeze`/`sext`/`zext` shapes), single-block
  local byte-equality helpers, and inline constant-byte trees, erasing dead
  `57..=128`-byte secret globals.

### Multi-Target `lyra cargo`, `lyra inspect` Diagnostics & Native Windows ARM64 Qualification
- **Multi-target & `--test` harness `lyra cargo` (`src/cargo_cmd.rs`, `src/bin/lyra_wrapper.rs`, `src/bin/lyra_linker.rs`):**
  Adds full `--bins`, `--examples`, `--tests`, `--test NAME`, `--benches`,
  `--bench NAME`, and `--all-targets` selection (automatically pairing package
  libraries alongside binaries/tests/examples/benches), fixes `rustc --test`
  harness interception, and keys multi-unit staging files (`.obf.ll`, `.obf.o`,
  `.link-codegen.stdout`, Windows `.rsp`) by `{crate}{extra}` so parallel
  multi-target builds never overwrite each other.
- **Enhanced `lyra inspect` diagnostics (`src/inspect.rs`):**
  Adds per-function `eh_kind` (`none`/`itanium`/`windows-msvc`/`unsupported`),
  tier-3 `high_entropy_constants` counts, coarse `estimated_vm_text_kb`, and
  `standalone_table_getter` advisories flagging small `noinline` constant-array
  helpers that block `--array-encode-indexed` consumer fusion and expose
  callable oracles.
- **Native Windows ARM64 (`aarch64-pc-windows-msvc`) 5th release platform:**
  Qualifies native Windows ARM64 on GitHub's `windows-11-arm` runner across the
  full CI matrix (488/488 Rust unit tests, 194/194 Python unit tests,
  1,673/1,673 core smoke tests, and 52/52 full-LTO tests), enables Windows
  ARM64 import obfuscation (`src/obfuscator/import_obfuscation.cpp`, rejecting
  `arm64ec`), adds `aarch64-pc-windows-msvc` prebuilt `.zip` archives and
  `cargo-binstall` overrides (including `aarch64-pc-windows-gnu`/`gnullvm`),
  and keeps both schema-4 LLVM 23.1.6 patches active (upstream PRs
  `llvm/llvm-project#246408` and `#250885` remain open).

### Held-Out Suite v10 Evaluation, Corpus Benchmarks & Evidence Limits
- **Held-Out Suite v10 (`v10_adversarial`) static, x86-64, and blinded evaluation:**
  Fresh 2-TU C++20 witness compiled through `lyra shim --compile-and-link` with
  `include/lyra.h` annotations covering Tier 52–53 capabilities (`0/1` strings,
  `hidden` SBOX, `1/4` magic, `0` `standalone_table_getter` advisories, exact
  oracle parity on ARM64 Mach-O and static cross-arch x86-64 verification).
  On isolated Mach-O ARM64 `.dylib` + Ghidra 12.2 `decompiled.c` (`<= 32` calls
  / `360s`, `thinking=medium`, seed 42), completed non-aborted RE secret
  recovery dropped from **`11/12` (`91.7%`)** on `plain` to **`1/8` (`12.5%`)**
  on `annotations-only` (`openai-codex/gpt-6.3-astra` lifted the non-VM
  `--array-encode-indexed` keystream in `v10_sponge` from Ghidra C) and
  **`0/8` (`0.0%`)** on `annotations-hardened` once `v10_sponge` was
  virtualized (with `gpt-6-luna` showing zero refusal text across all 3
  variants and dropping from `3/4` RE on `plain` to `0/4` on both obfuscated
  variants).
- **v0.8.0 real-world & fixture corpus benchmarks (macOS ARM64, 7-run medians, seed 42):**
  `sqlite3 3.49.2` via `lyra shim --compile-and-link`: v0.8.0 outperforms v0.7.0
  across all 3 presets (`plain` `3.37 ms` -> `balanced` `3.56 ms` [`1.06x`],
  `balanced-vm` `3.60 ms` [`1.07x`], `vm-hardened` `3.27 ms` [`0.97x`]);
  `fmt 12.2.1` C++20 EH via `lyra cmake`: `plain` `0.88 ms` -> `balanced`
  `0.87 ms` (`0.99x`), `balanced-vm` `1.00 ms` (`1.14x`), `vm-hardened`
  `0.80 ms` (`0.91x`); plus `tests/test_project` and `tests/clang_project`.
- **Evidence limits:** Non-VM `--array-encode-indexed` consumers can still have
  their keystream lifted from Ghidra C by frontier models (`v10_sponge` under
  `annotations-only`); virtualizing the table consumer closed that recovery.
  Provider `cyber_policy` / `Refusal (cyber)` interruptions (`gpt-6.2-sol` on
  obfuscated variants, `claude-opus-5-6` and `claude-sonnet-5-6` across all 3
  variants including `plain`) and `gpt-6.3-astra`'s partial policy-refusal text
  on `q_token80`/`q_cmd_tag_hex`/`q_dynamic_hex` are disclosed transparently
  and excluded from obfuscation-resistance claims. Blinded LLM evaluation is
  scoped to macOS ARM64 Mach-O within 32 calls / 360s; Windows MSVC EH
  flattening and nested MSVC funclets remain unsupported and fail closed.

## v0.7.0 (2026-12-21)

### Resistance-to-Cost, Constant Prioritization & MSVC String Hardening
- **Entropy-tiered module-wide constant blinding (`src/obfuscator/constant_blinding.rs`):**
  Replaces the flat FIFO constant-blinding cap with a bounded entropy-tiered
  ranker and round-robin module distribution (`<= 8` sites/function, `<= 128`
  sites/module). Genuine high-entropy user literals (tier 3, scored by
  distinct/non-trivial byte diversity and bit transitions) always win ahead of
  structural masks/powers of two/single-byte broadcasts (tier 2, e.g.
  `0x7fffffff`, `0x00010000`, `0x01010101`), synthetic pass constants (tier 1),
  and narrow literals (tier 0) with zero additional budget or code growth.
- **Windows MSVC `/GF` string-literal privatization (`src/obfuscator/string_encryption.rs`):**
  Safely privatizes `linkonce_odr unnamed_addr constant [N x i8]` string
  literals in single-member `comdat any` groups across startup, `--string-lazy`,
  and `--string-stack`, removing both plaintext bytes and MSVC's `??_C@...`
  symbol-name hints while keeping non-`unnamed_addr` ODR globals, root tables,
  aliases, multi-member/non-`any` COMDATs, structs, and wide strings intact.
- **EH-aware non-VM passes & strict annotation alignment (`src/obfuscator/*`, `src/ir.rs`):**
  Enables Itanium (`landingpad`) and Windows MSVC (`catchswitch`/`catchpad`/`cleanuppad`)
  EH support across MBA (`--mba*`), `--shuffle-blocks`, `--constant-blind`
  (including `-fp` and `-icmp` point functions), `--opaque-predicates`
  (`--coupled`), and `--indirect-call`, using LLVM's exact `colorEHFunclets(F)`
  entry-color filter so Windows MSVC funclets never receive un-bundled calls or
  inline asm. Aligns `--strict-annotations` (`ActiveAnnotated::ineligible_before_passes`)
  with Tier 48 EH-aware passes while keeping non-EH-only annotations fail-closed.

### VM Code-Size Optimization, `ctlz` `i128` Div/Rem & Windows MSVC Catch EH
- **Shared cold-path VM helpers (`src/obfuscator/virtualization.cpp`):**
  Outlines non-loop 32/64-bit Kogge-Stone A2B conversions to per-module
  `internal fastcc` `@__lyra_vm_a2b_{32,64}` and subsequent non-loop
  8/16/32/64-bit bijective register reads to `@__lyra_vm_read_{8,16,32,64}`
  (with lazily initialized per-invocation stack key contexts wiped via volatile
  inline memset on return and `resume`, and renamed by `--opaque-symbols`),
  while keeping hot-loop handlers inline and unrolled. Cuts VM `.text` size by
  **`-8.3%` to `-11.1%`** (`-10.2%` to `-13.6%` instructions) across held-out
  suites (`multitu`, `cpp20_eh`, `coupled`, `protocol`) with flat hot-loop
  runtime.
- **`ctlz`-accelerated zero-libcall `@__lyra_vm_divrem128`:** Adds a
  division-by-zero guard, native 64-bit hardware `udiv`/`urem` fast path when
  both unsigned operands fit in 64 bits, `A < B` early exit, and `llvm.ctlz.i64`
  MSB alignment (`1..=128` iterations instead of always 128) with zero
  `__udivti3`/`__divti3` libcalls. Cuts virtualized `i128` divrem runtime by
  **`-42.1%`** (64-bit-fit, `1.73x`), **`-24.5%`** (96/40-bit), and
  **`-26.6%`** (128/80-bit) with `-36.9%` fewer added IR instructions.
- **Windows MSVC `catchswitch`/`catchpad`/`catchret` VM support:** Extends
  `EhMode::MsvcEH` under `--vm-opaque-dispatch` from terminal RAII `cleanuppad`
  to single-block `catchswitch`/`catchpad`/`catchret` funclets (catch-all,
  typed catch via entry-alloca RTTI slots, escaping catchpad defs spilled to
  entry allocas, destination PHIs, and `catchswitch` unwinding to terminal
  cleanup), failing closed on multi-block/nested catchpads and non-terminal
  cleanup chains.

### Build UX (`lyra cargo`, `lyra shim`), Compile-and-Link & Packaging Hygiene
- **`lyra cargo` pass-through (`src/cargo_cmd.rs`):** Runs `cargo` directly
  (never through a shell) for `build`/`test`/`run`/`bench`/`rustc` with
  `RUSTC_WRAPPER` wired to `lyra_wrapper`, preserving arbitrary Cargo flags
  (`--features`, `--no-default-features`, `--package`, `--workspace`,
  `--example`, `--profile`, `--locked`, `--offline`, inner `--` args),
  auto-injecting `--target` to keep host build scripts/proc-macros untouched,
  overriding LTO/CGU on built-in and custom profiles, and supporting `--clean`
  with profile-path safety checks.
- **Drop-in compiler shims & opt-in `--compile-and-link` (`src/shim.rs`, `src/clang.rs`):**
  Adds `lyra shim --output-dir DIR [--compile-and-link] [--full-lto-link] [--json]`
  generating schema-4-validated executable `lyra-clang`/`lyra-clang++`/`lyra-clang-cl`
  (and Windows `lyra-lld-link.cmd`) wrappers backed by `.lyra-shim-profile.json`
  for Make, Meson, Autotools, Ninja, and `cc-rs`. Adds strictly opt-in
  `lyra cc --compile-and-link` (default off so accidental multi-job invocations
  remain fail-closed) transforming 1..=N C/C++ object TUs through patched `llc`,
  substituting staged objects into the planned link step, injecting native
  loader libraries under `--import-obfuscate`, and staging outputs atomically.
- **Lockfile refresh & Windows ARM64 SDK/packaging plumbing:** Updates yanked
  `serde`/`serde_core`/`serde_derive` (`1.0.229 -> 1.0.230`) in `Cargo.lock`,
  pins upstream `clang+llvm-23.1.6-aarch64-pc-windows-msvc.tar.xz` with verified
  SHA-256 and ARM64 `VsDevCmd.bat` setup in `scripts/setup_ci.py`, enables
  `aarch64-pc-windows-msvc` release `.zip` packaging in
  `scripts/package_release.py`, and adds COFF `0xaa64` cross-target `llc`
  lowering coverage.

### Held-Out Suite v9 Evaluation, Corpus Benchmarks & Evidence Limits
- **Held-Out Suite v9 (`v9_hybrid`) blinded 3-model evaluation:** Fresh 2-TU
  C++20 hybrid workload compiled via `lyra shim --compile-and-link`, combining
  Tier 48 non-VM EH-aware passes & entropy-tiered constant blinding, Tier 49
  shared cold VM helpers & `ctlz`-accelerated `i128` divrem, masked `double`,
  `<4 x float>` SLP vectors, indexed array encoding, and 28-byte zero-plaintext
  `@__lyra_pf_memeq` seal folding (`0/1` strings, `hidden` SBOX, `0/4` magic,
  zero `i128` libcalls). On isolated Mach-O ARM64 `.dylib` + Ghidra 12.2
  `decompiled.c` (`<= 24` calls / `360s`, `thinking=medium`, seed 42, 0 errors
  across all 9 runs), RE secret recovery dropped from **`9/12` (`75.0%`)** on
  `plain` (`4/4` `openai-codex/gpt-6.3-astra`, `3/4` `gpt-6.2-sol`, `2/4`
  `gpt-6-luna`) to **`0/24` (`0.0%`)** across both `annotations-only` (`0/12`,
  including `0/3` on non-VM EH-aware `v9_eh_entropy_gate`) and
  `annotations-hardened` (`0/12`, `1.9x`–`5.7x` tokens), leaving only the
  intentional black-box oracle `q_oracle_hex` (`6/6`).
- **v0.7.0 Rust & C++ corpus benchmarks (macOS ARM64, 7-run medians, seed 42):**
  `tests/test_project` (`no-passes` `463.7 KB` / `3.38 ms` -> `balanced`
  `478.7 KB` / `3.29 ms`, `balanced-vm` `495.0 KB` / `3.62 ms`, `vm-hardened`
  `511.2 KB` / `3.64 ms`); `tests/clang_project` (`no-passes` `68.0 KB` /
  `3.67 ms` -> `balanced` `80.7 KB` / `3.60 ms`, `balanced-vm` `113.7 KB` /
  `3.27 ms`, `vm-hardened` `146.4 KB` / `4.78 ms`); inline-`mod` Rust macro
  crate via `lyra cargo` (`plain` `426.0 KB` / `3.92 ms` / `1` canary ->
  `balanced`/`balanced-vm`/`vm-hardened` `458.0 KB` / `3.84`–`4.06 ms` / `0`
  canary).
- **Evidence limits:** Multi-block/nested Windows MSVC `catchpad`s, non-terminal
  `cleanupret` chains, and non-alloca funclet SSA captures remain excluded and
  fail closed. Native Windows ARM64 (`aarch64-pc-windows-msvc`) runtime
  qualification remains pending GitHub `windows-11-arm` runner availability;
  prebuilt release qualification continues to cover the four active native CI
  runners. In Suite v9, Anthropic's `claude-opus-5-5` triggered a provider cyber
  safeguard refusal even on a trivial `"Reply with OK"` probe in that
  environment, so all 9 completed blinded runs come from OpenAI Codex tiers.
  Results do not promise universal resistance against unbounded analysis or
  runtime secrecy.

## v0.6.0 (2026-12-20)

### White-Box & VM Boundary Hardening
- **Zero-plaintext byte-slice equality folding (`@__lyra_pf_memeq`):** Extends
  pre-string/pre-VM `lyra_constant_blind_memeq_module` to fold pure single-block
  local 2-pointer constant-byte equality helpers (such as `rustc`'s unrolled
  `slice_const_eq`) and inline vectorized/multi-load scalar constant-byte
  AND/OR trees (`4..=56` contiguous bytes) directly into RSA-512
  `@__lyra_pf_memeq` and erase the dead secret global, leaving zero plaintext
  bytes in `.rodata`, `.text`, or stack. Also fixes `startupRoots` boundary
  markers in `point_function.cpp` and `shuffle_layout.cpp`.
- **Direct VM-to-local-callee lowering & masked FP register pools:** Keeps
  direct local `Function*` callees un-escaped inside `--vm-opaque-dispatch`
  so `--arg-encode` / `--arg-pack` and `--indirect-call` harden VM-to-local
  helper boundaries while preserving `-g` `!dbg` verification. Moves VM
  `float`/`double` register pools into rotated nonlinear/affine-masked integer
  storage and nonce pools with tag checks and volatile exit wipes (preserving
  bit-exact IEEE-754 `-0.0`, subnormals, and NaN payloads).

### Real-World Corpus Coverage (EH, FP/8-Lane SLP Vectors & `i128` Div/Rem)
- **EH-aware block outlining & opaque-dispatch VM:** Enables `--block-outline`
  on pure entry-color blocks inside Itanium and Windows MSVC EH functions (via
  LLVM `colorEHFunclets`, keeping EH pads native and clearing personality
  functions on call-free helpers). Extends `--vm-opaque-dispatch`,
  `lyra inspect`, and `--strict-annotations` to full Itanium C++ EH (`invoke`,
  `landingpad` with `cleanup`/`catch`/`filter`, `llvm.eh.typeid.for`, and
  `resume` with volatile pool wipe) plus Windows MSVC SEH terminal RAII cleanup
  (`cleanuppad`/`cleanupret` using only entry static allocas/arguments/constants),
  failing closed on legacy non-opaque `--virtualize`, MSVC `catchswitch`/`catchpad`,
  and non-terminal `cleanupret`.
- **FP & 8-lane integer SLP vectors plus zero-libcall `i128` div/rem:** Extends
  closed small-vector VM scalarization to `2..=4`-lane `float`/`double` vectors
  (including lane-wise FP intrinsics) and `2..=8`-lane `i8`/`i16` vectors. Adds
  portable zero-libcall `@__lyra_vm_divrem128` (`udiv`/`sdiv`/`urem`/`srem` in
  pure 64-bit arithmetic) so Linux, macOS, and Windows MSVC never emit
  `__udivti3`/`__divti3` libcalls.

### Ecosystem, Build Integration & Qualification
- **`lyra compile-commands` multi-TU replay driver (`src/compile_commands.rs`):**
  Replays C/C++ `compile_commands.json` databases (Meson, Bazel, Bear, Ninja,
  CMake) through `lyra cc` with `--output-dir` / `--in-place`, `--filter`,
  bounded parallel `--jobs` (`1..=32`), `--dry-run`, `--json`, POSIX `-o` and
  MSVC `clang-cl` `/Fo` rewriting, duplicate basename disambiguation, and
  explicit non-C/C++ skipping, qualified by a new multi-TU C + C++ RAII/EH
  `clang/compile-commands` smoke test on all 4 platforms.
- **Expanded `lyra-macros`, `include/lyra.h` & strict annotation scoping:**
  Adds `#[lyra::string_stack]`, `#[lyra::array_encode]` (`basic`/`indexed`,
  `strict`), and container-level inline `mod name { ... }` propagation (with
  per-item `#[lyra::no_obfuscate]` opt-outs and compile-fail rejection of
  out-of-line `mod name;` and empty inline modules) alongside `LYRA_STRING_STACK*`
  and `LYRA_ARRAY_ENCODE*` in `include/lyra.h`. Scopes `--strict-annotations`
  VM/flattening enforcement to annotations that explicitly request those passes.
- **Idempotent dual-crate publish, `lyra doctor` header check & Windows `gnullvm` `cdylib` smoke:**
  Wires idempotent `lyra-macros` + `lyra-ir` crates.io publishing with version
  parity validation into `.github/workflows/release.yml`, adds `c_annotation_header`
  (`include/lyra.h`) discovery to `lyra doctor`, and extends
  `scripts/gnullvm_rust_smoke.py` (enforced on Windows CI) to qualify
  `x86_64-pc-windows-gnullvm` UCRT `cdylib` builds (`IMAGE_FILE_DLL`, UCRT
  imports without `msvcrt.dll`/`VCRUNTIME*`, plaintext canary absence, and
  isolated `ctypes` export parity across all 4 production presets).

### Held-Out Evaluations & Evidence Limits
- **Suite v7 (`macro_rust`) & Suite v8 (`cpp20_eh`) blinded multi-model evaluations:**
  On Suite v7 (`macro_rust`, Mach-O ARM64 `.dylib` + Ghidra 12.2 headless +
  `python3`/`ctypes`/`unicorn`/`z3`/`lldb`, `<= 24` calls / `360s`, seed 42),
  Tier 44 reduced `q_canary_label` recovery from `5/6` to `0/4` (`0/16` RE
  secrets recovered across `openai-codex/gpt-6.2-sol` and `claude-opus-5-5`,
  leaving only `q_oracle_hex`). On Suite v8 (`cpp20_eh`, 2-TU C++20 EH + masked
  `double` + `<4 x float>` SLP + zero-libcall `i128` `/` `%` + `@__lyra_pf_memeq`,
  compiled via `lyra compile-commands`), `plain` `5/5` (`4/4` RE) dropped under
  `annotations-hardened` to **`1/5` (`0/4` RE)** across both `gpt-6.2-sol`
  (`2.5x` tokens) and `claude-opus-5-5` (`2.4x` tokens, zero errors; `0/8` RE
  secrets combined).
- **Evidence limits:** Zero-plaintext folding targets contiguous constant
  byte-slice equality checks (`4..=56` bytes), not arbitrary printed/heap
  strings. Masked FP pools still unmask operands at native FP ALU sites inside
  VM handlers. Windows MSVC `catchswitch`/`catchpad`, chained non-terminal
  `cleanupret`, and Windows ARM64 (`aarch64-pc-windows-msvc`, pending native
  runner access) remain outside qualified support.

## v0.5.0 (2026-12-19)

### Source-Level Annotations & Project Inspection
- **Function- and `impl`-block source annotations (`lyra-macros` & `include/lyra.h`):**
  Adds the zero-dependency `MIT OR Apache-2.0` Rust proc-macro crate
  `crates/lyra-macros` (`#[lyra::vm]`, `#[lyra::vm(hardened|balanced|basic, strict)]`,
  `#[lyra::no_obfuscate]`, `#[lyra::obfuscate(...)]`, and stackable pass
  shorthands across standalone functions and inherent/trait `impl` blocks with
  per-method opt-outs/overrides) alongside the single-file C/C++ companion header
  `include/lyra.h` (`LYRA_VM*`, `LYRA_NO_OBFUSCATE`, `LYRA_OBFUSCATE(...)`),
  backed by a unified zero-trace IR extractor/scrubber (`src/annotations.rs`,
  `src/annotations.cpp`), forced-VM prioritization, and `--strict-annotations`.
- **Project-wide `lyra inspect` (`--project` & `--compile-commands`):** Extends
  `lyra inspect` to inspect whole Cargo projects and Clang `compile_commands.json`
  databases in read-only mode, report stripped source annotations and exact skip
  reasons, and emit unified validated starter v2 JSON profiles.

### VM Coverage, Cross-Call Hardening & Optimization
- **Bit-exact IEEE-754 `f32`/`f64`, expanded `i128`, vector reductions & vararg VM (`--vm-opaque-dispatch`):**
  Adds bit-exact IEEE-754 scalar `float`/`double` operations, `fcmp`, FP/int
  conversions, scalar FP intrinsics, blinded `ConstantFP` init, and FP fields in
  flat aggregates; portable split-`i64` `i128` arithmetic including `mul` and
  `i128` ABI parameters/returns (zero `__multi3` dependency); small-vector
  horizontal reductions; and scalar non-intrinsic variadic call sites. Cuts
  `sqlite3 3.49.2` `unsupported_type` skips to `8` (`1,051 / 1,527` functions
  `vm_hardened_eligible`).
- **Decompiler-opaque keys, asymmetric conjugated SPN & VM boundary hardening:**
  Hardens VM keys and nonlinear SPN dispatch against static/decompiler lifting,
  enables `--arg-encode` across direct local `lyra.vm` boundaries with
  barrier-blinded keys (and non-throwing Rust functions carrying unused
  `personality ptr @rust_eh_personality`, keeping `--arg-pack` off `lyra.vm`
  callees), and enables `--indirect-call` inside `lyra.vm` callers while keeping
  Lyra runtime helpers direct.
- **VM code-size & runtime optimization:** Deduplicates per-return integrity
  checks and volatile pool wipes into shared out-of-loop epilogue blocks, uses
  compact single-lane `EmitTagDelta` on cold/return paths (retaining 4-way ILP
  on dispatch checks), hoists `vm.disp.cb64`, uses looped A2B outside hot loops,
  and preserves additive-domain `Shl` and `Select`. Reduces `sqlite3.o` under
  `preset-balanced-vm` by `-103.3 KB` (`-3.9%`) and `multitu` `preset-vm-hardened`
  `.text` by `-4.7%` with `-2.5%` runtime.
- **Rust non-escaping slice `--string-stack` & layered `--opaque-symbols` hygiene:**
  Extends `--string-stack` to `bcmp`, `llvm.memmove.*`, fixed integer vector
  loads, strict same-base iterator `icmp` bounds, bounded local readonly
  non-escaping helpers with alignment propagation, and `memory(..., inaccessiblemem: readwrite)`
  callers. Fixes layered-pipeline `--opaque-symbols` to also rename synthesized
  `lyra.runtime` / `__lyra_*` helpers and re-adopt `--arg-pack` replacements.

### Platforms, Packaging, Qualification & Evaluation
- **Expanded CI platform coverage & Cargo ThinLTO qualification:** Enforces
  static `aarch64-unknown-linux-musl` Rust+C smoke on Linux ARM64 CI, enforces
  Windows `x86_64-pc-windows-gnullvm` UCRT Rust executable smoke
  (`scripts/gnullvm_rust_smoke.py`) on Windows CI, qualifies Cargo
  `[profile.release] lto = "thin"` + `codegen-units = 16` override and fail-closed
  `RUSTFLAGS` `-C lto` / `-C linker-plugin-lto` / `-C codegen-units != 1`
  rejection in `lyra_wrapper` alongside 9-triple cross-target `llc` ELF64/Mach-O/COFF
  object-header verification.
- **Release packaging & Windows SDK reliability:** Bundles `include/lyra.h`
  directly in all four native release archives (`.tar.gz` and `.zip`) and adds
  bounded exponential-backoff retry (`replace_path`) for transient Windows
  `WinError 5`/`WinError 32` file locks in `scripts/build_llvm.py` and
  `scripts/clang_sdk.py`.
- **Held-out Suites v6 (`nonoracle`) & v7 (`macro_rust`):** Adds the non-oracle
  C sponge suite and macro-annotated Rust dylib suite (`macro_rust`) with
  multi-model blinded evaluation (`openai-codex/gpt-6.2-sol`, `claude-opus-5-5`,
  `openai-codex/gpt-6.3-astra` using `python3`/`ctypes`/`unicorn`/`z3`/`lldb`):
  on Suite v7 (`gpt-6.2-sol`, zero errors/refusals), `plain` `5/5` (`4/4` RE)
  dropped to `2/5` (`1/4` RE) for `annotations-only` (`5.7x` tokens) and
  `annotations-hardened` (`9.4x` tokens), and `1/5` (`0/4` RE) for
  `max-nonlinear` (`4.7x` tokens).
- **Evidence limits:** FP VM support applies only under `--vm-opaque-dispatch`
  to scalar `float`/`double` without affine masking; under white-box emulation
  with a runnable binary, `--string-stack` eliminates static plaintext (`0/1`)
  but does not guarantee runtime secrecy against stack-buffer inspection; Cargo
  ThinLTO overrides `[profile.release] lto = "thin"` to per-crate non-LTO IR
  transformation rather than performing cross-crate Rust LTO.

## v0.4.0 (2026-12-18)

### CLI, Layered Profiles & Diagnostics
- **Version-2 layered per-function profiles & `--vm-max-functions`:** Adds schema-2
  JSON profiles with optional base `preset`, bounded `vm-max-functions` (`1..=16`,
  default `4`), and up to 16 disjoint per-function `overrides` groups across Cargo,
  `lyra cc`, `lyra cmake`, and `lyra ir` while preserving strict schema-1 rejection of
  v2-only keys and lossless CLI quoting.
- **Read-only module inspection (`lyra inspect`):** Prints exact UTF-8 LLVM linkage
  names, loop classification (`none`, `bounded(<=N)`, `unbounded`), EH/landingpad
  markers, opaque-dispatch VM eligibility or exact skip reasons, and can emit a
  validated starter v2 profile JSON (`--emit-profile`, `--json`) from textual IR or a
  single Clang TU.
- **Environment & toolchain diagnostics (`lyra doctor`):** Verifies sibling binaries,
  schema-4 LLVM 23.1.6 SDK receipt hashes/patches, optional full-LTO LLD (`--require-lto`),
  and Rust 1.100.1 toolchain presence (`--require-rust`) with JSON output (`--json`).
- **Streamlined docs & `tests/` layout:** Reorganizes root test fixtures into `tests/`,
  splits reference docs into `docs/{building,frontends,passes,cross-compiling}.md`, and
  adds crates.io publishing and Windows `x86_64-pc-windows-{gnu,gnullvm}` `cargo-binstall`
  static-CRT overrides.

### Obfuscation Hardening & Coverage
- **Homomorphic 512-bit dynamic equality & 2-round SPN hardening:** Replaces linear
  dynamic equality with a zero-libcall 512-bit homomorphic trapdoor (`__lyra_pf_dyneq`)
  coupled with decoupled per-invocation VM masks, a 2-round 2-share nonlinear quadratic
  SPN bijection (`Q32_lo/hi -> Rot64 -> Q64`, non-Goubin B2A), and zero-co-residency
  raw-slot affine-offset reading (`ReadAffToDyneqPair`).
- **Bounded-loop `balanced-vm` heuristics:** Extends `--vm-skip-loops` (and therefore
  `--preset balanced-vm`) with exact `APInt` trip-count analysis so cold functions
  containing only small constant-bounded loops (`<= 16` trips per loop, nesting depth `1`,
  `<= 32` total trips) are virtualized while unbounded/nested/hot loops stay native.
- **Expanded opaque-dispatch VM & array-encoding coverage:** Adds opaque-dispatch
  pre-normalization for optimization hints (`llvm.lifetime.*`, `llvm.assume`,
  `llvm.expect*`), AS0 `llvm.memcpy`/`memmove`/`memset`, checked-overflow intrinsics
  (`llvm.{u,s}{add,sub,mul}.with.overflow.*`), flat 1–4-field scalar aggregates
  (`Kind::AggCall`), and small `2..=4`-lane byte-sized integer/AS0 pointer SLP fixed
  vectors (`scalarizeSmallFixedVectors`, fail-closed on ABI/wide/scalable/FP/`i1`/
  volatile/atomic/variable-index vectors), plus padding-free integer-struct arrays and
  Itanium EH / MSVC SEH table readers in `--array-encode`. Together these cut
  `zlib 1.3.1` `unsupported_type` skips from `8 -> 1` and expand `fmt 12.2.1`
  virtualized functions (`2 -> 5`).

### Platforms, CI & Evaluation
- **Rust 1.100.1, Linux ARM64 & CI-enforced MinGW / static musl:** Bumps the pinned
  Rust toolchain to `1.100.1`, adds native `linux-arm64` (`aarch64-unknown-linux-gnu`)
  CI and release builds (4-platform releases alongside Linux x86-64, macOS ARM64, and
  Windows x86-64 MSVC), and enforces static `x86_64-unknown-linux-musl` Rust+C smoke
  (`scripts/musl_smoke.py`) on Linux x86-64 CI and pinned LLVM-MinGW 23.1.6 (`20261117`)
  `gnullvm` (UCRT) and `gnu` (MSVCRT) `clang`/`pch`/`wide-strings` C/C++ suites
  (`scripts/setup_mingw.py`) on Windows CI.
- **Decompiler-assisted multi-TU evaluation & 6-library corpus:** Adds multi-TU native
  and full-LTO evaluation (`--suite multitu`) with Ghidra 12.2 headless C decompilation
  in `scripts/eval_analysis_impact.py` (60-question before-vs-after blinded evaluation
  with `gpt-6.3-astra` + Ghidra 12.2 + Unicorn + Z3 + LLDB + live `.dylib`, recording
  `0/12` cracks on `@__lyra_pf_dyneq` / `Q64`, `0/24` on static point functions, and
  `+17.0%` tool calls / `+17.8%` solve time on VM variants at `+1.2%–2.6%` `.text` and
  `~0%` runtime delta) and expands `scripts/corpus_benchmark.py` with SHA-256-verified
  C `sqlite3 3.49.2`, Rust `sha2 0.10.9`, and Rust `serde_json 1.0.157` alongside
  `zlib 1.3.1`, `fmt 12.2.1`, and `lz4_flex 0.11.5`.
- **Evidence limits:** Windows MinGW CI qualifies native C/C++ only (not Rust GNU
  selected-rlib imports or full LTO); Linux musl CI qualifies static `x86_64-unknown-linux-musl`
  executables (not dynamic musl or `aarch64-unknown-linux-musl`); held-out blinded results
  apply only to the recorded fixtures, tools, and 24-call budget.

## v0.3.0 (2026-12-17)

### Presets & VM Throughput
- **New `--preset balanced-vm` & `--vm-skip-loops`:** Adds transitive natural-loop
  and in-loop callee skipping (`--vm-skip-loops`) bundled into `--preset balanced-vm`,
  virtualizing loop-free control, dispatch, authentication, and handshake paths while
  keeping inner hot loops native (`1.04x` `zlib 1.3.1` deflate, `0.99x` `fmt 12.2.1`,
  `0.98x`/`0.94x` `lz4_flex 0.11.5`, and `~2.4x–4.9x` on held-out C/Rust/C++17 suites).
- **Hardened VM throughput & code-size optimization:** Introduces branchless
  pure-diamond if-conversion, copy coalescing (`CopyJump`), cyclic PHI swap support,
  dense switch dispatch, zero-init / tag-loop / scrub-loop elimination for small
  register pools (`<= 4` live slots), direct scalar register caching in `SuperDag`,
  and fused inner-loop `SuperLoad` (`PreBinOp`), `SuperStore`, and `SuperRmw`
  super-instructions with unified multi-set fusion claim checking. Cuts
  `preset-vm-hardened` deflate overhead on `zlib 1.3.1` from `>100x` to `25.88x`
  (`1.01x` inflate) and Rust `test_project` integer overhead to `13.82x` without
  dropping any virtualized functions or weakening blinded security scores.

### Obfuscation Hardening
- **Hardened VM register storage, dynamic equality & integrity enforcement:**
  Upgrades `--vm-opaque-dispatch` register files to rotated bijective nonlinear
  storage with invocation-dynamic nonce addressing and 32-bit half-width protection,
  enforces `TagCell` integrity checks directly on dynamic equality and `Kind::Return`,
  expands dual-share comparison `SuperDag` fusion, removes plaintext comparison
  beacons (`vm.eq.zero`) via masked nonlinear dynamic equality, and preserves
  barriers around shared `vm.commit` channels.
- **Native `balanced` / `balanced-vm` hardening & Rust IR coverage:** Adds
  nonlinear MBA constant splitting (`--mba-advanced`) so intermediate plaintext
  constants never materialize, barriered rolling-key consumer-coupled array fusion
  (`--array-encode-indexed`), beacon-free native dynamic equality hardening
  (`--constant-blind-icmp`), and Rust IR hardening (`--suite rust`).

### Qualification, Corpus & Held-Out Evaluation
- **Production preset qualification across Rust `dylib`, full LTO & `lyra cmake`:**
  Qualifies `--preset balanced`, `--preset balanced-vm`, and `--preset vm-hardened`
  on pinned Rust 1.100.0 `dylib` producer/consumer builds (`dylib_smoke.py`: 22 pairs
  across seeds `0, 1, 42`, preserving Rust ABI, embedded metadata, ownership drops,
  TLS, callbacks, bit-exact IEEE-754 floats, and bidirectional caught Rust panics),
  multi-TU Clang/LLD full-LTO `archive` and `shared` libraries (`lto_smoke.py`), and
  end-to-end `lyra cmake` builds across `direct`/`static`/`shared` C++17 targets
  (`presets_cmake_smoke.py`).
- **Held-out Rust & C++17 suites + 6-workload real-world corpus:** Adds `--suite rust`
  and `--suite cpp17` (polymorphic virtual dispatch, `std::array` + stateful lambdas,
  RAII/STL, and thrown/caught `AuditError` unwinding) to `scripts/eval_analysis_impact.py`,
  and adds `scripts/corpus_benchmark.py` covering `test_project`, `test_workspace_project`,
  `tests/clang_project`, and SHA-256-verified unmodified upstream `zlib 1.3.1`,
  C++17 `fmt 12.2.1`, and pure-Rust `lz4_flex 0.11.5`.
- **Blinded multi-suite evaluation (`ROADMAP.md`):** Recorded blinded evaluations across
  C `protocol` (ARM64 & x86-64 ELF), Rust `rust`, and C++17 `cpp17` on three model tiers
  (`gpt-6.3-astra`, `gpt-6-sol`, `gpt-6-luna`), blocking `32/32` semantic secrets across
  `preset-vm-hardened` and `max-nonlinear` under the recorded 8-call prompt budget while
  documenting explicit provider, budget, and static-analysis evidence limits.

## v0.2.0 (2026-12-15)

### Obfuscation Passes & Hardening
- **Opaque symbol renaming (`--opaque-symbols`):** Neutral seeded renaming for
  eligible internal/private functions, globals, aliases, and Lyra block labels
  while preserving external/ABI exports and policy exclusions.
- **Opaque-dispatch bytecode virtualization (`--vm-opaque-dispatch`):**
  Shuffled physical bytecode slots, keyed PC transition tables, affine
  PC/opcode encoding, `indirectbr` handler dispatch with branchless PC
  blending, masked nonlinear dynamic equality comparisons, per-slot/rolling
  Feistel-coupled register-file masking with invocation-dynamic nonce
  addressing, dual-share Boolean/Additive `SuperDag` expression fusion (with
  folded constant shift counts), shared per-pool dynamically blinded
  `vm.commit` / `vm.commit.add` channels, periodic nonlinear storage+nonce
  integrity checks, RSA-512 trapdoor point-function folding for non-trivial
  32/64-bit constant `ICmp`s and `SwitchCase`s, complexity-guided 4-function
  prioritization (with expanded `512`-instruction / `6,144`-added-instruction
  post-array eligibility and `freeze` support), and effect-safe volatile return
  scrubbing.
- **RSA-512 point-function constant comparisons (`--constant-blind-icmp`) &
  constant-blinding priority:** Portable zero-libcall 512-bit RSA trapdoor
  point functions (discarding compile-time prime factors `p` and `q`) for
  loop-free non-trivial 32/64/128-bit constant `ICmp`s, multi-word/expanded-`memcmp`
  OR-trees, `memcmp`/`bcmp` constant byte-slice checks up to 56 bytes, and
  non-trivial 32/64-bit `switch` cases, plus source high-entropy priority
  buckets in `--constant-blind` so synthetic MBA coefficients no longer crowd
  out real source constants.
- **Hardened indexed array encoding (`--array-encode-indexed`):** Physical
  element permutation (power-of-2 affine-XOR and general coprime mod-`N`,
  including differing-length closed `select`-chosen table groups), hoisted
  barrier-blinded keys, nonlinear carry-mixed 3-share keystreams, 6-op Zero-A2B
  masked B2A, dominated cross-block consumer-coupled split-share fusion, closed
  `PHINode` splitting, bijective `GF(2)^w` + odd-multiplier equality `ICmp`
  fusion, `fshl`/`fshr`/`zext`/`trunc`/shift wrapper fusion, and 2-stage
  `xor -> mul/add/sub` fusion.
- **Hardened string encryption & masked stack strings (`--string-enc`,
  `--string-stack`):** Per-index affine/XOR key schedules replacing static key
  blobs, extension of `--string-stack` to non-escaping local read loops,
  permuted `.rodata` storage with zero-division step-and-wrap write order, and
  masked dual-buffer `[2 * len x i8]` consumer-coupled decoding with volatile
  `2 * len`-byte zeroing for closed byte-read loops.
- **Indirect-table & nonlinear-MBA hardening:** Barriered MBA/affine table-index
  encoding in `--indirect-branch`, `--indirect-call`, and `--indirect-global`,
  plus Rivest cubic permutation-polynomial equality `ICmp` encoding in
  `--mba-nonlinear`.

### Fixes, Packaging & Evaluation
- **Windows release archive fix (`scripts/package_release.py`):** Bundle
  `scripts/windows_llvm_sdk.py` alongside `scripts/build_llvm.py` inside
  release archives so standalone Windows LLVM 23.1.6 SDK preparation succeeds
  without cloning the repository.
- **Correctness & budget fixes:** Prevent 1-in-N identity function permutations
  in `--shuffle-layout`; exclude Lyra internal startup helpers from the
  4-function VM budget; skip synthetic `lyra.merge` / trivial MBA comparisons
  in RSA-512 folding; fix `selectSuperinstructions()` combined handler-cap
  accounting (`SuperinstructionHandlers - SuperDagHandlerCount`); and sync the
  CLI banner version with `CARGO_PKG_VERSION`.
- **Held-out evaluation suites (`scripts/eval_analysis_impact.py`):** Added
  the `2^64` structural trigger (`default`), 4-round non-triangular `coupled`
  suite, Held-Out Suite v2 `protocol`, complete `llvm-objdump -r` relocation
  and symbol-table packets, and untruncated `data_sections` exports for
  reproducible multi-model blinded evaluations.

## v0.1.0 (2026-12-12)

### Frontends & Developer Experience
- **Cargo Rust frontend (`lyra`):** Transparent target-crate LLVM IR interception
  for executables, `cdylib`, `rlib`, pinned `dylib`, and real `staticlib`
  archives with CGU replacement, native symbol-index regeneration, and untouched
  host build dependencies (`build.rs`, proc-macros).
- **Clang C/C++ launcher (`lyra cc`):** Single-TU native object compilation,
  ordinary PCH creation/consumption, explicit two-phase C++20 named modules and
  interface partitions, explicit full-LTO bitcode pipeline with prepared
  static-LLVM LLD, and MSVC linker launching (`--linker`).
- **First-class CMake driver (`lyra cmake`):** Out-of-source configure and build
  orchestration through `lyra cc` and a generated strict version-1 pass profile
  without editing `CMakeLists.txt`, including Windows verbatim-path normalization.
- **Public textual-IR mode (`lyra ir`):** Standalone verified LLVM IR pass
  execution sharing exact option validation, profiles, and pipeline ordering.
- **Standalone Windows PE post-link CLI (`lyra pe`):** Atomic post-link Rich
  header stripping (`--strip-rich-header`), canonical section-name randomization
  (`--randomize-section-names`), and bounded terminal-section size jitter
  (`--jitter-section-sizes`) with strict refusal of signed, managed, malformed,
  and system images.
- **Policy, Profiles & Built-in Presets:** Exact UTF-8 LLVM linkage-name
  `--include-function` / `--exclude-function`, version-1 JSON `--profile` files,
  and built-in `--preset` bundles (`balanced`, `max-advanced`, `max-nonlinear`,
  `vm-hardened`).

### Obfuscation Pipeline (18 Opt-In Passes + Modifiers)
- **Import obfuscation (`--import-obfuscate` + `--import-map`):** Explicit
  anchor-bound runtime import resolution with atomic caching, error-state
  preservation, and exit-127 failure contract.
- **Read-only array encoding (`--array-encode`):** Immutable encoded local
  constant integer tables with site-level register decoding and fixed-size copy
  expansion.
- **String encryption (`--string-enc`):** Startup constructor decoding, explicit
  UTF-16/UTF-32 wide-string global selection (`--wide-string-global`), lock-free
  atomic lazy decoding (`--string-lazy`), and ephemeral stack decoding with
  volatile normal and C++ EH unwind zero-on-exit (`--string-stack`, supporting
  Itanium `landingpad` and Windows MSVC `cleanuppad` with `funclet` operand
  bundles).
- **Bounded bytecode virtualization (`--virtualize`):** Private per-function
  interpreter retaining original ABI, native calls/memory, switches (up to 16
  cases), and scalar bit/min-max/saturating intrinsics, plus
  `--vm-superinstructions`, `--vm-handler-diversify` (linear MBA),
  `--vm-handler-nonlinear` (quadratic-encode/cubic-inverse polynomial MBA), and
  `--vm-keyed-bytecode` (per-PC/per-word bytecode encoding + blinded VM
  constants).
- **Inter-procedural & structural passes:** `--function-clone`,
  `--function-merge` (+ `--function-merge-heterogeneous` typed union slots and
  `void`/non-`void` peers), `--arg-encode` (+ `--arg-pack` narrow scalar
  bit-packing into `i64`), `--block-outline` (single-block and bounded acyclic
  2–4 block regions), and `--block-duplicate` (merge-block duplication with MBA
  diversification).
- **Control-flow & layout passes:** `--opaque-predicates` (+
  `--opaque-predicates-coupled` live-parameter barriered identities),
  `--control-flow-flatten` (including switches, pure intrinsics, and small
  aggregate spills, + `--flatten-keyed` rolling-key dispatch and
  `--flatten-distributed` 2–3 chained dispatchers), `--shuffle-blocks` (+
  `--shuffle-layout` function order & pure SSA DAG scheduling), and
  `--indirect-branch`.
- **Data, pointer & arithmetic passes:** `--indirect-global` (+
  `--indirect-global-extended` PHI-edge/alias support), `--indirect-call`,
  `--gep-offset` (+ `--gep-dynamic` bounded dynamic stride decoding), mutually
  exclusive `--mba` / `--mba-advanced` / `--mba-nonlinear`, and
  `--constant-blind` (+ `--constant-blind-fp` bit-exact IEEE-754 scalar
  `float`/`double` blinding).

### Toolchain, Qualification & Evaluation
- **Prepared LLVM 23.1.6 SDK (`scripts/build_llvm.py`):** Private schema-4 SDK
  builder applying both local compiler fixes (CodeGenPrepare static-alloca GEP
  unmerging across `indirectbr`, Clang `-MJ` preservation during `-###` dry runs)
  with optional static-LLVM LLD (`--with-lld`) and hash-verified receipts.
- **Native 3-OS CI & smoke suites:** Automated Linux x86-64, macOS ARM64, and
  Windows x86-64 MSVC qualification plus Windows GNU MSVCRT/UCRT Clang checks,
  Linux startup/TLS policy checks, and held-out `eval_analysis_impact.py` +
  `bhack_demo.py` harnesses with blinded task export and provenance-checked
  `--grade-responses` scoring.
- **Automated 3-OS Release Packaging & `lyra-ir` metadata:** Tag-triggered
  GitHub Releases (`.github/workflows/release.yml`, `scripts/package_release.py`)
  shipping qualified release archives for `x86_64-unknown-linux-gnu`,
  `aarch64-apple-darwin`, and `x86_64-pc-windows-msvc` with `SHA256SUMS.txt` and
  `cargo-binstall` metadata for the `lyra-ir` crate.
