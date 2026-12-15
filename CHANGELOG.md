# Changelog

All notable changes to Lyra are documented here. Claims reflect measured
behavior on qualified native Linux x86-64, macOS ARM64, and Windows x86-64 MSVC
targets (plus Windows GNU MSVCRT/UCRT for Clang C/C++ where noted); see
[AGENTS.md](AGENTS.md) and [ROADMAP.md](ROADMAP.md) for supported subsets and
evidence limits.

## Unreleased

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
