# Lyra changelog

User-facing changes per released version. New notes go under `## Unreleased`
and move into the tagged `## v<version>` section at release time. Detailed
pass contracts, measured benchmarks, and evidence limits live in
[ROADMAP.md](ROADMAP.md) and [docs/passes.md](docs/passes.md).

## Unreleased

### Changed

- **Mixed-width masked MBA sub-DAGs, sibling-fused `>= 4`-input `SuperDag`s, & 3-way one-to-many VM handlers (`--vm-threaded-dispatch`, `--mba-nonlinear`, `src/obfuscator/virtualization.cpp`, `src/obfuscator/nonlinear_mba.rs`)**: upgraded threaded-VM one-to-many polymorphic handler splitting from 2 to up to **3** distinct algebraic variants across `Operation`, `SuperBinary`, and `SuperDag` shapes and raised the handler cap (`48 → 112`, `MaxSuperDagHandlers 20 → 32`, `MaxDiversifiedOpsOpaque 24 → 36`) so large single-function and `--vm-shared-engine` VMs receive full 3-way polymorphism; added bounded intra-block sibling fusion in `selectSuperDags()` and dual-op nonlinear MBA diversification for `>= 4`-input `SuperDag` clusters; added pure `memory(none)` barriered mixed-width cast masking (`zext`/`sext`/`trunc` across `i8`–`i64`) inside `--mba-nonlinear` (`"mixed_width_sites"` in `LYRA_COVERAGE`).
- **Cold-function anti-dynamic-taint implicit-flow propagation & dynamic-`PreRot` zero-shared-constant VM domain (`--vm-threaded-dispatch`, `--mba-nonlinear`, `src/obfuscator/virtualization.cpp`, `src/obfuscator/nonlinear_mba.rs`)**: removed the `InlineAllVRegAccess` cap on VM cold-entry implicit-flow propagation so all threaded-VM functions (including `--vm-shared-engine` and `> 48`-handler VMs) reconstruct the full low byte (`4 × 2`-bit crumbs) of arg 0 and low nibble (`2 × 2`-bit crumbs) of up to arg 1 through seeded non-identity mod-4 permuted private `indirectbr` `.rodata` tables; added bounded cold-entry implicit-flow nibble propagation for cold non-VM functions under `--mba-nonlinear` (`"implicit_flow_args"` in `LYRA_COVERAGE`, preserving `memory(none)`/hot-loop/EH contracts); replaced shared hardcoded 64-bit `DomSlotMul*` immediates with invocation-dynamic `vm.domctx`-derived multipliers and wrapped the degree-4 VM domain boundary in a per-write `BNT`-coupled odd `PreRot` (`T = rol(x, PreRot) ^ SlotK`) eliminating 2-PC `T ^ SlotK == x` micro-hooks and single-constant site greps.
- **Per-write `BNT` epoch-keyed VM register domain, per-slot quadratic relative jump tables, silent integrity folding, & cross-block CFF path-history entanglement (`--vm-threaded-dispatch`, `--flatten-keyed`, `--flatten-distributed`, `src/obfuscator/virtualization.cpp`, `src/obfuscator/control_flow_flatten.cpp`)**: coupled the degree-4 nonlinear VM register domain $E_{W,\text{idx},\text{BNT}}(x)$ to each write's value-coupled `BNT` nonce epoch so dumping static `vm.domctx` at `vm.entry` no longer determines per-slot domain parameters across a trace, moved domain decode/encode directly into `@__lyra_vm_read_{32,64}`/`@__lyra_vm_write_{32,64}` (via `PoolCtx[8]`) and polymorphic split-`XorM` commit lanes (eliminating legacy `__lyra_vm_dom_*` helpers); replaced the common-bias relative handler jump table with per-slot quadratic-mixed offsets (`relSlotBiasHost`) while silently folding `.rodata` checksum deltas into `RelOffBiasVal` and `DispatchTagMask` mismatches into `StepPhi` before `StoreThStep`; entangled `--flatten-keyed`/`--flatten-distributed` transition keys with a pure-decoded cross-block pipelined path-history state (`lyra.flatten.pred`) updated once per dispatched block and folded into silent invalid returns.
- **Ungated threaded-VM anti-lifting, register-value domain, & K-blinded A2B hardening (`--vm-threaded-dispatch`, `--vm-stack-bytecode`, `src/obfuscator/virtualization.cpp`, `scripts/eval_trace_devirt.py`)**: raised the single-function direct-threaded dispatch cap (`32 → 128` handlers, polymorphic handler cap `22 → 48`, removing the `<= 40`-record `vm.dctx` limit); split per-record `RecordPathKey` across two non-adjacent masked padding slots with degree-2 nonlinear `PcKey`/`FieldMask`/`NextTable` mixing; upgraded pooled constant initialization to 4-variant permuted-arg `RodataChk`-coupled CBC-chained keystreams with encrypted `[8 x i64]` metadata and zero-plaintext domain encoding (`@__lyra_vm_cinit_d_*`); upgraded `--vm-stack-bytecode` to Lemire-rotated per-invocation multi-key `StackCodeAlloca`/`StackNextAlloca` with `[12 x i32]` volatile-wiped `vm.dctx`; added value-coupled `CurStepVal` avalanche (`FrzX ^ StoredB`), slot-keyed invocation-dynamic degree-4 nonlinear register value domain (`[12 x i64]` volatile-wiped `vm.domctx` with zero-coexistence decode fences and 6-variant budget-fallback helpers), and K-blinded carry-generate A2B with 3 polymorphic prefix networks (Dual Carry-Kill, Disjoint-XOR, Disjoint-Add) eliminating `U + W == x` coexistence and fixed Kogge-Stone opcode signatures; fixed AArch64 `MOVI Vd.2D, #0` mask in `scripts/eval_trace_devirt.py` (`91.8x–5274.5x` post-`opt -O3` trace bloat, `0/5` exposed & differential secrets, `0/5` SiMBA, `0/33` strict fingerprint audit hits).

## v1.5.0 (2026-12-31)

### Added

- **Shared multi-function VM engine, caller-entangled boundaries, orchestrator virtualization, & ephemeral stack bytecode (`--vm-shared-engine`, `--vm-inline-callees`, `--vm-outline-islands`, `--vm-stack-bytecode`, `src/obfuscator/virtualization.cpp`)**: added `--vm-shared-engine` to merge DAG clusters of 2–16 eligible functions into one fingerprint-free shared interpreter with VM-internal masked `VCall`/`VRet`, per-member caller-keyed bytecode (`MemberBcKey`), and caller-entangled `CtxKey` boundaries; added `--vm-inline-callees` and `--vm-outline-islands` to virtualize orchestrators and multi-block predicated `SuperDag`s; added `--vm-stack-bytecode` (requiring `--vm-keyed-bytecode`) to unpack bytecode onto a per-invocation re-keyed, exit-zeroized stack window alongside `VLoadMaskedTable` and polymorphic stack decoders
- **RSA-512 midpoint dark-key derivation, idiomatic C/C++/wide/loop `memeq_pf`, & non-invertible hot-loop `i128` blinding (`--constant-blind`, `--constant-blind-icmp`, `--virtualize`, `--control-flow-flatten`, `src/obfuscator/point_function.cpp`, `src/obfuscator/constant_blinding.rs`)**: derived non-VM and VM one-way dark-key OTP pads (`pf.dk.bar`/`pf.dk.bind`, `SwitchInst`/critical-edge `cval` OTP, and CFF/ARM64 OrTree payloads) from the intermediate RSA-512 modular-exponentiation state `R_mid` rather than caller inputs; extended zero-plaintext Stage 3 `@__lyra_pf_memeq` folding to idiomatic C/C++ `strcmp`/`strncmp`/`wcscmp`/`wcsncmp`/`memcmp`/`bcmp` (`i8`/`i16`/`i32` byte-slice comparisons including wide literals, `zext i128`, and bounded constant-trip-count manual/constant-time XOR-OR and early-exit loops before `--array-encode`); added non-invertible Davies-Meyer keyed `i128` blinding for hot-loop constant comparisons (`hot_i128`) and FMA/SIMD constant blinding
- **Whole-program cross-TU post-opt merged-bitcode obfuscation (`lyra cc --whole-program-lto`, `src/whole_program_lto.rs`, `src/clang.rs`, `scripts/eval_analysis_impact.py`) & `SwitchDense` `i64` wraparound fix (`src/obfuscator/virtualization.cpp`)**: added `lyra cc --whole-program-lto` supporting multi-TU compile-and-link and `-flto=full -c` bitcode link workflows (in-process `LLVMLinkModules2`, safe internalization + annotation preservation, whole-program `opt` *before* Lyra, single patched `llc` lowering — cutting Suite v13 `preset-vm-hardened` from `3.51x` per-TU to `1.12x` with zero post-pass LTO erosion); fixed `SwitchDense` `uint64_t` span wraparound when `switch i64` contains both `0` and `-1` (caught qualifying 40-crate `rust-analyzer`)
- **Full-binary post-link anti-fingerprinting & post-LTO retention audit (`scripts/audit_fingerprint.py`, `scripts/test_audit_fingerprint.py`, `scripts/eval_analysis_impact.py`)**: extended `audit_fingerprint.py --strict` beyond relocatable objects to fully linked and stripped binaries across ELF (`ld.lld -shared` + `llvm-strip`), Windows PE/COFF x64 & ARM64 (`lld-link /dll`), host multi-TU shared libraries, and full-LTO linked libraries (`v13_host_lto_lib`), checking anomalous `.lyra*`/`__lyra_*` sections, exported symbol leaks, merged `.rodata`/`.rdata` leaks, unwind metadata sections (`.eh_frame`/`__unwind_info`/`.pdata`/`.xdata`), `Traps == 0`, and quantitative post-LTO instruction/indirect-branch retention ratios; updated `eval_analysis_impact.py` to honor `--randomize-constants` inside `scan_raw_artifacts`, record `linked_anomalous_lyra_sections` on final executables, and accept `--full-lto` alongside `--lto`
- **PGO-driven `lyra inspect --profdata` & hot-inner / cold-outer `--vm-outline-loops` (`src/inspect.rs`, `src/obfuscator/virtualization.cpp`, `src/obfuscator/virtualization.rs`)**: extended `lyra inspect` with `--profdata <FILE>` and `--pgo-hot-threshold <COUNT>` ingesting LLVM 23 binary `.profdata` (via `$LYRA_LLVM_BIN/llvm-profdata`), `llvm-profdata show` text, `.proftext`, and KV count tables to demote empirically hot functions out of VM overrides while promoting cold loop-bearing policy functions into starter v2 profiles; added `--vm-outline-loops` (requiring `--virtualize`) using LLVM `CodeExtractor` to outline eligible hot inner natural loops (`1..=16` blocks, `<= 8` inputs, `<= 2` outputs) into internal `noinline` `"lyra.no_vm"` `"lyra.hot_loop_outline"` helpers before VM selection so outer cold policy logic runs inside the hardened threaded VM while $O(N)$ inner loops execute at native speed (`1.04x` vs `85.5x` on a 65 KiB mixed auth+loop benchmark).

### Changed

- **Zero-coexistence VM register-bank & anti-trace hardening (`--vm-threaded-dispatch`, `--array-encode-indexed`, `--string-enc`, `src/obfuscator/virtualization.cpp`, `src/obfuscator/array_encoding.cpp`)**: eliminated plaintext stack spills and hardware-breakpoint commit chokepoints via zero-coexistence 6-variant permuted-arg `__lyra_vm_read_*`, keyed polymorphic `__lyra_vm_write_*`/`__lyra_vm_a2b_*` helpers with seeded per-module transport algebra and caller-saved register scrubbing at `ret`, split-`XorM` zero-materialization multi-lane commit blocks, encrypted/permuted stack key contexts (`IoFrame`/`PCtx`/`vm.rctx`), encoded `ThPhysSlot`/`ThPcKeySlot`/`ThDisp`/`Step`/`Tag` state, cross-blinded masked ops with dynamic `Mul` scaling and scaled `div`/`rem`, Fisher-Yates polymorphic `VLoadMaskedTable`, keyed-token ret-scrubbed RSA point-function helpers, 4-family polymorphic `--array-encode-indexed` ciphers with per-call masked keys, and seeded string-decoder shifts
- **Non-VM silent data-bound integrity (`Traps = 0`), 4–5-input `SuperDag` priority, & 2-share invocation-dynamic masked scalar dataflow (`--flatten-keyed`, `--indirect-branch`, `--vm-threaded-dispatch`, `--mba-nonlinear`, `scripts/audit_fingerprint.py`)**: replaced `@llvm.trap()` crash-oracle landmarks in `lyra.flatten.invalid` and `ib_decoy` with barriered invocation-dependent corrupted returns on `void`/scalar/flat-aggregate signatures (keeping pointer/non-scalar returns fail-closed) and enforced `Traps == 0` across all 3 formats & both VM and non-VM targets in `audit_fingerprint.py --strict`; prioritized `>= 4`-input `SuperDag` clusters and multi-output non-loop fusion; added pure `memory(none)` 2-share invocation-dynamic masked scalar dataflow for cold high-entropy 32/64-bit `add`/`sub`/`xor`/`mul` constants under `--mba-nonlinear` (`"masked_dataflow_sites"`, driving branchless `td_arx_mix` under `non-vm-full` from `6/6 → 0/6` exposed runtime secrets).

### Fixed

- **VM/point-function soundness, `-g` debug info, dark-key coupling, & `lyra.runtime` `InlineAsm` scoping (`src/obfuscator/virtualization.cpp`, `src/obfuscator/point_function.cpp`, `src/obfuscator/array_encoding.cpp`, `src/obfuscator/opaque_symbols.rs`)**: fixed dynamic `BitVector` coloring for 16-function shared engines and `range()` attribute stripping, recursive-cycle and shared-engine hot-loop RSA gating, lazy `MaskState` initialization in `NextDynMask`, `!lyra.arg_encode` tagging on caller-entangled contexts, symmetric folded-`icmp` deduplication and randomized record/slot noise, `-g` debug-info compatibility in virtualized functions, `MemberBcKey` propagation across inlining/switch-splitting, exclusion of synthetic `lyra.vm` interpreter loops from hot-loop tainting, `freeze`/cast unwrapping and critical match-edge splitting for `memeq_pf` dark-key coupling, and skipping `lyra.runtime` helpers during non-empty `InlineAsm` module scans so `@__lyra_pf_*` runtime helpers never suppress `--array-encode` or `--opaque-symbols`.

## v1.4.0 (2026-12-26)

### Added

- **CFI/unwind-safe IR branch dispatchers, `F`/`B`/`F ∩ B` evaluation methodology + `--randomize-constants` memorization controls, & cross-format PE/COFF+ELF+Mach-O strict anti-fingerprint audit (`--indirect-branch`, `scripts/eval_analysis_impact.py`, `scripts/audit_fingerprint.py`)**: routed cold non-loop conditional `--indirect-branch` sites through private `internal fastcc noinline` polymorphic `TFunctionU32` address-resolver helpers (zero return-address mutation — Intel CET / ARM64 PAC+BTI / DWARF / SEH safe, hot loops kept inline, `"dispatched_branches"` coverage, neutralized by `--opaque-symbols`); upgraded `eval_analysis_impact.py` `grade_responses()` with separate Functional (`F`), Structural (`B`), and joint (`F ∩ B`) recovery metrics plus `--randomize-constants` seed-scoped memorization controls on Suite v13; extended `audit_fingerprint.py --strict` across `ELF AArch64`, `Mach-O ARM64`, `PE/COFF x86-64`, and `PE/COFF ARM64` (`0/15` strict hits).
- **Kerckhoffs anti-fingerprinting audit harness (`scripts/audit_fingerprint.py`, `scripts/test_audit_fingerprint.py`)**: added red-team binary/IR audit verifying zero `lyra` token leaks, zero `^[sd]_[0-9a-f]{8}$` synthetic hex symbols, zero fixed RSA-65537 `cmp #17`/`#18` + `264 B`/`328 B` helpers, zero fixed `64 B` VM strides or `<< 16` Klimov–Shamir shifts, zero adjacent/stride-2 `256 B` split tables, and cross-seed structural polymorphism

### Changed

- **Mixed-width masked `SuperDag`s, one-to-many polymorphic VM handlers, cold-entry implicit-flow anti-taint propagation, & ephemeral zeroizing stack copies (`--vm-threaded-dispatch`, `--array-encode-indexed`, `scripts/eval_trace_devirt.py`)**: added barriered full-width share re-masking across `trunc`/`zext`/`sext` with dual-width mixed-width `SuperDag` MBA diversification, bounded one-to-many 2-variant polymorphic splitting for repeated `SuperDag`/`SuperBinary` handler shapes (guaranteed-distinct MBA coefficients), cold-entry 2-step 4-way nonlinear `indirectbr` implicit-flow nibble propagation on the first `noundef` scalar integer argument (breaking single-trace VTIL cross-input generalization even on branchless code and dropping handler synthesis to `0/23`), ephemeral volatile zeroizing (`llvm.memset.inline`) for `--array-encode-indexed` copies into static stack buffers on `llvm.lifetime.end` and normal/Itanium-EH `ret`/`resume` paths (`ephemeral_zeroized_copies`), and `mixed_width_cast_ops` + Section 13 `lifted_generalizes_to_alt_inputs` checks in `eval_trace_devirt.py`.
- **Silent data-bound VM integrity, XOM-safe `.rodata` checksum folding, & invocation-dynamic path-entangled VPC/flattening (`--vm-threaded-dispatch`, `--flatten-keyed`, `scripts/eval_trace_devirt.py`, `scripts/audit_fingerprint.py`)**: replaced fail-closed `@llvm.trap()` (`brk`/`ud2`) crash-oracle exits on scalar/void threaded-VM functions with silent input-dependent data-bound perturbation through the shared return epilogue (keeping pointer/non-scalar returns fail-closed), added XOM-safe runtime `.rodata` checksum folding over sampled bytecode/`NextTable`/`SplitTbl` words via opaque zero-offset GEPs folded silently into `RegSalt`, entangled threaded-VM `NextPC` transitions with invocation-dynamic `DynVpcKey` and merge-safe per-record `RecordPathKey` chains across loops/switches/Itanium/MSVC EH, added `noundef`-argument mixing and distinct per-block key salts to `--flatten-keyed`, closed 1-in-255 `SplitShareBias == SplitIdxXor` and CIOS offset-9 IV-fusion `#0x11` fingerprint edge cases, and extended `eval_trace_devirt.py` + `audit_fingerprint.py --strict` with trap-landmark, `Pushan` dynamic-VPC, and `VMPredator` handler AST-depth probes.
- **Kerckhoffs structural polymorphism across symbols, algebraic decoders, RSA point functions, & VM geometry (`--opaque-symbols`, `--constant-blind-icmp`, `--opaque-predicates`, `--flatten-keyed`, `--indirect-*`, `--vm-opaque-dispatch`, `--vm-threaded-dispatch`)**: replaced synthetic `s_`/`d_` hex symbols with neutral compiler-plausible identifiers + `private`-linkage demotion for Lyra-synthesized data tables and full pass block-label cleanup; diversified opaque-zero MBA across 6 exact mod-$2^{64}$ identities, `TFunctionU32` across 6 four-instruction bijections, `--opaque-predicates` across 74 quadratic non-residue pairs (`p ∈ 3..31`), `--flatten-keyed` across `KsShift ∈ {17..20}` and `Add|Sub|Xor`, RSA-512 point-function helpers across per-helper odd exponents (`TotalSteps ∈ {15, 16, 19, 20, 21}`) and permuted/decoy-padded tables (`34..40`/`42..48 × u64`), and VM geometry across non-power-of-two record strides (`18..24 × i32`), seeded decoy offsets, 4-variant nonlinear PC/opcode decoders, variable `TagCheckMask`/`SaltShift`, and a unified interleaved/XOR-permuted/share-biased split-share table (`0/9` strict fingerprint hits across seeds `0, 1, 42`, `90/90` honest Mode B `eval_trace_devirt.py` parity, `1,642/1,642` macOS ARM64 smoke)

## v1.3.0 (2026-12-25)

### Added

- **Held-Out Suite v13 (`v13_telemetry_router`) & LLM-RE research roadmap (`tests/heldout_analysis/`, `scripts/eval_analysis_impact.py`, `ROADMAP.md`)**: added zero-security-vocabulary C++20 multi-TU telemetry router benchmark covering hot virtual dispatch, threaded-VM dynamic shifts/saturating/popcount/dense-switch/dark-branch, non-VM dark-branch + borrow-MBA + `TFunctionU32` calibration gate, and 80-byte sync frame (`annotations-hardened` `1.06x` on macOS ARM64 and `1.26x` / `15.7x` faster than `v1.0.0` on Linux x86_64 with `0/1` strings, `hidden` S-box, `0/4` magic), plus 24-paper LLM-RE / virtualization / agentic-RE & Tigress pass-family roadmap synthesis

### Changed

- **Rust `1.101.0` reference toolchain pin & CI workflow hygiene (`rust-toolchain.toml`, `src/toolchain.rs`, `src/doctor.rs`, `.github/workflows/ci.yml`)**: upgraded the pinned stable Rust toolchain from `1.100.1` (LLVM `23.1.5`) to **`1.101.0`** (LLVM `23.1.8`, compatible with Lyra's schema-4 patched LLVM `23.1.6` SDK; upstream `llvmorg-23.1.8` lacks prebuilt `x86_64-pc-windows-msvc`/`macOS-ARM64` SDK archives and both upstream LLVM PRs `#246408` and `#250885` remain open) and removed `edited` from `.github/workflows/ci.yml`'s `pull_request.types` so PR metadata edits no longer spawn duplicate cancelled check-suites
- **Zero-plaintext masked VM `Select`, dynamic barrel shifts, saturating ops, & `ctpop` (`--vm-threaded-dispatch`)**: eliminated plaintext `CondPlain`/`CSEL` from integer `Instruction::Select` (including dark-select) via barriered split-share masks `MaskBarrier(sext(CA)) ^ sext(CB)`, replaced dynamic shift-amount unmasking on `Shl`/`LShr`/`AShr`/`fshl`/`fshr` (`i8`–`i64`) with branchless `log2(W)`-stage masked barrel shifts, and added zero-plaintext split-share evaluation for `uadd.sat`/`usub.sat`/`sadd.sat`/`ssub.sat` (`i8`–`i64`) and `ctpop` (`ctpop(A) + ctpop(B) - 2*ctpop(A & B) mod 2^W` for `i2`–`i64`)
- **Non-VM one-way dark-select/dark-branch anti-concolic coupling & nonlinear `--indirect-global-extended` slot decoding (`--constant-blind-icmp`, `--indirect-global-extended`)**: bound non-VM RSA-512 point-function `SelectInst` and unique-predecessor `CondBrInst` integer outputs / flattened next-state selects (walking 1-hop `!lyra.opaque_synthetic` and `xor true` wrappers) to a non-bijective ARX+squaring preimage digest (`pf.dk.bar`/`pf.dk.bind`, raising `td_auth_gate` `auth_forgery_blocked` from `False` to **`True`** across both `non-vm-mba-nl` and `non-vm-full` with zero secret exposure and zero reject-path overhead), and upgraded `--indirect-global-extended` slot index decoding to 32-bit Klimov–Shamir `TFunctionU32` (`u + (u^2 | C) mod 2^32`) while keeping base `--indirect-global` at its exact 4-instruction XOR contract

## v1.2.0 (2026-12-25)

### Changed

- **Windows MSVC funclet EH `--function-merge` & nonlinear/anti-concolic non-VM dispatch (`--function-merge`, `--indirect-branch`, `--indirect-call`, `--flatten-keyed`)**: extended `--function-merge` / `--function-merge-heterogeneous` to merge active Windows MSVC `@__CxxFrameHandler3` funclet EH peers (`cleanuppad`/`catchswitch`/`catchpad`/`catchret`/`cleanupret` + `"funclet"` operand bundles, verified via `x86_64` and `aarch64` Windows MSVC COFF lowering); replaced 32-bit affine slot decoding across `--indirect-branch`, `--indirect-switch`, and `--indirect-call` with the 4-instruction full-word Klimov–Shamir nonlinear T-function (`u + (u^2 | C) mod 2^32`) plus dual-coupled OOB `ib_decoy` traps on conditional `indirectbr`; upgraded `--flatten-keyed` with a self-inverse shift-quadratic Klimov–Shamir state involution (`x ^ (((x + C)^2) << 16)`), condition-coupled anti-concolic key salting, and deterministic `@llvm.trap()` in `lyra.flatten.invalid` (lifting non-VM `non-vm-full` branch-flip resilience from `0%` to `75.0%` on `td_state_crc` and `50.0%` on `td_tier_policy`)
- **Nonlinear shift-quadratic PC & opcode dispatch (`--vm-threaded-dispatch`)**: composed 32-bit threaded VM PC and handler-slot bijections with a self-inverse Klimov–Shamir T-function (`t ^ ((t^2 * Q) << 16)` mod `2^32`) and hardened `simba_4pt_linear_probe` in `scripts/eval_trace_devirt.py` to check observed concrete points and reject degenerate constant-0 clamp matches, bringing 4-point SiMBA linear handler recovery to **`0/19` (`0.0%`)** across all 5 `eval_trace_devirt.py` targets
- **Zero-plaintext split-share VM dual-checks, masked `smin`/`smax`/`umin`/`umax`/`abs`, & standalone `Branch` guards (`--vm-threaded-dispatch`)**: eliminated plaintext operand unmasking from `EmitBlindedDualCheck` and `SwitchCase` dual-checks via cross-paired additive shares (`(L.A - R.B + K)*Odd == (R.A - L.B + K)*Odd`) and complemented split-share borrow-MBA (`swapped(~L, ~R)`), added zero-plaintext split-share evaluation for `i8`–`i64` `llvm.smin`/`smax`/`umin`/`umax`/`abs`, and added split-share dual-check + `CurTagVal` coupling on standalone `Kind::Branch` handlers
- **Variable-vs-variable non-VM ordered borrow-MBA (`--mba-nonlinear`)**: generalized `i8`–`i64` borrow-out MBA ordered comparisons beyond single-constant thresholds to also protect dynamic variable-vs-variable bounds/policy comparisons (`a < b`) outside hot loops/callees
- **Trace-devirt benchmark fidelity (`scripts/eval_trace_devirt.py`)**: captured actual guest memory bytes in Unicorn `UC_HOOK_MEM_READ` callbacks (`seed_mem_from_reads=True`) to eliminate bogus `mul *, 0` false-positive SiMBA hits during sub-trace handler lifting, and added multi-trace shared-prefix differential register divergence (`diff_align_reg_div_pct`)
- **Zero-plaintext VM ordered `ICmp`, blinded anti-concolic dual-checks, & branchless threaded PC clamping (`--vm-threaded-dispatch`)**: evaluated `i8`–`i64` ordered VM comparisons (`ult`/`ule`/`ugt`/`uge`/`slt`/`sle`/`sgt`/`sge`) purely in split shares via additive subtraction + Kogge-Stone A2B + disjoint `(~u & v) ^ ((~u ^ v) & d)` borrow-MBA (never unmasking threshold operands in traces), replaced raw `FoldCI` constants in anti-concolic dual-checks with affine-salted blinded checks (and bitwise-complement `~L`/`~R` dual checks for ordered predicates) plus `SwitchCase` dual-check guards, and replaced raw `cmp/csel` bounds clamps in direct-threaded `SafePhys`/`SafeSlot` transitions with branchless bitmask clamps (`td_dense_dispatch` flip resilience `70.0% -> 100.0%`, `td_tier_policy` `83.3% -> 91.7%`, `td_state_crc` `91.7%`)
- **Ordered-range borrow-MBA threshold blinding & `SuperLoadBranch`/`SuperLoad2Branch` anti-concolic guards (`--mba-nonlinear`, `--vm-threaded-dispatch`)**: extended `--mba-nonlinear` with branchless `W`-bit borrow-out MBA and pure tied-register barrier threshold decoding for proven-defined `i8`–`i64` ordered threshold comparisons (`ult`/`ule`/`ugt`/`uge`/`slt`/`sle`/`sgt`/`sge`, reporting additive `icmp_ordered_encoded` in `LYRA_COVERAGE`), and extended `--vm-threaded-dispatch` dark-branch and dual-check anti-concolic guards to `SuperLoadBranch` and `SuperLoad2Branch` (`td_state_crc` flip resilience `58.3% -> 91.7%`, `0/22` multi-trace secrets across all 5 targets)
- **Anti-concolic `SuperSelect`/`SuperBranch`/`SwitchDense` guards & acyclic flattened switch protection (`--vm-threaded-dispatch`, `--control-flow-flatten`, `--constant-blind-icmp`)**: extended branchless bitmask selection, dark-branch/dark-select key binding, and independent dual-check anti-concolic guards to `SuperSelect`, `SuperBranch`, and `SwitchDense` (`td_tier_policy` branch-flip resilience `33.3% -> 83.3%`, new `td_dense_dispatch` target `227.4x` post-`opt -O3` / `80.0%` flip resilience / `0` multi-trace secrets), and stopped `--control-flow-flatten` from treating user source-switch comparisons (`lyra.flatten.match`) or originally loop-free flattened CFGs as synthetic hot loops so `--constant-blind-icmp` protects flattened source-switch magic constants (`v12_dsp_codec` exposed magic `1/4 -> 0/4`)

### Fixed

- **CI concurrency cancellation status (`.github/workflows/ci.yml`)**: switched `jobs.required` from `if: always()` to `if: ${{ !cancelled() }}` so workflow runs auto-cancelled by a newer push/dispatch stay `cancelled` instead of reporting a false red `CI required` failure

## v1.1.1 (2026-12-24)

### Fixed

- **Direct-threaded `SwitchDense` SIGILL regression (`--vm-threaded-dispatch`, `src/obfuscator/virtualization.cpp`)**: fixed `Kind::SwitchDense` handlers (`3..=11` dense contiguous integer switches inside `<= 32`-handler virtualized functions such as Rust enum `drop_glue`) to index the current handler's bytecode row (`DispatchRowPtr`) and PC key (`DispatchPcKey`) instead of `vm.dispatch`'s stale `PhysSlot`/`PcKey` SSA values (which went stale across handler-to-handler `vm.th.go*` edges and decoded garbage next PCs into `vm.invalid` / `ud2` `SIGILL` under `--preset vm-hardened`, `--preset max-nonlinear`, and `#[lyra::vm]`), added a fail-closed structural check rejecting any future `vm.dispatch`-scoped SSA leak across direct-threaded edges, and added MCJIT + cross-target + native `ci_smoke.py --suite vm-switches` dense-threaded regression coverage

## v1.1.0 (2026-12-24)

### Changed

- **Target-only `--indirect-branch` compaction & Itanium EH `--function-merge`**: restricted `@lyra_ib_tbl.*` block-address tables to actual rewritten branch destinations (eliminating unreachable/EH-pad/switch-only pointer slots and PIE relocations), replaced the 4-op affine decode on unconditional `indirectbr` with a compact 2-op barrier+XOR decode (`~25 KB` smaller `.text`, `-11.7 KB` `.data.rel.ro`, and `+8%` sequential HTTP throughput on `lyra-quote-api` under `max-nonlinear`), and enabled `--function-merge` / `--function-merge-heterogeneous` for Itanium EH functions sharing an identical personality with direct `call` and `invoke` site rewriting (unlocking 13–14 merged functions on Rust crates while keeping Windows MSVC funclets fail-closed)
- **Itanium EH `--arg-encode`/`--arg-pack` & `--function-clone` coverage**: extended `--arg-encode` / `--arg-pack` to Itanium EH callees and direct `invoke` call sites (decoding return values at unique-predecessor normal destinations and preserving personalities when packing, while keeping Windows MSVC funclet callees fail-closed), and allowed `--function-clone` to clone call-free leaves with unused frontend EH personalities and redirect direct `invoke` sites
- **EH-aware `--gep-offset` / `--gep-dynamic`**: extended `--gep-offset` and `--gep-dynamic` to Itanium EH functions and Windows MSVC EH entry-color blocks (skipping Windows funclet blocks cleanly with `eh_funclet`), completing EH-awareness across all 19 passes
- **Hot-loop vtable & indirect-call dispatch awareness (`loop_analysis.h`, `lyra inspect`)**: extended transitive hot-loop callee discovery with bounded provenance for Rust `dyn Trait` / C++ Itanium & MSVC `virtual` vtable slot loads, constant function-pointer tables, `select`/`phi`/local-alloca slots, and local callback arguments (eliminating ~127x–148x RSA-512 hot-loop latency regressions on vtable-dispatched pipelines while preserving cold vtable protection and `#[lyra::vm]` overrides), and added a `hot_loop_indirect_call` warning advisory in `lyra inspect` for unresolved dynamic indirect calls inside hot loops
- **Annotated small-constant & narrow-width blinding (`--constant-blind`, `lyra inspect`)**: source-annotated functions enabling `--constant-blind` (`#[lyra::obfuscate(...)]`, `#[lyra::constant_blind]`, `LYRA_OBFUSCATE(...)`) now promote non-trivial narrow (`i8`/`i16`) and small literals (excluding `0`/`1`/`-1`, such as range bounds `9`/`90` and narrow `i16` status codes `400`/`401`) into Tier-3 per-function headroom (sub-ranked below `>= 32`-bit high-entropy constants) via a zero-trace RAII guard while leaving unannotated presets unchanged; `lyra inspect --json` exposes additive `small_constants` and `total_small_constants`
- **Windows MSVC EH coverage parity (`--function-merge`, `--arg-encode`/`--arg-pack`, `--string-stack`)**: enabled unused Windows MSVC `@__CxxFrameHandler3` personality merging (zero funclet pads/invokes) in `--function-merge`, Windows MSVC EH callees and entry-color `invoke` call sites in `--arg-encode` / `--arg-pack`, and `catchswitch`-unwinding `invoke` cleanuppad trampolines in `--string-stack`, verified with `x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc` COFF lowering

### Added

- **Per-function `LYRA_COVERAGE` attribution (`schema_version: 1`)**: added additive `transformed_functions` arrays to all function-scoped passes, plus `tier3_transformed` / `general_transformed` / `phi_transformed` counts in `constant-blind` and `vm_hardened_skip_reason_counts` in `lyra inspect` (text and `--json`)
- **White-box trace-devirtualization & VTIL-style lifting benchmark (`scripts/eval_trace_devirt.py`)**: added self-verifying AArch64 Unicorn trace lifter (`StackPinning` + `opt -O3`, Mode A value-only, Mode B address-as-data `.rodata` table lifting, Mode C multi-trace differential probing across 3 concrete inputs, and `--include-non-vm` linear vs nonlinear MBA/point-function comparison), VMHunt dispatcher/helper landmark analyzer, backward and forward∩backward taint slicing, empirical value-only frontier blindness check, 8-variant top-bit-flip/negation secret scan, Z3 `QF_BV` solver + concolic `B.cond`/`CSEL` branch-flip forgery probe, and Syntia + 4-point `(0, -1)` SiMBA linear-MBA handler/function synthesizer over four freestanding VM targets (`tests/heldout_analysis/trace_devirt_bench.cpp`)
- **Direct-threaded VM dispatch, anti-VTIL persistent share encoding, mid-execution split-table transitions, & dark-branch one-way key binding (`--vm-threaded-dispatch`)**: added opt-in `--vm-threaded-dispatch` (requiring `--vm-opaque-dispatch`, enabled in `--preset vm-hardened`, `--preset max-nonlinear`, and `#[lyra::vm]`), emitting per-handler polymorphic direct-threaded `indirectbr` tails with memory-safe `InvalidSlot` trap clamping, inline masked VReg read/write/A2B/zinit access (`<= 24` handlers), cross-share split `Mul`/`And` + mixed-domain `Xor` (`(x+y) - 2*(x&y)`) + nonlinear `MaskState` evolution, bounded 256-byte `SplitA`/`SplitB` address-mediated entry ingestion and mid-execution/return share re-masking (`table_reencode_sites`), dark-branch/dark-select one-way preimage key binding (`OneWayHash64(L0) ^ ExpectHash64`), and branchless bitmask/dual-check anti-concolic select and loop-branch guards (`0/18` multi-trace exposed secrets, `4/4` value-only frontier blinded, `4/4` input-varying masks, `auth_forgery_blocked=True` on `td_auth_gate`, `75%` flip resilience on `td_tier_policy`/`td_state_crc`, `18–20%` top-BR share, `58–61%` `fwd∩bwd` slice, `65×–2,236×` post-`opt -O3` survival, plus additive `threaded_dispatch_sites`, `dark_bound_branches`, and `table_reencode_sites` in `LYRA_COVERAGE`)

### Fixed

- **RELRO vtable preservation & startup-taint fix (`--string-enc`, `startup_analysis.h`)**: stopped `--string-enc` from turning function-pointer-bearing `.data.rel.ro` structs (such as Rust trait-object vtables) and binary metadata inside pointer structs (`core::panic::Location` length/line/column bytes) into writable `.data`, and prevented `lyra_decrypt_strings_stub_*` from transitively tainting unrelated application functions in `startup_analysis.h` (restoring `--arg-encode`, `--function-merge`, `--indirect-global`, and `--constant-blind-icmp` coverage on Rust crates)
- **Layered `HotLoopCalleeGuard` & point-function interaction fixes (`src/ir.rs`, `--constant-blind-icmp`, `--mba-nonlinear`)**: wired `HotLoopCalleeGuard` into `apply_layered_pipeline` (matching the single-layer pipeline so annotated/v2-profile builds no longer lose hot-loop throttling across `--indirect-call`), marked `!lyra.flatten` / cubic-encoded bitmask (`0x7fffffffffffffff`, `0xff << 32`, `0x8000_0000_0000_0003`) comparisons synthetic, and prevented synthetic MBA arithmetic and external-declaration calls from promoting dynamic comparisons to 512-bit homomorphic checks
- **Coverage & layered diagnostics accuracy (`--virtualize`, `--mba-nonlinear`, `src/ir.rs`)**: fixed `mba-nonlinear` `LYRA_COVERAGE` `instructions_added` to include `icmp_instructions_added` (matching pass logs), fixed layered `--virtualize` to respect pre-existing `lyra.vm` counts and report `block_budget` / `instruction_budget` / `module_budget` instead of misreporting `growth_budget`, and elided guaranteed no-op post-VM layer invocations in `run_per_layer`

## v1.0.0 (2026-12-23)

### Added

- **Caller-indexed table advisories (`lyra inspect`)**: added `caller_indexed_table_consumer` warnings flagging non-VM functions that dynamically index local constant arrays behind externally reachable entry points (while tightening `standalone_table_getter` to loop-free getters only)
- **First-class `--full-lto` in `lyra cmake` and `lyra shim`**: added `--full-lto` validating the `--with-lld` schema-4 SDK receipt, injecting `-flto=full` / `/clang:-flto=full`, prepared LLD linker paths (`ld.lld` / `ld64.lld` / `lld-link`), `llvm-ar`/`llvm-ranlib`/`llvm-lib`, dedicated `--full-lto-link` linker launchers & shims (`lyra-clang-ld` / `lyra-clang++-ld` / `lyra-lld-link.cmd`), and `[built-in options]` / `CFLAGS`/`CXXFLAGS`/`LDFLAGS` in `--meson-native-file` and `--env-file`
- **Zero-refusal DSP codec benchmark (`v12_dsp_codec`) & `1.x` stability contract (`docs/stability.md`)**: added neutral 2-TU C++20 DSP/codec evaluation suite (`tests/heldout_analysis/v12_dsp_codec_*`, `scripts/eval_analysis_impact.py`) exercising Tiers 60–62 across native ARM64 Mach-O, Full-LTO, Linux x86-64 ELF, Windows x86-64 PE, Unicorn 2.1.4 / Z3, and blinded multi-model static analysis (`5/5` plain -> `0/5` `annotations-hardened`), plus documented SemVer `1.x` stability guarantees for CLI modes, `schema_version: 1` JSON contracts, v1/v2 profiles, and `lyra-macros` / `include/lyra.h`
- **Rust nightly toolchain support (LLVM 23)**: added `--toolchain <NAME>` across `lyra`, `lyra cargo` (also accepting leading `+toolchain` such as `-- +nightly build --release`), `lyra inspect --project`, and `lyra doctor`, with fail-closed `rustc -vV` LLVM-23 validation and automatic project-local `rust-toolchain.toml` detection
- **Structured lowercase colored `tracing` diagnostics**: migrated all human diagnostics across `lyra`, `lyra_wrapper`, `lyra_linker`, and all 19 passes to `tracing` + `tracing-subscriber` on `stderr` with aligned lowercase Lyra identity badges (`LYRA_LOG` / `RUST_LOG`, `LYRA_COLOR` / `NO_COLOR`), keeping `stdout` strictly reserved for `--json` and `LYRA_COVERAGE` machine-readable outputs

### Changed

- **Deferred-recombination split-share table fusion (`--array-encode-indexed`)**: added Kogge-Stone 2-share arithmetic-to-Boolean (`A2B`) conversion for 2-stage `Add/Sub -> [rotl/shift] -> Xor`, associative 2-stage `Add/Sub -> Add/Sub`, 2-stage `Xor -> [rotl/shift] -> Xor`, and per-user share refreshing on multi-user table loads so plaintext and intermediate table sums stay split across dynamic traces
- **Cross-parameter & return context entanglement (`--arg-encode`, `--arg-pack`)**: coupled sibling scalar parameters and return values to a frozen encoded anchor parameter via a nonlinear shift-quadratic mask (reusing existing per-site/per-entry opaque zeros with zero extra inline-asm barriers) so callees cannot be micro-emulated independently of caller context
- **Hot-loop-aware non-VM pass throttling (`--constant-blind-icmp`, `--mba-advanced`, `--mba-nonlinear`, `--gep-dynamic`)**: added shared `loop_analysis.h` small-bounded vs hot-loop classification and an RAII pre-`--indirect-call` transitive hot-loop callee snapshot (`HotLoopCalleeGuard`) that skips RSA-512/heavy dynamic equality, low-entropy MBA, and cubic equality inside unbounded/nested hot loops and their transitive callees (and `--gep-dynamic` inside transitive hot-loop callees) while preserving small constant-bounded (`<= 16`-trip) loops, user high-entropy constants, and `#[lyra::vm]` / `LYRA_VM` functions (cutting `serde_json` `balanced`/`balanced-vm` runtime from `9.11x` to `1.67x` and `lz4_flex` from `1.34x` to `1.20x`)
- **Smaller VM codegen Round 4 (`--virtualize`, `--vm-opaque-dispatch`)**: compacted per-pool VM invocation state into a single stack `PoolCtx` struct (volatile-wiped on normal and unwind exits), shrinking `@__lyra_vm_read_*` to 2 args, `@__lyra_vm_write_*` to 8 args, `@__lyra_vm_tag_*` to 2 args, and `@__lyra_vm_cinit_*` to 5 args; hoisted `DispatchRowPtr` and added 4-arg fused `@__lyra_vm_read_f_*` field-decode + register-read helpers tail-calling `@__lyra_vm_read_*`; and unlocked shared cold helper outlining for small constant-bounded (`<= 16`-trip) VM loops (`-15.8%` `.text` on `v11_compiler_bench` `annotations-only`, `-14.3%` on `annotations-hardened`, `-8.6%` on `v9_hybrid`)
- **Expanded VM eligibility (`--virtualize`, `--vm-opaque-dispatch`)**: added balanced binary `>16`-case switch splitting up to 64 cases (`MaxBlocksOpaque = 64`, preserving exact PHI incoming multiplicity), 128-bit closed SLP `<16 x i8>` vector scalarization, and automatic static-alloca pre-demotion of up to 16 dominating entry-color SSA captures read inside Windows MSVC `cleanuppad`/`catchpad` funclets and `catchret` destination PHIs (verified on both `x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc` COFF lowering)

### Fixed

- **Rust `Option<u32>` / `Result<T, E>` VM virtualization (`--virtualize`, `--vm-opaque-dispatch`)**: added sound scalar `undef`/`poison` pre-normalization in `PHINode`, `SelectInst`, `InsertValueInst`, and `ReturnInst` so Rust enum returns with uninitialized payload lanes virtualize cleanly (including under `#[lyra::vm(strict)]`)
- **PHI-constant blinding, decompiler folding resistance, and synthetic/loop budget fairness (`--constant-blind`, `--opaque-predicates`, `--mba-advanced`, `--mba-nonlinear`)**: extended `--constant-blind` to blind `PHINode` incoming constants in dominating predecessors, mixed pure-register per-function MBA opaque zeros into blinded decoders so decompilers cannot trivially fold `C ^ K`, skipped dead `@llvm.assume`-only hint comparisons, prioritized distinct low-multiplicity Tier-3 constants ahead of bulk (`> 4`×) unrolled-loop constants, and tagged `--opaque-predicates` (including coupled entry-state arithmetic) and `--constant-blind-icmp` synthetic intermediates so downstream MBA and constant blinding never evict genuine Tier-3 user constants
- **Copy-only byte-array keystream & folding resistance (`--array-encode-indexed`)**: upgraded fixed-size copy-only byte arrays (`memcpy`) to per-byte seeded keystreams plus pure-register MBA opaque-zero mixing so decompilers cannot reconstruct plaintext `qmemcpy` from `.rodata`
- **Accurate coverage & inspection reporting (`lyra inspect`, `LYRA_COVERAGE`, `lyra cargo`)**: filtered `getelementptr` offsets out of `lyra inspect` `high_entropy_constants`, added `transformed_functions` to `virtualize`/`control-flow-flatten` coverage records and `functions_blinded` / `instructions_added` to `constant-blind`, and added SHA-256 build-state fingerprinting in `lyra cargo` to automatically invalidate stale selected-package artifacts when Lyra flags, seeds, or toolchains change

## v0.9.0 (2026-12-22)

### Added

- **Multi-target & feature parity in `lyra inspect --project`**: added `--bins`, `--test`/`--tests`, `--example`/`--examples`, `--bench`/`--benches`, `--all-targets`, `-p`/`--package`, `--workspace`, `--all-features`, `--no-default-features`, and `--cargo-profile` (with distinct test-harness IR tagging in `lyra_wrapper`)
- **Meson & Autotools shim output (`lyra shim`)**: added `--meson-native-file FILE` (`[binaries]` INI generation) and `--env-file FILE` (sourceable `CC`/`CXX`/`AR` or Windows `.cmd` environment file), plus `setlocal DisableDelayedExpansion` hardening in Windows `.cmd` shims
- **Windows ARM64 `gnullvm` (UCRT) CI qualification (`aarch64-pc-windows-gnullvm`)**: extended `scripts/setup_mingw.py`, `scripts/clang_toolchain.py`, `scripts/gnullvm_rust_smoke.py`, and CI on `windows-11-arm` to qualify pinned LLVM-MinGW 23.1.6 ARM64 UCRT C/C++ (`clang`, `pch`, `wide-strings`) and Rust exe/`cdylib` builds alongside explicit COFF `Machine` (`0xAA64`/`0x8664`) PE verification
- **Neutral held-out benchmark (`v11_compiler_bench`)**: added a neutral 2-TU C++20 compiler/DSP verification suite to `scripts/eval_analysis_impact.py` and recorded cross-arch blinded ARM64 Mach-O, Linux x86-64 ELF, and Windows x86-64 PE evaluations alongside 8-workload v0.9.0 corpus benchmarks (`sqlite3`, `fmt`, `zlib`, `lz4_flex`, `sha2`, `serde_json`, Rust workspace, C++17 CMake)

### Changed

- **Hardened indexed array keystreams (`--array-encode-indexed`)**: upgraded non-VM table key derivation and decoding to a dual-identity opaque zero, quadratic rolling key schedule with per-array seeded shifts, inline MBA key reconstruction, Klimov–Shamir quadratic power-of-two index permutations, and rotated shift-quadratic element bijections with zero extra globals
- **Adaptive high-entropy constant blinding (`--constant-blind`)**: genuine high-entropy (tier-3) user constants now receive up to 24 sites per function while general literals stay capped at 8 per function and 128 per module
- **Windows MSVC EH flattening & EH-aware global indirection**: unlocked `--control-flow-flatten` (`--flatten-keyed`, `--flatten-distributed`) for Windows MSVC EH entry-color blocks (keeping `catchswitch`/`catchpad`/`cleanuppad` funclets intact) and unlocked `--indirect-global` / `--indirect-global-extended` for Itanium and Windows MSVC EH functions including `invoke`/`landingpad` and `catchret` PHIs
- **Smaller VM codegen & shared homomorphic equality (`--virtualize`, `--constant-blind-icmp`)**: outlined shared `@__lyra_pf_dyneq_spn` (looped conjugated Q32/Q64 SPN + RSA-512), `@__lyra_vm_zinit_*`, `@__lyra_vm_cinit_*`, and cold `@__lyra_vm_eq_*` helpers (`-0.8%` to `-3.7%` `.text`, `-1.5%` to `-5.4%` insns across 6 suites with parity runtime)
- **Stronger non-VM dynamic equality (`--constant-blind-icmp`)**: upgraded fast non-VM dynamic `icmp eq/ne` to a 2-share quadratic permutation polynomial + 2-round zero-preserving Klimov–Shamir T-function, broadened `PHINode` and `lyra.array_encode` promotion into `@__lyra_pf_dyneq_spn`, and raised budgets to 6/function and 16/module

### Fixed

- **Synthetic pass-constant slot accounting**: marked affine index-decode masks/biases and flattened dispatcher switch predicates as synthetic pass instructions so they no longer displace genuine user literals under `--constant-blind` and `--mba-advanced`

## v0.8.0 (2026-12-22)

### Added

- **Native Windows ARM64 releases (`aarch64-pc-windows-msvc`)**: full CI qualification on `windows-11-arm`, Windows ARM64 import obfuscation, prebuilt `.zip` archives, and `cargo-binstall` metadata
- **Multi-target & test-harness `lyra cargo`**: support for `--bins`, `--examples`, `--tests`, `--test NAME`, `--benches`, `--bench NAME`, and `--all-targets` with isolated per-target staging
- **Richer `lyra inspect` diagnostics**: reports per-function `eh_kind`, tier-3 `high_entropy_constants`, `estimated_vm_text_kb`, and `standalone_table_getter` advisories
- **Chained 128-byte `@__lyra_pf_memeq`**: extends zero-plaintext RSA-512 constant byte-slice equality folding from 56 bytes up to 128 bytes
- **Held-out Suite v10 (`v10_adversarial`)**: 2-TU C++20 adversarial evaluation suite and v0.8.0 corpus benchmarks (`sqlite3`, `fmt`)

### Changed

- **Smaller, faster VM codegen**: outlined cold non-loop VM register writes (`@__lyra_vm_write_*`) and tag folds (`@__lyra_vm_tag_*`), pooled duplicate `ConstantFP` entries, and extended loop `SuperDag` fusion to 3 live outputs (`-2.7%` to `-6.3%` VM `.text`)
- **Multi-block Windows MSVC EH in VM**: extended `--vm-opaque-dispatch` to multi-block `catchpad`/`cleanuppad` regions and acyclic chained unwind funclets
- **Nonlinear `--arg-encode` / `--arg-pack`**: upgraded boundary encoding to a rotated shift-quadratic bijection with shared opaque-zero key blinding
- **EH-aware non-VM passes**: unlocked Itanium/Windows MSVC EH for `--indirect-branch`, `--block-duplicate`, and `--string-lazy`, and Itanium EH for `--control-flow-flatten` (`--flatten-keyed`, `--flatten-distributed`)

## v0.7.0 (2026-12-21)

### Added

- **`lyra cargo` pass-through**: runs `cargo build`/`test`/`run`/`bench`/`rustc` directly with target-only IR interception and automatic LTO/CGU overrides
- **Drop-in compiler shims (`lyra shim`) & `--compile-and-link`**: generates executable `lyra-clang`/`lyra-clang++`/`lyra-clang-cl` wrappers for Make, Meson, Autotools, Ninja, and `cc-rs`, plus opt-in multi-TU compile-and-link in `lyra cc`
- **Windows MSVC `catchswitch`/`catchpad`/`catchret` VM support**: extended `--vm-opaque-dispatch` to single-block MSVC catch funclets
- **Held-out Suite v9 (`v9_hybrid`)**: 2-TU C++20 hybrid evaluation suite

### Changed

- **Shared cold VM helpers**: outlined non-loop A2B conversions (`@__lyra_vm_a2b_*`) and register reads (`@__lyra_vm_read_*`), cutting VM `.text` by `-8.3%` to `-11.1%`
- **Faster `i128` VM division/remainder**: added a 64-bit hardware fast path and `ctlz` alignment to `@__lyra_vm_divrem128` (`-24.5%` to `-42.1%` runtime)
- **Entropy-tiered constant blinding**: prioritizes genuine high-entropy user literals ahead of structural masks, synthetic pass constants, and small integers with round-robin module distribution
- **MSVC `/GF` string privatization**: privatizes eligible `linkonce_odr unnamed_addr` MSVC string literals to hide both bytes and `??_C@...` symbol hints
- **EH-aware MBA, shuffle, constant blinding, opaque predicates, and indirect calls**: unlocked Itanium and Windows MSVC EH entry-color support across core native passes

### Fixed

- Refreshed yanked `serde` lockfile entries (`1.0.229 -> 1.0.230`) and aligned `--strict-annotations` with EH-aware pass eligibility

## v0.6.0 (2026-12-20)

### Added

- **`lyra compile-commands`**: parallel multi-TU `compile_commands.json` replay driver with `--output-dir`, `--in-place`, `--filter`, `--jobs`, `--dry-run`, and `--json`
- **Expanded source annotations**: added `#[lyra::string_stack]`, `#[lyra::array_encode]`, and inline `mod { ... }` propagation in `lyra-macros`, plus `LYRA_STRING_STACK*` and `LYRA_ARRAY_ENCODE*` in `include/lyra.h`
- **Itanium EH & MSVC RAII cleanup in VM and outlining**: added `invoke`/`landingpad`/`resume` and MSVC terminal `cleanuppad` support to `--vm-opaque-dispatch`, plus entry-color `--block-outline`
- **FP & 8-lane SLP vectors and zero-libcall `i128` div/rem in VM**: added `2..=4`-lane `float`/`double`, `2..=8`-lane `i8`/`i16` SLP scalarization, and portable `@__lyra_vm_divrem128`
- **Windows `gnullvm` `cdylib` smoke & `lyra doctor` header check**: enforced UCRT `cdylib` qualification on Windows CI and added `include/lyra.h` discovery to `lyra doctor`
- **Held-out Suite v8 (`cpp20_eh`)**: 2-TU C++20 EH + FP/SLP + `i128` evaluation suite

### Changed

- **Zero-plaintext `@__lyra_pf_memeq` folding**: folds local byte-slice equality helpers and inline constant-byte trees (up to 56 bytes) directly into RSA-512 point functions and erases the secret global
- **Hardened VM boundaries & FP pools**: kept direct local callees un-escaped inside VM for `--arg-encode`/`--indirect-call` and moved VM FP registers into masked integer/nonce pools with volatile wipes
- **Automated dual-crate publish**: release workflow publishes both `lyra-macros` and `lyra-ir` idempotently with version parity checks

### Fixed

- Fixed `startupRoots` boundary checks in point-function and layout-shuffle passes and scoped `--strict-annotations` to explicitly requested VM/flattening passes

## v0.5.0 (2026-12-19)

### Added

- **Source-level annotations (`lyra-macros` & `include/lyra.h`)**: zero-dependency `MIT OR Apache-2.0` Rust proc-macro crate (`#[lyra::vm]`, `#[lyra::obfuscate(...)]`, `#[lyra::no_obfuscate]` on functions and `impl` blocks) and C/C++ `include/lyra.h` macros with zero-trace IR scrubbing and `--strict-annotations`
- **Project-wide `lyra inspect`**: inspect whole Cargo projects (`--project`) and `compile_commands.json` databases (`--compile-commands`) and emit starter v2 profiles
- **IEEE-754 FP, `i128`, vector reductions & varargs in VM**: added bit-exact scalar `float`/`double`, split-`i64` `i128` arithmetic/ABI, small-vector reductions, and scalar variadic calls to `--vm-opaque-dispatch`
- **Expanded CI targets**: enforced static `aarch64-unknown-linux-musl` smoke on Linux ARM64, Windows `x86_64-pc-windows-gnullvm` UCRT Rust smoke, and Cargo ThinLTO override qualification
- **Held-out Suites v6 (`nonoracle`) & v7 (`macro_rust`)**: non-oracle C sponge and Rust macro-annotated dylib evaluation suites

### Changed

- **VM & boundary hardening**: hardened VM keys and conjugated SPN dispatch, enabled `--arg-encode` and `--indirect-call` across VM boundaries, and deduplicated VM epilogue/tag checks (`-3.9%` to `-4.7%` `.text`)
- **Broader `--string-stack` coverage**: supported `bcmp`, `memmove`, vector loads, and bounded local readonly Rust slice helpers
- **Release archives**: bundled `include/lyra.h` in all native release archives

### Fixed

- Added bounded retry for transient Windows file locks in `scripts/build_llvm.py` and `scripts/clang_sdk.py`, and fixed layered `--opaque-symbols` renaming of synthesized helpers

## v0.4.0 (2026-12-18)

### Added

- **Layered v2 profiles & `--vm-max-functions`**: schema-2 JSON profiles with base `preset`, bounded `vm-max-functions` (`1..=16`), and up to 16 per-function `overrides`
- **`lyra inspect` & `lyra doctor`**: read-only LLVM linkage-name/loop/EH/VM inspection with starter profile generation, plus environment, SDK receipt, LLD, and Rust toolchain diagnostics
- **Linux ARM64 releases & CI-enforced musl/MinGW**: added native `aarch64-unknown-linux-gnu` CI/releases, static `x86_64-unknown-linux-musl` Rust+C smoke, and pinned LLVM-MinGW 23.1.6 UCRT/MSVCRT Clang suites
- **Multi-TU Ghidra evaluation & 6-library corpus**: added `--suite multitu` with Ghidra headless decompilation and expanded `scripts/corpus_benchmark.py` with `sqlite3 3.49.2`, `sha2`, and `serde_json`

### Changed

- **Homomorphic 512-bit dynamic equality & 2-round SPN**: replaced linear dynamic equality with zero-libcall `@__lyra_pf_dyneq` and nonlinear 2-share SPN register encoding
- **Smarter `balanced-vm` loop heuristics**: `--vm-skip-loops` now virtualizes cold functions with small constant-bounded loops (`<= 16` trips) while keeping hot/unbounded loops native
- **Broader VM & array coverage**: added `memcpy`/`memmove`/`memset`, checked-overflow intrinsics, flat 1–4-field aggregates, and `2..=4`-lane integer/pointer SLP vectors to `--vm-opaque-dispatch`, plus padding-free struct arrays and EH readers to `--array-encode`
- **Pinned toolchain & layout**: updated to Rust 1.100.1, reorganized fixtures under `tests/`, and split reference docs under `docs/`

## v0.3.0 (2026-12-17)

### Added

- **`--preset balanced-vm` & `--vm-skip-loops`**: virtualizes cold control/dispatch paths while keeping natural loops and in-loop callees native (`~1x` on `zlib`, `fmt`, and `lz4_flex`)
- **Qualified Rust `dylib`, full-LTO & CMake presets**: qualified `balanced`, `balanced-vm`, and `vm-hardened` across Rust `dylib` producer/consumer builds, multi-TU Clang/LLD full-LTO archives/shared libraries, and `lyra cmake`
- **Held-out Rust/C++17 suites & corpus harness**: added `--suite rust`, `--suite cpp17`, and `scripts/corpus_benchmark.py` (`zlib 1.3.1`, `fmt 12.2.1`, `lz4_flex 0.11.5`)

### Changed

- **Major VM throughput & size wins**: added pure-diamond if-conversion, copy coalescing, dense switch dispatch, small-pool optimizations, and fused inner-loop `SuperLoad`/`SuperStore`/`SuperRmw` super-instructions (cutting `zlib` `vm-hardened` deflate overhead from `>100x` to `25.88x`)
- **Hardened VM & native passes**: upgraded VM register files to rotated bijective nonlinear storage with dynamic nonces and integrity checks, added nonlinear MBA constant splitting, rolling-key consumer-coupled array fusion, and beacon-free dynamic equality

## v0.2.0 (2026-12-15)

### Added

- **Opaque symbol renaming (`--opaque-symbols`)**: neutral seeded renaming for internal/private functions, globals, aliases, and block labels
- **Opaque-dispatch VM (`--vm-opaque-dispatch`)**: shuffled bytecode slots, keyed PC transitions, `indirectbr` dispatch, Feistel-coupled register masking, `SuperDag` fusion, integrity checks, and volatile return scrubbing
- **RSA-512 point-function comparisons (`--constant-blind-icmp`)**: portable zero-libcall 512-bit RSA trapdoor checks for constant `icmp`s, `switch` cases, and `memcmp`/`bcmp` up to 56 bytes
- **Indexed array encoding (`--array-encode-indexed`) & masked stack strings (`--string-stack`)**: physical table permutations with 3-share consumer fusion, plus permuted dual-buffer stack string decoding with volatile zeroing
- **Held-out evaluation suites**: added `default`, `coupled`, and `protocol` suites with blinded task packets

### Fixed

- Bundled `scripts/windows_llvm_sdk.py` inside Windows release archives
- Prevented identity permutations in `--shuffle-layout`, excluded internal helpers from VM budgets, synced the CLI version banner, and fixed super-instruction handler-cap accounting

## v0.1.0 (2026-12-12)

### Added

- **Frontends & developer experience**: transparent Cargo interception (`lyra`), Clang launcher (`lyra cc` with PCH, C++20 modules, full-LTO, and MSVC `--linker`), CMake driver (`lyra cmake`), textual-IR tool (`lyra ir`), and Windows PE post-link CLI (`lyra pe`)
- **18 opt-in obfuscation passes & presets**: import obfuscation, array encoding, string encryption (startup/lazy/stack/wide), bytecode virtualization (with super-instructions, linear/nonlinear handler diversification, and keyed bytecode), cloning, merging, argument encoding/packing, outlining, block duplication, opaque predicates, control-flow flattening, block/layout shuffling, indirect branches/globals/calls, GEP offset obfuscation, three MBA modes, and constant blinding, plus exact function selection, v1 JSON profiles, and built-in presets
- **Prepared LLVM 23.1.6 SDK & 3-OS release packaging**: private schema-4 SDK builder (`scripts/build_llvm.py`) with both LLVM/Clang patches, native Linux/macOS/Windows CI smoke suites, and tag-triggered GitHub Releases with `SHA256SUMS.txt` and `cargo-binstall` metadata
